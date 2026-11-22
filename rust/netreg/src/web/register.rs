//! Reserves a hostname for a MAC address before the device connects, or
//! changes an already-known device's hostname/zone/owner.

use std::sync::LazyLock;
use std::time::Duration;

use axum::extract::{Form, Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use axum_extra::extract::cookie::PrivateCookieJar;
use regex::Regex;
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, DatabaseTransaction, QueryOrder, QuerySelect, TransactionTrait};
use serde::Deserialize;

use crate::db::{device, AddressMode, SyncEventAction};
use crate::directory::{self, Directory, NotFound};
use crate::macaddr;
use crate::registry;
use crate::web::addressing::{change_addressing, validate_assigned_ip};
use crate::web::devices::{device_by_id, device_url};
use crate::web::redirect::with_flash;
use crate::web::{AppError, AppState, HtmlError, InputError};

/// The register form's fields, as entered.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RegisterInput {
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub ip: String,
}

/// Lists zones to offer in the form: those on the Technitium server (best
/// effort) plus any already in use by a device.
pub async fn zone_choices(st: &AppState) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |z: String| {
        if !z.is_empty() && seen.insert(z.clone()) {
            out.push(z);
        }
    };
    for z in live_zones(st).await {
        add(z);
    }
    if let Ok(rows) = device::Entity::find()
        .filter(device::Column::Zone.ne(""))
        .select_only()
        .column(device::Column::Zone)
        .distinct()
        .order_by_asc(device::Column::Zone)
        .into_tuple::<String>()
        .all(&st.conn)
        .await
    {
        for z in rows {
            add(z);
        }
    }
    out.sort();
    out
}

/// Best-effort lists the zones hosted on the Technitium server; empty if
/// it can't be reached.
async fn live_zones(st: &AppState) -> Vec<String> {
    let Ok(dns) = st.dns_client().await else { return vec![] };
    match tokio::time::timeout(Duration::from_secs(5), dns.list_zones()).await {
        Ok(Ok(zones)) => zones.into_iter().map(|z| z.name).collect(),
        _ => vec![],
    }
}

static ZONE_NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$").unwrap());

pub fn valid_zone_name(z: &str) -> bool {
    ZONE_NAME_RE.is_match(z)
}

/// Validates an admin-typed zone. Blank means automatic.
pub async fn normalize_zone(st: &AppState, raw: &str) -> Result<String, AppError> {
    let zone = raw.trim().to_lowercase().trim_end_matches('.').to_string();
    if zone.is_empty() {
        return Ok(String::new());
    }
    if !valid_zone_name(&zone) {
        return Err(InputError("Not a valid zone name.".into()).into());
    }
    let live = live_zones(st).await;
    if !live.is_empty() {
        if live.iter().any(|z| z.eq_ignore_ascii_case(&zone)) {
            return Ok(zone);
        }
        return Err(InputError(format!("Zone {zone:?} doesn't exist on the DNS server.")).into());
    }
    Ok(zone)
}

/// Creates a device for `mac` (which may never have connected) or, if the
/// MAC is already known, changes its hostname. Either way the hostname
/// becomes the device's override, so the sync engine publishes it as soon
/// as the client has an address, and the device is included in DNS sync.
pub async fn register_device(st: &AppState, actor: &str, input: &RegisterInput) -> Result<(device::Model, bool), AppError> {
    let mac = macaddr::parse(&input.mac).ok_or_else(|| InputError("Not a valid MAC address. Use e.g. aa:bb:cc:dd:ee:ff.".into()))?;
    let hostname = registry::sanitize_label(&input.hostname);
    if hostname.is_empty() {
        return Err(InputError("Enter a hostname (letters, digits and hyphens).".into()).into());
    }
    let zone = normalize_zone(st, &input.zone).await?;
    let os_name = input.os.trim().to_string();
    let desc = input.description.trim().to_string();
    if os_name.chars().count() > 100 || desc.chars().count() > 500 {
        return Err(InputError("OS is limited to 100 characters and the description to 500.".into()).into());
    }
    precheck_addressing(st, &mac, input).await?;

    let owner = if !input.owner.trim().is_empty() { Some(lookup_owner(st, &input.owner).await?) } else { None };

    let txn = st.conn.begin().await?;
    let existing = device::Entity::find().filter(device::Column::Mac.eq(&mac)).one(&txn).await?;
    let existed = existing.is_some();
    let mut dev = existing.unwrap_or_else(|| device::Model { mac: mac.clone(), ..Default::default() });
    if dev.identity_id.is_some() {
        txn.rollback().await.ok();
        return Err(InputError("That MAC is a member of an identity; its DNS name comes from the identity (Settings → Identities).".into()).into());
    }

    let previous = dev.effective_hostname().to_string();
    let previous_zone = dev.zone_override.clone();
    dev.zone_override = zone.clone();
    dev.os = os_name;
    dev.description = desc;
    if !existed {
        dev.hostname = hostname.clone();
    }
    dev.override_hostname = Some(hostname.clone());
    dev.excluded = false;
    dev.registered = true;
    dev.registered_by = actor.to_string();
    if let Some(owner) = &owner {
        apply_owner(&mut dev, owner);
    }

    let is_new = dev.id == 0;
    let mut active: device::ActiveModel = dev.into();
    active = active.reset_all();
    let dev = if is_new {
        active.id = sea_orm::ActiveValue::NotSet;
        match active.insert(&txn).await {
            Ok(d) => d,
            Err(e) => {
                txn.rollback().await.ok();
                if is_unique_violation(&e) {
                    return Err(InputError("That MAC was just registered by someone else; try again.".into()).into());
                }
                return Err(e.into());
            }
        }
    } else {
        active.update(&txn).await?
    };

    let mut detail = if existed {
        format!("re-registered: hostname {previous} -> {hostname}")
    } else {
        format!("registered before first connection as {hostname}")
    };
    if zone != previous_zone || (!existed && !zone.is_empty()) {
        detail += &format!(", zone {}", if zone.is_empty() { "automatic".to_string() } else { zone.clone() });
    }
    if let Some(owner) = &owner {
        detail += &format!(", owner {}", owner.username);
    }
    write_audit_event(&txn, &mac, actor, SyncEventAction::Register, detail, true).await?;
    txn.commit().await?;
    Ok((dev, existed))
}

async fn write_audit_event(txn: &DatabaseTransaction, mac: &str, actor: &str, action: SyncEventAction, detail: String, success: bool) -> Result<(), AppError> {
    use crate::db::sync_event;
    let actor = if actor.is_empty() { crate::db::SYSTEM_ACTOR } else { actor };
    let event = sync_event::ActiveModel {
        mac: Set(mac.to_string()),
        action: Set(action),
        detail: Set(detail),
        success: Set(success),
        actor: Set(actor.to_string()),
        created_at: Set(chrono::Utc::now()),
        ..Default::default()
    };
    event.insert(txn).await?;
    Ok(())
}

/// Rejects requested addressing that can't be applied, before anything is
/// saved, so the form can be corrected and resubmitted.
async fn precheck_addressing(st: &AppState, mac: &str, input: &RegisterInput) -> Result<(), AppError> {
    let mode = if input.mode.is_empty() { None } else { input.mode.parse::<AddressMode>().ok() };
    let mode = match mode {
        None if input.mode.is_empty() || input.mode == "dhcp" => return Ok(()),
        Some(AddressMode::Dhcp) => return Ok(()),
        Some(m @ (AddressMode::Reserved | AddressMode::Static)) => m,
        _ => return Err(InputError("Choose DHCP, DHCP reserved or static addressing.".into()).into()),
    };

    let dev = device::Entity::find().filter(device::Column::Mac.eq(mac)).one(&st.conn).await?.unwrap_or_else(|| device::Model { mac: mac.to_string(), ..Default::default() });
    if mode == AddressMode::Reserved && dev.controller_id == 0 {
        return Err(InputError(
            "A DHCP reservation is made on the device's UniFi console, so the device must connect once first. Register it as DHCP or static for now, then reserve its address from the device page.".into(),
        )
        .into());
    }
    validate_assigned_ip(st, &dev, mode, &input.ip).await
}

/// Reports whether `mode`/`ip` (from a form; a blank mode means "leave as
/// is") differs from `dev`'s current addressing.
pub fn addressing_changed(dev: &device::Model, mode: Option<AddressMode>, ip: &str) -> bool {
    let Some(mode) = mode else { return false };
    if mode != dev.address_mode {
        return true;
    }
    mode != AddressMode::Dhcp && ip != dev.assigned_ip
}

fn is_unique_violation(e: &DbErr) -> bool {
    let s = e.to_string().to_lowercase();
    s.contains("unique") || s.contains("duplicate")
}

fn apply_owner(dev: &mut device::Model, u: &directory::User) {
    dev.owner_username = u.username.clone();
    dev.owner_name = u.name.clone();
    dev.owner_email = u.email.clone();
}

fn clear_owner(dev: &mut device::Model) {
    dev.owner_username.clear();
    dev.owner_name.clear();
    dev.owner_email.clear();
}

/// Resolves `username` against the directory, so only real directory
/// users can be assigned.
pub async fn lookup_owner(st: &AppState, username: &str) -> Result<directory::User, AppError> {
    let Some(dir) = st.directory().await else {
        return Err(InputError("LDAP is not configured, so devices can't be assigned to users.".into()).into());
    };
    match tokio::time::timeout(Duration::from_secs(15), dir.lookup(username)).await {
        Ok(Ok(u)) => Ok(u),
        Ok(Err(e)) if e.downcast_ref::<NotFound>().is_some() => {
            Err(InputError(format!("No user {:?} in the directory.", username.trim())).into())
        }
        Ok(Err(e)) => {
            tracing::error!(username = %username, error = %e, "ldap lookup failed");
            Err(InputError(format!("Could not reach the directory: {e}")).into())
        }
        Err(_) => Err(InputError("Could not reach the directory: timed out".into()).into()),
    }
}

/// Sets (or, with a blank username, unassigns) one device's owner and
/// records the audit event, returning a message for the admin.
pub async fn assign_owner(st: &AppState, mut dev: device::Model, username: &str, actor: &str) -> Result<String, AppError> {
    if username.trim().is_empty() {
        if dev.owner_username.is_empty() {
            return Ok("No owner was set.".to_string());
        }
        let previous = dev.owner_username.clone();
        clear_owner(&mut dev);
        let mac = dev.mac.clone();
        crate::web::devices::save_device(st, dev.clone()).await?;
        st.log_audit(&mac, actor, SyncEventAction::Assign, format!("unassigned from {previous}"), true).await;
        return Ok(format!("Unassigned {mac}."));
    }
    let u = lookup_owner(st, username).await?;
    apply_owner(&mut dev, &u);
    let mac = dev.mac.clone();
    crate::web::devices::save_device(st, dev).await?;
    st.log_audit(&mac, actor, SyncEventAction::Assign, format!("assigned to {}", u.username), true).await;
    Ok(format!("Assigned {mac} to {}.", u.username))
}

// ---- HTML handlers ----

fn form_page(form_error: &str, input: &RegisterInput, reg_zones: Vec<String>) -> minijinja::Value {
    minijinja::context! {
        title => "Register device",
        form_mac => input.mac,
        form_host => input.hostname,
        form_zone => input.zone,
        form_os => input.os,
        form_desc => input.description,
        form_owner => input.owner,
        form_mode => input.mode,
        form_ip => input.ip,
        form_error => form_error,
        reg_zones => reg_zones,
    }
}

#[derive(Debug, Deserialize)]
pub struct RegisterQuery {
    #[serde(default)]
    pub mac: String,
}

pub async fn register_form(State(st): State<AppState>, Query(q): Query<RegisterQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let mut input = RegisterInput { mac: q.mac.clone(), ..Default::default() };
    if let Some(mac) = macaddr::parse(&q.mac) {
        if let Ok(Some(dev)) = device::Entity::find().filter(device::Column::Mac.eq(&mac)).one(&st.conn).await {
            input = RegisterInput {
                mac: dev.mac.clone(),
                hostname: dev.effective_hostname().to_string(),
                zone: dev.zone_override.clone(),
                os: dev.os.clone(),
                description: dev.description.clone(),
                owner: dev.owner_username.clone(),
                mode: dev.address_mode.to_string(),
                ip: dev.assigned_ip.clone(),
            };
        }
    }
    let reg_zones = zone_choices(&st).await;
    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! { ..form_page("", &input, reg_zones), ..minijinja::context!{ user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some() } };
    Ok(Html(st.templates.render("register", ctx)?))
}

pub async fn register_submit(State(st): State<AppState>, jar: PrivateCookieJar, Form(input): Form<RegisterInput>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let (dev, existed) = match register_device(&st, &actor, &input).await {
        Ok(r) => r,
        Err(AppError::Input(msg)) => {
            let reg_zones = zone_choices(&st).await;
            let (user, is_admin) = st.actor(&jar);
            let ctx = minijinja::context! { ..form_page(&msg, &input, reg_zones), ..minijinja::context!{ user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some() } };
            return Ok((axum::http::StatusCode::UNPROCESSABLE_ENTITY, Html(st.templates.render("register", ctx)?)).into_response());
        }
        Err(e) => return Err(e.into()),
    };

    let mode = input.mode.parse::<AddressMode>().ok();
    let mut flash = format!("Registered {} as {}. It gets its DNS record when it first connects.", dev.mac, dev.effective_hostname());
    let mut dev = dev;
    if addressing_changed(&dev, mode, &input.ip) {
        match change_addressing(&st, dev.clone(), mode.unwrap(), &input.ip, &actor).await {
            Ok((d, msg)) => {
                dev = d;
                flash += " ";
                flash += &msg;
            }
            Err(e) => flash += &format!(" Addressing not changed: {e:?}"),
        }
    }
    if existed {
        flash = format!("Updated {}: now {}.", dev.mac, dev.effective_hostname());
        if dev.controller_id != 0 {
            st.engine.kick();
            flash += " DNS updates within a few seconds.";
        }
    }
    Ok(Redirect::to(&with_flash(&device_url(dev.id), &flash)).into_response())
}

pub async fn user_search(State(st): State<AppState>, Query(q): Query<std::collections::HashMap<String, String>>) -> Result<Response, HtmlError> {
    let Some(dir) = st.directory().await else {
        return Ok((axum::http::StatusCode::NOT_FOUND, "LDAP is not configured").into_response());
    };
    let query = q.get("q").cloned().unwrap_or_default();
    let query = query.trim();
    let users = if query.len() >= 2 {
        match tokio::time::timeout(Duration::from_secs(10), dir.search(query)).await {
            Ok(Ok(u)) => u,
            _ => return Ok((axum::http::StatusCode::BAD_GATEWAY, "directory search failed").into_response()),
        }
    } else {
        vec![]
    };
    Ok(Json(users).into_response())
}

pub async fn set_owner(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, Form(form): Form<std::collections::HashMap<String, String>>) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let owner = form.get("owner").cloned().unwrap_or_default();
    let flash = match assign_owner(&st, dev.clone(), &owner, &actor).await {
        Ok(msg) => msg,
        Err(AppError::Input(msg)) => msg,
        Err(e) => return Err(e.into()),
    };
    Ok(Redirect::to(&with_flash(&device_url(dev.id), &flash)).into_response())
}

