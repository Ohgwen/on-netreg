//! The authenticated dashboard: viewing devices, editing hostname
//! overrides, excluding devices from DNS sync, forgetting devices,
//! triggering a manual sync, and viewing the sync/audit log.

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use chrono::NaiveDate;
use sea_orm::entity::prelude::*;
use sea_orm::{Condition, QueryOrder, QuerySelect};
use serde::Deserialize;

use crate::db::{self, device, identity, sync_event, unifi_controller, unifi_network, SyncEventAction};
use crate::web::redirect::{redirect_back, same_site_referer, with_flash};
use crate::web::views::{self, DeviceView};
use crate::web::{AppError, AppState, HtmlError};

/// The dashboard's device-list query filters, shared by the HTML dashboard
/// and the JSON API's device list.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeviceFilters {
    #[serde(default, rename = "q")]
    pub search: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub console: String,
    #[serde(default)]
    pub created_from: String,
    #[serde(default)]
    pub created_to: String,
    #[serde(default)]
    pub seen_from: String,
    #[serde(default)]
    pub seen_to: String,
}

fn parse_filter_date(v: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if v.is_empty() {
        return None;
    }
    let date = NaiveDate::parse_from_str(v, "%Y-%m-%d").ok()?;
    Some(chrono::DateTime::from_naive_utc_and_offset(date.and_hms_opt(0, 0, 0)?, chrono::Utc))
}

pub async fn filtered_devices(conn: &DatabaseConnection, f: &DeviceFilters) -> Result<Vec<device::Model>, AppError> {
    let mut query = device::Entity::find().order_by_asc(device::Column::Hostname);

    if !f.search.is_empty() {
        let like = f.search.clone();
        query = query.filter(
            Condition::any()
                .add(device::Column::Hostname.contains(&like))
                .add(device::Column::Mac.contains(&like))
                .add(device::Column::IpAddress.contains(&like))
                .add(device::Column::UnifiName.contains(&like))
                .add(device::Column::OwnerUsername.contains(&like))
                .add(device::Column::OwnerName.contains(&like))
                .add(device::Column::Description.contains(&like))
                .add(device::Column::Os.contains(&like)),
        );
    }
    if f.network == "none" {
        query = query.filter(device::Column::NetworkId.is_null());
    } else if let Ok(id) = f.network.parse::<u32>() {
        query = query.filter(device::Column::NetworkId.eq(id));
    }
    if !f.zone.is_empty() {
        query = query.filter(device::Column::Zone.eq(&f.zone));
    }
    if let Ok(id) = f.console.parse::<u32>() {
        query = query.filter(device::Column::ControllerId.eq(id));
    }
    if let Some(t) = parse_filter_date(&f.created_from) {
        query = query.filter(device::Column::CreatedAt.gte(t));
    }
    if let Some(t) = parse_filter_date(&f.created_to) {
        query = query.filter(device::Column::CreatedAt.lt(t + chrono::Duration::days(1)));
    }
    if let Some(t) = parse_filter_date(&f.seen_from) {
        query = query.filter(device::Column::LastSeen.gte(t));
    }
    if let Some(t) = parse_filter_date(&f.seen_to) {
        query = query.filter(device::Column::LastSeen.lt(t + chrono::Duration::days(1)));
    }

    Ok(query.all(conn).await?)
}

/// Looks up the Identity name for every non-nil identity_id among
/// `devices`, keyed by identity ID for cheap lookup while rendering.
pub async fn identity_names(conn: &DatabaseConnection, devices: &[device::Model]) -> Result<HashMap<u32, String>, AppError> {
    let ids: Vec<u32> = devices.iter().filter_map(|d| d.identity_id).collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let identities = identity::Entity::find().filter(identity::Column::Id.is_in(ids)).all(conn).await?;
    Ok(identities.into_iter().map(|i| (i.id, i.name)).collect())
}

pub async fn device_by_id(conn: &DatabaseConnection, id: u32) -> Result<device::Model, AppError> {
    device::Entity::find_by_id(id)
        .one(conn)
        .await?
        .ok_or_else(|| AppError::NotFound("device not found".into()))
}

pub fn device_url(id: u32) -> String {
    format!("/devices/{id}")
}

/// Updates a device's excluded flag and records the audit event.
pub async fn set_excluded(st: &AppState, mut dev: device::Model, excluded: bool, actor: &str) -> Result<device::Model, AppError> {
    dev.excluded = excluded;
    let mac = dev.mac.clone();
    let saved = save_device(st, dev).await?;
    let (action, detail) = if excluded {
        (SyncEventAction::Exclude, "excluded from DNS sync")
    } else {
        (SyncEventAction::Include, "re-included in DNS sync")
    };
    st.log_audit(&mac, actor, action, detail, true).await;
    Ok(saved)
}

/// Updates a device's managed flag and records the audit event. Managed is
/// only meaningful for a Static-addressed device.
pub async fn set_managed(st: &AppState, mut dev: device::Model, managed: bool, actor: &str) -> Result<device::Model, AppError> {
    if managed && dev.address_mode != db::AddressMode::Static {
        return Err(AppError::Input("Set this device to static addressing before marking it managed.".into()));
    }
    dev.managed = managed;
    let mac = dev.mac.clone();
    let saved = save_device(st, dev).await?;
    let detail = if managed {
        "marked managed (DNS published even when UniFi doesn't see it)"
    } else {
        "unmarked managed"
    };
    st.log_audit(&mac, actor, SyncEventAction::Managed, detail, true).await;
    Ok(saved)
}

/// A full-row save (GORM `Save()` equivalent): `Model::into()` alone marks
/// every field `Unchanged`, which would issue an empty-SET update.
pub async fn save_device(st: &AppState, dev: device::Model) -> Result<device::Model, AppError> {
    let active: device::ActiveModel = dev.into();
    Ok(active.reset_all().update(&st.conn).await?)
}

/// Removes a device and its aliases from the registry, taking down their
/// live DNS records first on a best-effort basis: the DB rows are always
/// removed regardless, but a failed live delete is returned as an error.
pub async fn forget_one(st: &AppState, dev: &device::Model, actor: &str) -> Result<(), AppError> {
    let mut dns_errs: Vec<String> = Vec::new();

    if dev.dns_record_synced && !dev.excluded && !dev.zone.is_empty() {
        match st.dns_client().await {
            Err(e) => {
                tracing::error!(mac = %dev.mac, error = ?e, "failed to build technitium client to forget device");
                dns_errs.push(format!("connecting to DNS server: {e:?}"));
            }
            Ok(dns) => {
                let domain = format!("{}.{}", dev.effective_hostname(), dev.zone);
                let result = dns
                    .delete_record(&crate::technitium::DeleteRecordRequest {
                        domain: domain.clone(),
                        zone: dev.zone.clone(),
                        r#type: "A".to_string(),
                        ip_address: dev.ip_address.clone(),
                        ..Default::default()
                    })
                    .await;
                if let Err(e) = result {
                    tracing::error!(mac = %dev.mac, domain = %domain, error = %e, "failed to delete DNS record for forgotten device");
                    dns_errs.push(format!("deleting A record {domain}: {e}"));
                }
            }
        }
    }

    let aliases = db::device_alias::Entity::find()
        .filter(db::device_alias::Column::DeviceId.eq(dev.id))
        .all(&st.conn)
        .await?;
    for a in &aliases {
        if a.synced {
            if let Err(e) = crate::web::aliases::delete_alias_record(st, a).await {
                tracing::error!(mac = %dev.mac, name = %a.synced_name, error = %e, "failed to delete CNAME for forgotten device");
                dns_errs.push(format!("deleting CNAME {}: {e}", a.synced_name));
            }
        }
    }
    db::device_alias::Entity::delete_many()
        .filter(db::device_alias::Column::DeviceId.eq(dev.id))
        .exec(&st.conn)
        .await?;

    device::Entity::delete_by_id(dev.id).exec(&st.conn).await?;
    st.log_audit(&dev.mac, actor, SyncEventAction::Forget, format!("forgot device {}", dev.effective_hostname()), dns_errs.is_empty()).await;

    if dns_errs.is_empty() {
        Ok(())
    } else {
        Err(AppError::BadGateway(dns_errs.join("; ")))
    }
}

// ---- HTML handlers ----

pub async fn dashboard(State(st): State<AppState>, Query(f): Query<DeviceFilters>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let devices = filtered_devices(&st.conn, &f).await?;
    let names = identity_names(&st.conn, &devices).await?;

    let consoles = unifi_controller::Entity::find().order_by_asc(unifi_controller::Column::Name).all(&st.conn).await?;
    let console_names: HashMap<u32, String> = consoles.iter().map(|c| (c.id, c.name.clone())).collect();
    let networks = unifi_network::Entity::find().order_by_asc(unifi_network::Column::Name).all(&st.conn).await?;
    let networks_by_id: HashMap<u32, unifi_network::Model> = networks.iter().cloned().map(|n| (n.id, n)).collect();

    let mut views: Vec<DeviceView> = Vec::with_capacity(devices.len());
    for d in devices {
        let identity_name = d.identity_id.and_then(|id| names.get(&id).cloned()).unwrap_or_default();
        let mut v = views::new_device_view(d, identity_name);
        v.controller_name = console_names.get(&v.device.controller_id).cloned().unwrap_or_default();
        if let Some(nid) = v.device.network_id {
            v.network = networks_by_id.get(&nid).cloned();
        }
        views.push(v);
    }

    let zones: Vec<String> = device::Entity::find()
        .filter(device::Column::Zone.ne(""))
        .select_only()
        .column(device::Column::Zone)
        .distinct()
        .order_by_asc(device::Column::Zone)
        .into_tuple()
        .all(&st.conn)
        .await?;

    let (user, is_admin) = st.actor(&jar);
    let network_options = views::select_options(
        &networks,
        &f.network,
        |n| n.id.to_string(),
        |n| if n.ip_subnet.is_empty() { n.name.clone() } else { format!("{} ({})", n.name, n.ip_subnet) },
    );
    let console_options = views::select_options(&consoles, &f.console, |c| c.id.to_string(), |c| c.name.clone());
    let zone_options = views::select_options(&zones, &f.zone, |z| z.clone(), |z| z.clone());

    let ctx = minijinja::context! {
        title => "Devices",
        devices => views,
        search => f.search,
        filter_network => f.network,
        filter_console => f.console,
        filter_zone => f.zone,
        filter_created_from => f.created_from,
        filter_created_to => f.created_to,
        filter_seen_from => f.seen_from,
        filter_seen_to => f.seen_to,
        network_options => network_options,
        console_options => console_options,
        zone_options => zone_options,
        user => user,
        is_admin => is_admin,
        ldap_enabled => st.directory.is_some(),
    };
    Ok(Html(st.templates.render("dashboard", ctx)?))
}

#[derive(Debug, Deserialize)]
pub struct FlashQuery {
    #[serde(default)]
    pub flash: String,
}

pub async fn device_detail(
    State(st): State<AppState>,
    Path(id): Path<u32>,
    Query(q): Query<FlashQuery>,
    jar: PrivateCookieJar,
) -> Result<Html<String>, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let events = sync_event::Entity::find()
        .filter(sync_event::Column::Mac.eq(&dev.mac))
        .order_by_desc(sync_event::Column::CreatedAt)
        .limit(200)
        .all(&st.conn)
        .await?;
    let events: Vec<_> = events.into_iter().map(views::new_event_view).collect();

    let identity_name = match dev.identity_id {
        Some(iid) => identity::Entity::find_by_id(iid).one(&st.conn).await?.map(|i| i.name).unwrap_or_default(),
        None => String::new(),
    };
    let aliases = crate::web::aliases::alias_views(&st.conn, &dev).await?;

    let mut view = views::new_device_view(dev.clone(), identity_name);
    if dev.controller_id != 0 {
        if let Some(ctrl) = unifi_controller::Entity::find_by_id(dev.controller_id).one(&st.conn).await? {
            view.controller_name = ctrl.name;
        }
    }
    if let Some(nid) = dev.network_id {
        view.network = unifi_network::Entity::find_by_id(nid).one(&st.conn).await?;
    }

    let (records, records_err) = match crate::web::records::device_records(&st, &dev, &aliases).await {
        Ok(r) => (r, String::new()),
        Err(e) => (vec![], e.to_string()),
    };
    let needs_repair = records.iter().any(|r| r.role == "address" && (r.missing || !r.matches));

    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => view.effective_hostname,
        device => view,
        aliases => aliases,
        events => events,
        dns_records => records,
        dns_records_error => records_err,
        record_needs_repair => needs_repair,
        flash => q.flash,
        user => user,
        is_admin => is_admin,
        ldap_enabled => st.directory.is_some(),
    };
    Ok(Html(st.templates.render("device", ctx)?))
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub actor: String,
}

pub async fn events(State(st): State<AppState>, Query(q): Query<EventsQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let mut query = sync_event::Entity::find().order_by_desc(sync_event::Column::CreatedAt).limit(200);
    if !q.mac.is_empty() {
        query = query.filter(sync_event::Column::Mac.eq(&q.mac));
    }
    if !q.actor.is_empty() {
        query = query.filter(sync_event::Column::Actor.eq(&q.actor));
    }
    let events = query.all(&st.conn).await?;
    let events: Vec<_> = events.into_iter().map(views::new_event_view).collect();

    let actors: Vec<String> = sync_event::Entity::find()
        .select_only()
        .column(sync_event::Column::Actor)
        .distinct()
        .order_by_asc(sync_event::Column::Actor)
        .into_tuple()
        .all(&st.conn)
        .await?;
    let actor_options = views::select_options(&actors, &q.actor, |a| a.clone(), |a| a.clone());

    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Sync Log",
        events => events,
        actor_options => actor_options,
        filter_mac => q.mac,
        filter_actor => q.actor,
        user => user,
        is_admin => is_admin,
        ldap_enabled => st.directory.is_some(),
    };
    Ok(Html(st.templates.render("events", ctx)?))
}

pub async fn trigger_sync(State(st): State<AppState>, jar: PrivateCookieJar) -> Response {
    let (actor, _) = st.actor(&jar);
    let (flash, success) = match tokio::time::timeout(Duration::from_secs(60), st.engine.run_once()).await {
        Ok(Ok(())) => ("Sync completed.".to_string(), true),
        Ok(Err(e)) => (format!("Sync failed: {e}"), false),
        Err(_) => ("Sync failed: timed out".to_string(), false),
    };
    st.log_audit("", &actor, SyncEventAction::ManualSync, &flash, success).await;
    Redirect::to(&with_flash("/", &flash)).into_response()
}

/// Rewrites PTR records that don't name the host netreg currently
/// publishes at that address.
pub async fn repair_ptrs(State(st): State<AppState>, jar: PrivateCookieJar) -> Response {
    let (actor, _) = st.actor(&jar);
    match st.engine.repair_ptrs().await {
        Err(e) => {
            let flash = format!("Reverse DNS repair failed: {e}");
            st.log_audit("", &actor, SyncEventAction::Ptr, &flash, false).await;
            Redirect::to(&with_flash("/", &flash)).into_response()
        }
        Ok(report) => {
            let mut flash = format!("Reverse DNS: checked {}, fixed {}.", report.checked, report.fixed.len());
            if !report.fixed.is_empty() {
                flash += " ";
                flash += &summarize(&report.fixed, 5);
            }
            if !report.conflicts.is_empty() {
                flash += &format!(" Skipped {} shared address(es): {}", report.conflicts.len(), summarize(&report.conflicts, 3));
            }
            if !report.errors.is_empty() {
                flash += &format!(" {} failed: {}", report.errors.len(), summarize(&report.errors, 2));
            }
            st.log_audit("", &actor, SyncEventAction::Ptr, &flash, report.errors.is_empty()).await;
            Redirect::to(&with_flash("/", &flash)).into_response()
        }
    }
}

/// Recreates any address (A) record netreg believes it has already
/// published but that Technitium's live state doesn't actually hold.
pub async fn repair_records(State(st): State<AppState>, jar: PrivateCookieJar) -> Response {
    let (actor, _) = st.actor(&jar);
    match st.engine.repair_records().await {
        Err(e) => {
            let flash = format!("DNS record repair failed: {e}");
            st.log_audit("", &actor, SyncEventAction::Repair, &flash, false).await;
            Redirect::to(&with_flash("/", &flash)).into_response()
        }
        Ok(report) => {
            let mut flash = format!("DNS records: checked {}, fixed {}.", report.checked, report.fixed.len());
            if !report.fixed.is_empty() {
                flash += " ";
                flash += &summarize(&report.fixed, 5);
            }
            if !report.errors.is_empty() {
                flash += &format!(" {} failed: {}", report.errors.len(), summarize(&report.errors, 2));
            }
            st.log_audit("", &actor, SyncEventAction::Repair, &flash, report.errors.is_empty()).await;
            Redirect::to(&with_flash("/", &flash)).into_response()
        }
    }
}

pub async fn repair_device_record(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let (flash, success) = match st.engine.repair_device_record(&dev.mac).await {
        Ok(()) => ("DNS record repaired.".to_string(), true),
        Err(e) if e.downcast_ref::<crate::sync::ErrNothingToRepair>().is_some() => {
            ("DNS record already matched; nothing to repair.".to_string(), true)
        }
        Err(e) => (format!("DNS record repair failed: {e}"), false),
    };
    st.log_audit(&dev.mac, &actor, SyncEventAction::Repair, &flash, success).await;
    Ok(Redirect::to(&with_flash(&device_url(dev.id), &flash)).into_response())
}

fn summarize(items: &[String], n: usize) -> String {
    if items.len() <= n {
        format!("{}.", items.join("; "))
    } else {
        format!("{}; and {} more.", items[..n].join("; "), items.len() - n)
    }
}

#[derive(Debug, Deserialize)]
pub struct OverrideForm {
    #[serde(default)]
    pub hostname: String,
}

pub async fn set_override(
    State(st): State<AppState>,
    Path(id): Path<u32>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Form(form): Form<OverrideForm>,
) -> Result<Response, HtmlError> {
    let mut dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);

    let detail = if form.hostname.is_empty() {
        dev.override_hostname = None;
        "cleared hostname override".to_string()
    } else {
        dev.override_hostname = Some(form.hostname.clone());
        format!("set hostname override to {}", form.hostname)
    };
    dev.dns_record_synced = false;

    let mac = dev.mac.clone();
    save_device(&st, dev).await?;
    st.log_audit(&mac, &actor, SyncEventAction::Override, detail, true).await;
    st.engine.kick();
    Ok(redirect_back(&headers, "/", "").into_response())
}

pub async fn toggle_exclude(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, headers: HeaderMap) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    set_excluded(&st, dev.clone(), !dev.excluded, &actor).await?;
    Ok(redirect_back(&headers, "/", "").into_response())
}

pub async fn toggle_managed(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, headers: HeaderMap) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    match set_managed(&st, dev.clone(), !dev.managed, &actor).await {
        Ok(_) => Ok(redirect_back(&headers, "/", "").into_response()),
        Err(AppError::Input(msg)) => Ok(redirect_back(&headers, "/", &msg).into_response()),
        Err(e) => Err(e.into()),
    }
}

pub async fn forget_device(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, headers: HeaderMap) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    forget_one(&st, &dev, &actor).await?;

    // The device's own page no longer exists, so only a listing is a
    // sensible place to go back to.
    if let Some(back) = same_site_referer(&headers) {
        if !back.starts_with(&device_url(dev.id)) {
            return Ok(redirect_back(&headers, "/", "").into_response());
        }
    }
    Ok(Redirect::to("/").into_response())
}

#[derive(Debug, Deserialize)]
pub struct BulkForm {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub ids: Vec<u32>,
    #[serde(default)]
    pub owner: String,
}

/// Applies one action (include/exclude/forget/assign/unassign) to every
/// device ID posted from the dashboard's bulk-select checkboxes.
pub async fn bulk_action(
    State(st): State<AppState>,
    jar: PrivateCookieJar,
    headers: HeaderMap,
    Form(form): Form<BulkForm>,
) -> Result<Response, HtmlError> {
    if form.ids.is_empty() {
        return Ok(Redirect::to(&with_flash("/", "No devices selected.")).into_response());
    }
    let (actor, _) = st.actor(&jar);

    let bulk_owner = form.owner.trim().to_string();
    if form.action == "assign" {
        if bulk_owner.is_empty() {
            return Ok(Redirect::to(&with_flash("/", "Enter a username to assign.")).into_response());
        }
        if let Err(e) = crate::web::register::lookup_owner(&st, &bulk_owner).await {
            return Ok(Redirect::to(&with_flash("/", &e.to_string())).into_response());
        }
    }

    let mut count = 0;
    for id in &form.ids {
        let Ok(Some(dev)) = device::Entity::find_by_id(*id).one(&st.conn).await else { continue };
        let ok = match form.action.as_str() {
            "include" => set_excluded(&st, dev, false, &actor).await.is_ok(),
            "exclude" => set_excluded(&st, dev, true, &actor).await.is_ok(),
            "forget" => forget_one(&st, &dev, &actor).await.is_ok(),
            "assign" => crate::web::register::assign_owner(&st, dev, &bulk_owner, &actor).await.is_ok(),
            "unassign" => crate::web::register::assign_owner(&st, dev, "", &actor).await.is_ok(),
            _ => false,
        };
        if ok {
            count += 1;
        }
    }

    let flash = format!("Bulk {} applied to {count} device(s).", form.action);
    Ok(redirect_back(&headers, "/", &flash).into_response())
}
