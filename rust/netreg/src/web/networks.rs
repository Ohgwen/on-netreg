//! Manages UniFi-imported and manually-added networks, their zone
//! mappings, and the raw DNS records shown on a network's page.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::Duration;

use axum::extract::{Form, Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use ipnet::Ipv4Net;
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, QueryOrder, QuerySelect, TransactionTrait};
use serde::Deserialize;

use crate::db::{device, device_alias, identity, unifi_controller, unifi_network, SyncEventAction};
use crate::technitium::{self, AddRecordRequest, DnsRecord};
use crate::web::devices::FlashQuery;
use crate::web::redirect::with_flash;
use crate::web::register::valid_zone_name;
use crate::web::views::{self, device_lite, div_hours_display, fmt_duration_secs, NetworkPage, NetworkRecordView, NetworkView};
use crate::web::{AppError, AppState, HtmlError, InputError};

/// The record types the network page can add.
const RECORD_TYPES: &[&str] = &["A", "AAAA", "CNAME", "TXT", "PTR"];

fn network_url(id: u32) -> String {
    format!("/settings/networks/{id}")
}

async fn network_by_id(conn: &DatabaseConnection, id: u32) -> Result<unifi_network::Model, AppError> {
    unifi_network::Entity::find_by_id(id).one(conn).await?.ok_or_else(|| AppError::NotFound("network not found".into()))
}

/// Decorates networks with their controller, device count and effective
/// zone.
pub async fn network_views(st: &AppState, networks: Vec<unifi_network::Model>) -> Result<Vec<NetworkView>, AppError> {
    let controllers = unifi_controller::Entity::find().all(&st.conn).await?;
    let by_id: HashMap<u32, unifi_controller::Model> = controllers.into_iter().map(|c| (c.id, c)).collect();
    let app_settings = crate::settings::load_app(&st.conn, &st.cfg).await.map_err(AppError::Internal)?;

    let counts: Vec<(Option<u32>, i64)> = device::Entity::find()
        .select_only()
        .column(device::Column::NetworkId)
        .column_as(device::Column::Id.count(), "n")
        .filter(device::Column::NetworkId.is_not_null())
        .group_by(device::Column::NetworkId)
        .into_tuple()
        .all(&st.conn)
        .await?;
    let count_by_id: HashMap<u32, i64> = counts.into_iter().filter_map(|(id, n)| id.map(|id| (id, n))).collect();

    Ok(networks
        .into_iter()
        .map(|n| {
            let device_count = count_by_id.get(&n.id).copied().unwrap_or(0);
            let ctrl = by_id.get(&n.controller_id);
            let controller_name = ctrl.map(|c| c.name.clone()).unwrap_or_default();
            let (effective_zone, zone_source) = if !n.zone.is_empty() {
                (n.zone.clone(), "network".to_string())
            } else if let Some(c) = ctrl.filter(|c| !c.default_zone.is_empty()) {
                (c.default_zone.clone(), "controller default".to_string())
            } else {
                (app_settings.default_zone.clone(), "default".to_string())
            };
            let dhcp_lease_display = fmt_duration_secs(n.dhcp_lease_time_seconds as i64);
            let lease_hours_display = div_hours_display(n.dhcp_lease_time_seconds);
            NetworkView { network: n, controller_name, device_count, effective_zone, zone_source, dhcp_lease_display, lease_hours_display }
        })
        .collect())
}

pub async fn networks_page(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let networks = unifi_network::Entity::find()
        .order_by_desc(unifi_network::Column::Manual)
        .order_by_asc(unifi_network::Column::ControllerId)
        .order_by_asc(unifi_network::Column::Name)
        .all(&st.conn)
        .await?;
    let views = network_views(&st, networks).await?;
    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · Networks",
        network_views => views,
        zone_names => crate::web::settings::live_zone_names(&st).await,
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_networks", ctx)?))
}

/// A manual network's editable fields, validated.
#[derive(Debug, Clone, Default)]
pub struct NetworkForm {
    pub name: String,
    pub subnet: String,
    pub zone: String,
    pub vlan: i32,
    pub lease_seconds: i32,
}

#[derive(Debug, Deserialize, Default)]
pub struct NetworkFormRaw {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub subnet: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub vlan: String,
    #[serde(default)]
    pub lease_hours: String,
}

pub async fn parse_network_form(st: &AppState, form: &NetworkFormRaw, self_id: u32) -> Result<NetworkForm, AppError> {
    let mut f = NetworkForm {
        name: form.name.trim().to_string(),
        subnet: form.subnet.trim().to_string(),
        zone: form.zone.trim().to_lowercase().trim_end_matches('.').to_string(),
        ..Default::default()
    };
    if f.name.is_empty() {
        return Err(InputError("Enter a name for the network.".into()).into());
    }
    let subnet = Ipv4Net::from_str(&f.subnet).map_err(|_| InputError(format!("{:?} is not an IPv4 subnet; use CIDR notation such as 10.0.20.0/24.", f.subnet)))?;
    if !f.zone.is_empty() && !valid_zone_name(&f.zone) {
        return Err(InputError("Not a valid zone name.".into()).into());
    }
    let vlan_raw = form.vlan.trim();
    if !vlan_raw.is_empty() {
        f.vlan = vlan_raw.parse().map_err(|_| InputError("VLAN must be a number from 0 to 4094.".into()))?;
        if f.vlan < 0 || f.vlan > 4094 {
            return Err(InputError("VLAN must be a number from 0 to 4094.".into()).into());
        }
    }
    let lease_raw = form.lease_hours.trim();
    if !lease_raw.is_empty() {
        let hours: f64 = lease_raw.parse().map_err(|_| InputError("DHCP lease time must be a number of hours.".into()))?;
        if hours < 0.0 {
            return Err(InputError("DHCP lease time must be a number of hours.".into()).into());
        }
        f.lease_seconds = (hours * 3600.0) as i32;
    }

    // The same range defined twice by hand would make which one a device
    // lands on arbitrary.
    let manual = unifi_network::Entity::find()
        .filter(unifi_network::Column::Manual.eq(true))
        .filter(unifi_network::Column::Id.ne(self_id))
        .all(&st.conn)
        .await?;
    for m in manual {
        if let Ok(other) = Ipv4Net::from_str(&m.ip_subnet) {
            if other.network() == subnet.network() && other.prefix_len() == subnet.prefix_len() {
                return Err(InputError(format!("{subnet} is already defined as {:?}.", m.name)).into());
            }
        }
    }
    Ok(f)
}

pub async fn add_network(State(st): State<AppState>, jar: PrivateCookieJar, Form(raw): Form<NetworkFormRaw>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let f = match parse_network_form(&st, &raw, 0).await {
        Ok(f) => f,
        Err(AppError::Input(msg)) => return Ok(Redirect::to(&with_flash("/settings/networks", &msg)).into_response()),
        Err(e) => return Err(e.into()),
    };
    let n = create_network(&st, &f, &actor).await?;
    let subnet = n.ip_subnet.clone();
    Ok(Redirect::to(&with_flash(&network_url(n.id), &format!("Network added. Devices in {subnet} move onto it within a few seconds."))).into_response())
}

/// Saves a new manual network from `f` and records the audit event.
pub async fn create_network(st: &AppState, f: &NetworkForm, actor: &str) -> Result<unifi_network::Model, AppError> {
    let active = unifi_network::ActiveModel {
        unifi_network_id: Set(manual_network_id()),
        manual: Set(true),
        name: Set(f.name.clone()),
        ip_subnet: Set(f.subnet.clone()),
        vlan: Set(f.vlan),
        dhcp_lease_time_seconds: Set(f.lease_seconds),
        zone: Set(f.zone.clone()),
        ..Default::default()
    };
    let n = active.insert(&st.conn).await?;
    st.log_audit("", actor, SyncEventAction::Network, format!("added network {:?} ({})", n.name, n.ip_subnet), true).await;
    st.engine.kick();
    Ok(n)
}

/// Makes the placeholder UniFi id a manual network needs to be unique in
/// the (controller, UniFi id) index.
fn manual_network_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    format!("manual:{}", hex::encode(b))
}

pub async fn edit_network(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, Form(raw): Form<NetworkFormRaw>) -> Result<Response, HtmlError> {
    let mut n = network_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    if !n.manual {
        let zone = raw.zone.trim().to_lowercase().trim_end_matches('.').to_string();
        if !zone.is_empty() && !valid_zone_name(&zone) {
            return Ok(Redirect::to(&with_flash(&network_url(n.id), "Not a valid zone name.")).into_response());
        }
        n.zone = zone;
    } else {
        match parse_network_form(&st, &raw, n.id).await {
            Ok(f) => {
                n.name = f.name;
                n.ip_subnet = f.subnet;
                n.vlan = f.vlan;
                n.dhcp_lease_time_seconds = f.lease_seconds;
                n.zone = f.zone;
            }
            Err(AppError::Input(msg)) => return Ok(Redirect::to(&with_flash(&network_url(n.id), &msg)).into_response()),
            Err(e) => return Err(e.into()),
        }
    }
    let n = save_network(&st, n, &actor).await?;
    Ok(Redirect::to(&with_flash(&network_url(n.id), "Network saved. DNS follows within a few seconds.")).into_response())
}

/// Persists `n` (already updated by the caller) and records the audit
/// event.
pub async fn save_network(st: &AppState, n: unifi_network::Model, actor: &str) -> Result<unifi_network::Model, AppError> {
    let (name, subnet, zone) = (n.name.clone(), n.ip_subnet.clone(), n.zone.clone());
    let active: unifi_network::ActiveModel = n.into();
    let n = active.reset_all().update(&st.conn).await?;
    st.log_audit("", actor, SyncEventAction::Network, format!("updated network {name:?} ({subnet}, zone {})", if zone.is_empty() { "automatic".to_string() } else { zone }), true).await;
    st.engine.kick();
    Ok(n)
}

pub async fn delete_network(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let n = network_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    if !n.manual {
        return Ok(Redirect::to(&with_flash(&network_url(n.id), "Networks imported from UniFi can't be deleted here; remove them on the controller.")).into_response());
    }
    let name = n.name.clone();
    remove_network(&st, n, &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/networks", &format!("Deleted {name:?}."))).into_response())
}

/// Deletes a manual network, clearing its devices' network_id, and
/// records the audit event.
pub async fn remove_network(st: &AppState, n: unifi_network::Model, actor: &str) -> Result<(), AppError> {
    let txn = st.conn.begin().await?;
    device::Entity::update_many()
        .col_expr(device::Column::NetworkId, sea_orm::sea_query::Expr::value(sea_orm::Value::from(None::<u32>)))
        .filter(device::Column::NetworkId.eq(n.id))
        .exec(&txn)
        .await?;
    let (name, subnet, id) = (n.name.clone(), n.ip_subnet.clone(), n.id);
    unifi_network::Entity::delete_by_id(id).exec(&txn).await?;
    txn.commit().await?;
    st.log_audit("", actor, SyncEventAction::Network, format!("deleted network {name:?} ({subnet})"), true).await;
    st.engine.kick();
    Ok(())
}

pub async fn network_detail(State(st): State<AppState>, Path(id): Path<u32>, Query(q): Query<HashMap<String, String>>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let n = network_by_id(&st.conn, id).await?;
    let views = network_views(&st, vec![n.clone()]).await?;
    let mut page = NetworkPage { show_all: q.get("all").map(String::as_str) == Some("1"), ..Default::default() };
    let devices = device::Entity::find().filter(device::Column::NetworkId.eq(n.id)).order_by_asc(device::Column::Hostname).all(&st.conn).await?;
    page.devices = devices.into_iter().map(device_lite).collect();
    page.zone = views[0].effective_zone.clone();
    page.network = Some(views[0].clone());
    load_network_records(&st, &mut page).await;
    page.zone_names = crate::web::settings::live_zone_names(&st).await;

    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => format!("Settings · Network {}", n.name),
        page => page,
        flash => q.get("flash").cloned().unwrap_or_default(),
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_network", ctx)?))
}

/// Indexes everything netreg publishes, to tell which records on a
/// network page it manages and which device sits at an address.
struct RecordOwners {
    managed: HashMap<String, String>,
    by_ip: HashMap<String, device::Model>,
}

fn record_key(rtype: &str, name: &str, value: &str) -> String {
    let norm = |s: &str| s.trim_end_matches('.').to_lowercase();
    format!("{} {} {}", rtype.to_uppercase(), norm(name), norm(value))
}

async fn load_record_owners(conn: &DatabaseConnection) -> Result<RecordOwners, AppError> {
    let mut o = RecordOwners { managed: HashMap::new(), by_ip: HashMap::new() };
    let devices = device::Entity::find().all(conn).await?;
    for d in &devices {
        if !d.ip_address.is_empty() {
            o.by_ip.insert(d.ip_address.clone(), d.clone());
        }
        if d.dns_record_synced && !d.zone.is_empty() && !d.ip_address.is_empty() {
            o.managed.insert(record_key("A", &format!("{}.{}", d.hostname, d.zone), &d.ip_address), format!("device {}", d.effective_hostname()));
        }
    }
    let aliases = device_alias::Entity::find().filter(device_alias::Column::Synced.eq(true)).all(conn).await?;
    for a in aliases {
        o.managed.insert(record_key("CNAME", &a.synced_name, &a.synced_target), "alias".to_string());
    }
    let identities = identity::Entity::find().filter(identity::Column::DnsRecordSynced.eq(true)).all(conn).await?;
    for i in identities {
        o.managed.insert(record_key("A", &format!("{}.{}", i.synced_hostname, i.zone), &i.ip_address), format!("identity {}", i.effective_hostname()));
    }
    Ok(o)
}

/// Fills `page`'s forward records (from its zone) and reverse records
/// (PTRs for addresses in its subnet). Failures are shown on the page
/// rather than failing it.
async fn load_network_records(st: &AppState, page: &mut NetworkPage) {
    let client = match st.dns_client().await {
        Ok(c) => c,
        Err(e) => {
            page.records_error = format!("Technitium is not configured: {e:?}");
            return;
        }
    };
    let owners = match load_record_owners(&st.conn).await {
        Ok(o) => o,
        Err(e) => {
            page.records_error = e.to_string();
            return;
        }
    };
    let network = page.network.as_ref().unwrap();
    let subnet = Ipv4Net::from_str(&network.network.ip_subnet).ok();
    let in_subnet = |ip: &str| -> bool {
        match (subnet, Ipv4Addr::from_str(ip)) {
            (Some(s), Ok(ip)) => s.contains(&ip),
            _ => false,
        }
    };

    let annotate = |rec: DnsRecord, zone: &str, owners: &RecordOwners| -> NetworkRecordView {
        let value = rec.value();
        let managed_by = owners.managed.get(&record_key(&rec.r#type, &rec.name, &value)).cloned().unwrap_or_default();
        let mut ip = value.clone();
        if rec.r#type.eq_ignore_ascii_case("PTR") {
            if let Some(parsed) = technitium::reverse_ip(&rec.name) {
                ip = parsed.to_string();
            }
        }
        let (device_id, device_name) = match owners.by_ip.get(&ip) {
            Some(d) => (Some(d.id), d.effective_hostname().to_string()),
            None => (None, String::new()),
        };
        let deletable = rec.deletable();
        let modified_display = rec.modified().and_then(views::fmt_dt);
        let last_used_display = rec.last_used().and_then(views::fmt_dt);
        NetworkRecordView { record: rec, zone: zone.to_string(), device_id, device_name, managed_by, value, deletable, modified_display, last_used_display }
    };

    if page.zone.is_empty() {
        page.records_error = "This network has no zone, so it has no forward records. Set a zone below.".to_string();
    } else {
        match tokio::time::timeout(Duration::from_secs(15), client.zone_records(&page.zone)).await {
            Ok(Ok(records)) => {
                let mut local = std::collections::HashSet::new();
                for rec in &records {
                    if rec.r#type.eq_ignore_ascii_case("A") && in_subnet(&rec.value()) {
                        local.insert(rec.name.to_lowercase());
                    }
                }
                for rec in records {
                    let show = page.show_all
                        || match rec.r#type.to_uppercase().as_str() {
                            "A" => in_subnet(&rec.value()),
                            "CNAME" => local.contains(&rec.value().trim_end_matches('.').to_lowercase()),
                            _ => false,
                        };
                    if show {
                        page.forward.push(annotate(rec, &page.zone, &owners));
                    }
                }
                sort_records(&mut page.forward);
            }
            Ok(Err(e)) => page.records_error = format!("Couldn't list records in {}: {e}", page.zone),
            Err(_) => page.records_error = format!("Couldn't list records in {}: timed out", page.zone),
        }
    }

    let Some(subnet) = subnet else { return };
    let reverse = match reverse_domain(subnet) {
        Ok(r) => r,
        Err(e) => {
            page.reverse_error = e;
            return;
        }
    };
    match tokio::time::timeout(Duration::from_secs(15), client.get_records(&reverse, "", true)).await {
        Ok(Ok(records)) => {
            for rec in records {
                if !rec.r#type.eq_ignore_ascii_case("PTR") {
                    continue;
                }
                if let Some(ip) = technitium::reverse_ip(&rec.name) {
                    if let IpAddr::V4(ip4) = ip {
                        if subnet.contains(&ip4) {
                            page.reverse.push(annotate(rec, "", &owners));
                        }
                    }
                }
            }
            page.reverse.sort_by(|a, b| {
                let ip_a = technitium::reverse_ip(&a.record.name);
                let ip_b = technitium::reverse_ip(&b.record.name);
                ip_a.cmp(&ip_b)
            });
        }
        Ok(Err(e)) => page.reverse_error = format!("No reverse zone covers {subnet} ({e})."),
        Err(_) => page.reverse_error = format!("No reverse zone covers {subnet} (timed out)."),
    }
}

fn sort_records(records: &mut [NetworkRecordView]) {
    records.sort_by(|a, b| {
        if a.record.r#type != b.record.r#type {
            return a.record.r#type.cmp(&b.record.r#type);
        }
        if a.record.r#type.eq_ignore_ascii_case("A") {
            let ip_a = Ipv4Addr::from_str(&a.value).ok();
            let ip_b = Ipv4Addr::from_str(&b.value).ok();
            ip_a.cmp(&ip_b)
        } else {
            a.record.name.cmp(&b.record.name)
        }
    });
}

/// The in-addr.arpa name covering `subnet` at octet granularity (a /20 is
/// listed through its /16), used to find the reverse zone holding the
/// subnet's PTRs.
fn reverse_domain(subnet: Ipv4Net) -> Result<String, String> {
    let ip = subnet.network().octets();
    let ones = subnet.prefix_len();
    let mut octets = (ones / 8) as usize;
    if octets == 0 {
        return Err("subnet is too large to list reverse records for".to_string());
    }
    if octets > 3 {
        octets = 3;
    }
    let mut parts: Vec<String> = (0..octets).rev().map(|i| ip[i as usize].to_string()).collect();
    parts.push("in-addr.arpa".to_string());
    Ok(parts.join("."))
}

/// Sets `network`'s zone to `zone`, or -- if `new_zone` is set -- creates
/// `new_zone` on the Technitium server first and uses that. Records the
/// audit event and kicks a sync.
pub async fn apply_network_zone(st: &AppState, mut network: unifi_network::Model, zone: &str, new_zone: &str, actor: &str) -> Result<unifi_network::Model, AppError> {
    let zone = if !new_zone.is_empty() {
        let client = st.dns_client().await.map_err(|e| AppError::Internal(anyhow::anyhow!("zone creation failed: {e:?}")))?;
        tokio::time::timeout(Duration::from_secs(15), client.create_zone(new_zone, "Primary"))
            .await
            .map_err(|_| AppError::Internal(anyhow::anyhow!("zone creation failed: timed out")))?
            .map_err(|e| AppError::Internal(anyhow::anyhow!("zone creation failed: {e}")))?;
        new_zone.to_string()
    } else {
        zone.to_string()
    };
    network.zone = zone.clone();
    let name = network.name.clone();
    let active: unifi_network::ActiveModel = network.into();
    let network = active.reset_all().update(&st.conn).await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("set network {name:?} zone to {zone:?}"), true).await;
    st.engine.kick();
    Ok(network)
}

// ---- Records ----

#[derive(Debug, Deserialize, Default)]
pub struct AddRecordForm {
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub ttl: String,
    #[serde(default)]
    pub ptr: Option<String>,
}

pub async fn add_network_record(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, Form(form): Form<AddRecordForm>) -> Result<Response, HtmlError> {
    let n = network_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let views = network_views(&st, vec![n.clone()]).await?;
    let req = match build_record_request(&n, &views[0].effective_zone, &form) {
        Ok(r) => r,
        Err(AppError::Input(msg)) => return Ok(Redirect::to(&with_flash(&network_url(n.id), &msg)).into_response()),
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = publish_network_record(&st, &req, &actor).await {
        return Ok(Redirect::to(&with_flash(&network_url(n.id), &format!("DNS server refused the record: {e:?}"))).into_response());
    }
    Ok(Redirect::to(&with_flash(&network_url(n.id), &format!("Added {} record {}.", req.r#type, req.domain))).into_response())
}

/// Writes `req` to Technitium and records the audit event either way.
pub async fn publish_network_record(st: &AppState, req: &AddRecordRequest, actor: &str) -> Result<(), AppError> {
    let value = format!("{}{}{}{}", req.ip_address, req.cname, req.ptr_name, req.text);
    let detail = format!("added {} {} -> {}", req.r#type, req.domain, value);
    let result = async {
        let client = st.dns_client().await?;
        tokio::time::timeout(Duration::from_secs(15), client.add_record(req)).await.map_err(|_| AppError::Internal(anyhow::anyhow!("timed out")))?.map_err(AppError::Internal)
    }
    .await;
    if let Err(e) = &result {
        st.log_audit("", actor, SyncEventAction::DnsRecord, format!("{detail}: {e:?}"), false).await;
    } else {
        st.log_audit("", actor, SyncEventAction::DnsRecord, detail, true).await;
    }
    result
}

/// Validates the add-record form for network `n`, whose forward zone is
/// `zone`. Names are relative to the zone ("@" or blank for the zone
/// apex) unless already inside it; a PTR's name is the IP address it
/// reverses, which must be in the network's subnet, as must an A record's
/// address.
pub fn build_record_request(n: &unifi_network::Model, zone: &str, form: &AddRecordForm) -> Result<AddRecordRequest, AppError> {
    let rtype = form.r#type.trim().to_uppercase();
    let name = form.name.trim().to_lowercase().trim_end_matches('.').to_string();
    let value = form.value.trim().to_string();
    let mut req = AddRecordRequest { r#type: rtype.clone(), zone: zone.to_string(), ..Default::default() };
    let ttl_raw = form.ttl.trim();
    if !ttl_raw.is_empty() {
        let t: i32 = ttl_raw.parse().map_err(|_| InputError("TTL must be a whole number of seconds.".into()))?;
        if t < 0 {
            return Err(InputError("TTL must be a whole number of seconds.".into()).into());
        }
        req.ttl = t;
    }
    if value.is_empty() {
        return Err(InputError("Enter the record's value.".into()).into());
    }
    let subnet = Ipv4Net::from_str(&n.ip_subnet).ok();
    let in_subnet = |ip: Ipv4Addr| subnet.map(|s| s.contains(&ip)).unwrap_or(true);

    if rtype == "PTR" {
        let ip = Ipv4Addr::from_str(&name).map_err(|_| InputError("For a PTR record, enter the IPv4 address it reverses as the name.".into()))?;
        if !in_subnet(ip) {
            return Err(InputError(format!("{ip} is outside {}.", n.ip_subnet)).into());
        }
        let reverse = technitium::reverse_name(&ip.to_string()).map_err(|e| InputError(e.to_string()))?;
        req.domain = reverse;
        req.zone = String::new();
        req.ptr_name = value.trim_end_matches('.').to_string();
        return Ok(req);
    }

    if zone.is_empty() {
        return Err(InputError("This network has no zone to add records to; set one first.".into()).into());
    }
    if name.is_empty() || name == "@" {
        req.domain = zone.to_string();
    } else if name == zone || name.ends_with(&format!(".{zone}")) {
        req.domain = name.clone();
    } else {
        req.domain = format!("{name}.{zone}");
    }
    let label = req.domain.trim_end_matches(zone).trim_end_matches('.').to_string();
    if !label.is_empty() && registry_sanitize_mismatch(&label) && !label.starts_with('_') {
        return Err(InputError(format!("{name:?} is not a valid name.")).into());
    }

    match rtype.as_str() {
        "A" => {
            let ip = Ipv4Addr::from_str(&value).map_err(|_| InputError(format!("{value:?} is not an IPv4 address.")))?;
            if !in_subnet(ip) {
                return Err(InputError(format!("{ip} is outside {}.", n.ip_subnet)).into());
            }
            req.ip_address = ip.to_string();
            if form.ptr.is_some() {
                req.ptr = true;
                req.create_ptr_zone = true;
            }
        }
        "AAAA" => {
            let ip = IpAddr::from_str(&value).ok().filter(|ip| matches!(ip, IpAddr::V6(_)));
            let Some(ip) = ip else { return Err(InputError(format!("{value:?} is not an IPv6 address.")).into()) };
            req.ip_address = ip.to_string();
            if form.ptr.is_some() {
                req.ptr = true;
                req.create_ptr_zone = true;
            }
        }
        "CNAME" => {
            if req.domain == zone {
                return Err(InputError("A zone's apex can't be a CNAME.".into()).into());
            }
            req.cname = value.to_lowercase().trim_end_matches('.').to_string();
        }
        "TXT" => req.text = value,
        _ => return Err(InputError(format!("Choose one of {}.", RECORD_TYPES.join(", "))).into()),
    }
    Ok(req)
}

fn registry_sanitize_mismatch(label: &str) -> bool {
    crate::registry::sanitize_label(label) != label
}

pub async fn delete_network_record(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, Form(form): Form<HashMap<String, String>>) -> Result<Response, HtmlError> {
    let n = network_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let name = form.get("name").cloned().unwrap_or_default();
    let zone = form.get("zone").cloned().unwrap_or_default();
    let rtype = form.get("type").cloned().unwrap_or_default().to_uppercase();
    let value = form.get("value").cloned().unwrap_or_default();
    let mut back = network_url(n.id);
    if form.get("all").map(String::as_str) == Some("1") {
        back += "?all=1";
    }

    if let Err(e) = remove_network_record(&st, &rtype, &name, &value, &zone, &actor).await {
        return Ok(Redirect::to(&with_flash(&network_url(n.id), &e.to_string())).into_response());
    }
    Ok(Redirect::to(&with_flash(&back, &format!("Deleted {rtype} record {name}."))).into_response())
}

/// Deletes a raw DNS record, refusing one netreg itself publishes (that
/// would just be recreated on the next sync), and records the audit event
/// either way.
pub async fn remove_network_record(st: &AppState, rtype: &str, name: &str, value: &str, zone: &str, actor: &str) -> Result<(), AppError> {
    let owners = load_record_owners(&st.conn).await?;
    if let Some(by) = owners.managed.get(&record_key(rtype, name, value)) {
        return Err(InputError(format!("That record is published by {by}; change or exclude it there instead, or the next sync would put it back.")).into());
    }
    if !(DnsRecord { r#type: rtype.to_string(), ..Default::default() }).deletable() {
        return Err(InputError(format!("{rtype} records can't be deleted from here.")).into());
    }

    let req = technitium::new_delete_request(name, zone, rtype, value);
    let detail = format!("deleted {rtype} {name} -> {value}");
    let result = async {
        let client = st.dns_client().await?;
        tokio::time::timeout(Duration::from_secs(15), client.delete_record(&req)).await.map_err(|_| AppError::Internal(anyhow::anyhow!("timed out")))?.map_err(AppError::Internal)
    }
    .await;
    match result {
        Err(e) => {
            st.log_audit("", actor, SyncEventAction::DnsRecord, format!("{detail}: {e:?}"), false).await;
            Err(AppError::Input(format!("DNS server refused the delete: {e:?}")))
        }
        Ok(()) => {
            st.log_audit("", actor, SyncEventAction::DnsRecord, detail, true).await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(pairs: &[(&str, &str)]) -> AddRecordForm {
        let mut f = AddRecordForm::default();
        for (k, v) in pairs {
            match *k {
                "type" => f.r#type = String::from(*v),
                "name" => f.name = String::from(*v),
                "value" => f.value = String::from(*v),
                "ttl" => f.ttl = String::from(*v),
                "ptr" => f.ptr = Some(String::from(*v)),
                _ => panic!("unknown form key {k}"),
            }
        }
        f
    }

    #[test]
    fn build_record_request_cases() {
        let n = unifi_network::Model { name: "IoT".into(), ip_subnet: "10.0.20.1/24".into(), ..Default::default() };
        let cases: &[(&[(&str, &str)], &str, &str)] = &[
            (&[("type", "A"), ("name", "cam"), ("value", "10.0.20.5"), ("ptr", "on")], "cam.iot.example.com", ""),
            (&[("type", "A"), ("name", "cam.iot.example.com."), ("value", "10.0.20.5")], "cam.iot.example.com", ""),
            (&[("type", "A"), ("name", "@"), ("value", "10.0.20.5")], "iot.example.com", ""),
            (&[("type", "A"), ("name", "cam"), ("value", "10.0.99.5")], "", "outside"),
            (&[("type", "CNAME"), ("name", "www"), ("value", "cam.iot.example.com.")], "www.iot.example.com", ""),
            (&[("type", "CNAME"), ("name", "@"), ("value", "cam")], "", "apex"),
            (&[("type", "PTR"), ("name", "10.0.20.5"), ("value", "cam.iot.example.com")], "5.20.0.10.in-addr.arpa", ""),
            (&[("type", "PTR"), ("name", "10.9.20.5"), ("value", "cam.iot.example.com")], "", "outside"),
            (&[("type", "TXT"), ("name", "bad name!"), ("value", "x")], "", "not a valid name"),
            (&[("type", "MX"), ("name", "x"), ("value", "x")], "", "Choose one of"),
        ];
        for (pairs, want_domain, want_err) in cases {
            let result = build_record_request(&n, "iot.example.com", &form(pairs));
            if !want_err.is_empty() {
                match result {
                    Ok(req) => panic!("{pairs:?}: want err containing {want_err:?}, got Ok({req:?})"),
                    Err(e) => assert!(e.to_string().contains(want_err), "{pairs:?}: err = {e}, want containing {want_err:?}"),
                }
            } else {
                let req = result.unwrap_or_else(|e| panic!("{pairs:?}: unexpected err {e:?}"));
                assert_eq!(req.domain, *want_domain, "{pairs:?}");
            }
        }
    }

    #[test]
    fn reverse_domain_cases() {
        let cases: &[(&str, &str)] = &[("10.0.20.1/24", "20.0.10.in-addr.arpa"), ("10.0.20.1/26", "20.0.10.in-addr.arpa"), ("10.4.0.0/14", "10.in-addr.arpa"), ("10.4.0.0/16", "4.10.in-addr.arpa")];
        for (subnet, want) in cases {
            let net = Ipv4Net::from_str(subnet).unwrap();
            let got = reverse_domain(net).unwrap_or_else(|e| panic!("{subnet}: {e}"));
            assert_eq!(got, *want, "{subnet}");
        }
    }
}

