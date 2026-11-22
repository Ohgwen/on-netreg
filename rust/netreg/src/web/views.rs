//! Display-ready view structs layered over the raw db models, for both the
//! HTML dashboard's templates and the aggregate JSON API endpoints that
//! return the same shape (identities, networks, device detail, aliases).
//! Time/byte/duration fields Go's templates formatted via a template func
//! are precomputed here as ready-to-show strings, since minijinja contexts
//! are built from serialized Rust data rather than calling methods on it.

use chrono::{DateTime, Local, Utc};
use sea_orm::entity::prelude::*;
use serde::Serialize;

use crate::db::{self, device, device_alias, identity, identity_member, unifi_controller, unifi_network};
use crate::macaddr;
use crate::technitium::DnsRecord;

/// Formats `t` as Go's `datetime` template func did, in local time, or
/// `None` if `t` is the zero-time sentinel (not connected/not set yet).
pub fn fmt_dt(t: DateTime<Utc>) -> Option<String> {
    if db::is_zero_time(t) {
        return None;
    }
    Some(t.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string())
}

pub fn fmt_dt_opt(t: Option<DateTime<Utc>>) -> Option<String> {
    t.and_then(fmt_dt)
}

/// Formats a duration given in seconds the way Go's `formatDuration` did:
/// "<d>d <h>h", "<h>h <m>m", or "<m>m" depending on magnitude. `None` for
/// zero/negative (unknown).
pub fn fmt_duration_secs(seconds: i64) -> Option<String> {
    if seconds <= 0 {
        return None;
    }
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let mins = (seconds % 3600) / 60;
    Some(if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    })
}

/// Formats a byte count the way Go's `formatBytes` did: "0 B" for <= 0,
/// otherwise binary units up to EiB.
pub fn fmt_bytes(n: i64) -> String {
    if n <= 0 {
        return "0 B".to_string();
    }
    const UNIT: i64 = 1024;
    if n < UNIT {
        return format!("{n} B");
    }
    let mut div = UNIT;
    let mut exp = 0usize;
    let mut m = n / UNIT;
    while m >= UNIT {
        div *= UNIT;
        exp += 1;
        m /= UNIT;
    }
    const SUFFIXES: &[char] = &['K', 'M', 'G', 'T', 'P', 'E'];
    format!("{:.1} {}iB", n as f64 / div as f64, SUFFIXES[exp])
}

/// Renders seconds as fractional hours with up to 4 significant digits, for
/// prefilling the network edit form's lease-time-in-hours field. `None`
/// when `seconds` is 0 (unknown).
pub fn div_hours_display(seconds: i32) -> Option<String> {
    if seconds <= 0 {
        return None;
    }
    let hours = seconds as f64 / 3600.0;
    let s = format!("{hours:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
    Some(if s.is_empty() { "0".to_string() } else { s })
}

/// One `<select>` option, with its selected-ness precomputed in Rust: the
/// template only needs to compare strings it's handed directly (e.g. two
/// form values) and never needs to coerce a numeric ID against a query
/// string itself.
#[derive(Debug, Clone, Serialize)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

pub fn select_options<T>(items: &[T], current: &str, value: impl Fn(&T) -> String, label: impl Fn(&T) -> String) -> Vec<SelectOption> {
    items
        .iter()
        .map(|item| {
            let value = value(item);
            let selected = value == current;
            SelectOption { value, label: label(item), selected }
        })
        .collect()
}

/// A Device pairs with the name of the Identity it belongs to (if any), so
/// the dashboard/device pages can show "part of <identity>" instead of the
/// device's own (intentionally unsynced) DNS status.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceView {
    #[serde(flatten)]
    pub device: device::Model,
    pub identity_name: String,
    /// The UniFi console the device was last seen on; blank for a
    /// pre-registered device no console has reported yet.
    pub controller_name: String,
    /// The network the device's address places it on; `None` when no
    /// known subnet contains it.
    pub network: Option<unifi_network::Model>,
    /// Whether this device's MAC address is locally administered (a
    /// randomized "private" address), computed fresh on every render.
    pub private_mac: bool,
    pub effective_hostname: String,
    /// The hostname and zone together, e.g. "printer.lan.example.com", so
    /// templates can show the full name in one place next to its address.
    pub fqdn: String,
    pub override_value: String,
    pub first_seen_display: Option<String>,
    pub last_seen_display: Option<String>,
    pub lease_estimated_expiry_display: Option<String>,
    pub uptime_display: Option<String>,
    pub rx_bytes_display: String,
    pub tx_bytes_display: String,
    /// The matching FreeIPA host's FQDN and WebUI link, if any -- set by
    /// the caller after looking one up by `fqdn`, since this struct alone
    /// doesn't have DB/config access. Both blank when unmatched or
    /// unconfigured.
    pub ipa_host_fqdn: String,
    pub ipa_host_url: String,
}

pub fn new_device_view(d: device::Model, identity_name: String) -> DeviceView {
    let private_mac = macaddr::is_private(&d.mac);
    let effective_hostname = d.effective_hostname().to_string();
    let fqdn = crate::sync::fqdn(&effective_hostname, &d.zone);
    let override_value = d.override_value().to_string();
    let first_seen_display = fmt_dt(d.first_seen);
    let last_seen_display = fmt_dt(d.last_seen);
    let lease_estimated_expiry_display = fmt_dt_opt(d.lease_estimated_expiry);
    let uptime_display = fmt_duration_secs(d.uptime_seconds as i64);
    let rx_bytes_display = fmt_bytes(d.rx_bytes);
    let tx_bytes_display = fmt_bytes(d.tx_bytes);
    DeviceView {
        device: d,
        identity_name,
        controller_name: String::new(),
        network: None,
        private_mac,
        effective_hostname,
        fqdn,
        override_value,
        first_seen_display,
        last_seen_display,
        lease_estimated_expiry_display,
        uptime_display,
        rx_bytes_display,
        tx_bytes_display,
        ipa_host_fqdn: String::new(),
        ipa_host_url: String::new(),
    }
}

/// Looks up the FreeIPA host cached under `fqdn`, if any. Call sites that
/// want to show/link a device's FreeIPA host use this to populate
/// [`DeviceView::ipa_host_fqdn`]/[`DeviceView::ipa_host_url`].
pub async fn lookup_ipa_host(conn: &DatabaseConnection, fqdn: &str) -> Option<crate::db::ipa_host::Model> {
    if fqdn.is_empty() {
        return None;
    }
    crate::db::ipa_host::Entity::find()
        .filter(crate::db::ipa_host::Column::Fqdn.eq(fqdn))
        .one(conn)
        .await
        .ok()
        .flatten()
}

/// Builds the FreeIPA WebUI link for a host FQDN, or "" if `web_url` isn't
/// configured.
pub fn ipa_host_url(web_url: &str, fqdn: &str) -> String {
    if web_url.is_empty() {
        return String::new();
    }
    format!("{}/ipa/ui/#/e/host/details/{}", web_url.trim_end_matches('/'), fqdn)
}

/// Builds the FreeIPA WebUI link for a username, or "" if `web_url` isn't
/// configured.
pub fn ipa_user_url(web_url: &str, username: &str) -> String {
    if web_url.is_empty() {
        return String::new();
    }
    format!("{}/ipa/ui/#/e/user/details/{}", web_url.trim_end_matches('/'), username)
}

/// A plain Device/Identity with just `effective_hostname` precomputed, for
/// the handful of listings that show it without the dashboard's full
/// [`DeviceView`] enrichment.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceLite {
    #[serde(flatten)]
    pub device: device::Model,
    pub effective_hostname: String,
}

pub fn device_lite(d: device::Model) -> DeviceLite {
    let effective_hostname = d.effective_hostname().to_string();
    DeviceLite { device: d, effective_hostname }
}

/// A UnifiController with the networks discovered on it.
#[derive(Debug, Clone, Serialize)]
pub struct ControllerView {
    #[serde(flatten)]
    pub controller: unifi_controller::Model,
    pub networks: Vec<unifi_network::Model>,
    /// Field labels config.yaml/env currently overrides on this controller
    /// (only ever non-empty for the `"default"` controller -- see
    /// `settings::controller_overrides`).
    pub overrides: Vec<&'static str>,
}

/// A network with what the networks pages show alongside it.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkView {
    #[serde(flatten)]
    pub network: unifi_network::Model,
    /// The console an imported network came from.
    pub controller_name: String,
    pub device_count: i64,
    /// The zone the network's devices sync to: its own zone, else the
    /// fallback named by zone_source.
    pub effective_zone: String,
    pub zone_source: String,
    pub dhcp_lease_display: Option<String>,
    pub lease_hours_display: Option<String>,
}

/// One DNS record for a device, as the server has it, next to what netreg
/// expects there.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceRecordView {
    #[serde(flatten)]
    pub record: DnsRecord,
    /// What the record is to the device: "address", "reverse" (PTR) or
    /// "alias".
    pub role: String,
    /// The value netreg publishes at this name, blank when it doesn't
    /// publish one (excluded device, identity member, ...).
    pub expected: String,
    /// Marks a placeholder row: netreg expects a record here but the
    /// server has none.
    pub missing: bool,
    pub value: String,
    pub matches: bool,
    pub modified_display: Option<String>,
    pub last_used_display: Option<String>,
}

pub fn new_device_record_view(record: DnsRecord, role: &str, expected: &str, missing: bool) -> DeviceRecordView {
    let value = record.value();
    let matches = expected.is_empty()
        || value.trim_end_matches('.').eq_ignore_ascii_case(expected.trim_end_matches('.'));
    let modified_display = record.modified().and_then(fmt_dt);
    let last_used_display = record.last_used().and_then(fmt_dt);
    DeviceRecordView {
        record,
        role: role.to_string(),
        expected: expected.to_string(),
        missing,
        value,
        matches,
        modified_display,
        last_used_display,
    }
}

/// One DNS record shown on a network's page.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkRecordView {
    #[serde(flatten)]
    pub record: DnsRecord,
    /// The zone the record lives in, passed back on delete; blank for a
    /// reverse record (the server finds its reverse zone).
    pub zone: String,
    pub device_id: Option<u32>,
    pub device_name: String,
    /// Names what in netreg publishes this exact record (a device, an
    /// alias, an identity). Such records are kept in step by the sync
    /// engine, so they are changed from there rather than deleted here.
    pub managed_by: String,
    pub value: String,
    pub deletable: bool,
    pub modified_display: Option<String>,
    pub last_used_display: Option<String>,
}

/// An ApiKey with its timestamps precomputed for display.
#[derive(Debug, Clone, Serialize)]
pub struct ApiKeyView {
    #[serde(flatten)]
    pub key: db::ApiKey,
    pub created_at_display: String,
    pub last_used_at_display: Option<String>,
}

pub fn new_api_key_view(k: db::ApiKey) -> ApiKeyView {
    let created_at_display = fmt_dt(k.created_at).unwrap_or_default();
    let last_used_at_display = fmt_dt_opt(k.last_used_at);
    ApiKeyView { key: k, created_at_display, last_used_at_display }
}

/// A SyncEvent with its timestamp precomputed for display.
#[derive(Debug, Clone, Serialize)]
pub struct EventView {
    #[serde(flatten)]
    pub event: db::SyncEvent,
    pub created_at_display: String,
}

pub fn new_event_view(e: db::SyncEvent) -> EventView {
    let created_at_display = fmt_dt(e.created_at).unwrap_or_default();
    EventView { event: e, created_at_display }
}

/// A DeviceAlias plus the FQDN it currently has (or will get) for display.
#[derive(Debug, Clone, Serialize)]
pub struct AliasView {
    #[serde(flatten)]
    pub alias: device_alias::Model,
    pub fqdn: String,
}

/// Pairs an Identity with its members, for rendering the Identities
/// settings page / JSON listing.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityView {
    #[serde(flatten)]
    pub identity: identity::Model,
    pub members: Vec<identity_member::Model>,
    pub effective_hostname: String,
    pub override_value: String,
    pub last_verified_at_display: Option<String>,
}

pub fn new_identity_view(i: identity::Model, members: Vec<identity_member::Model>) -> IdentityView {
    let effective_hostname = i.effective_hostname().to_string();
    let override_value = i.override_value().to_string();
    let last_verified_at_display = fmt_dt_opt(i.last_verified_at);
    IdentityView { identity: i, members, effective_hostname, override_value, last_verified_at_display }
}

/// The detail returned by `GET /api/v1/devices/{id}`: the device, its
/// aliases, and its live DNS record status -- the same data the device
/// page shows, but (matching Go's `apiDeviceDetail`) over the raw device
/// row rather than the dashboard's enriched [`DeviceView`].
#[derive(Debug, Clone, Serialize)]
pub struct DeviceDetail {
    #[serde(flatten)]
    pub device: device::Model,
    pub aliases: Vec<AliasView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_records: Vec<DeviceRecordView>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dns_error: String,
}

/// Everything the network detail page renders.
#[derive(Debug, Clone, Serialize, Default)]
pub struct NetworkPage {
    pub network: Option<NetworkView>,
    pub devices: Vec<DeviceLite>,
    /// The forward zone whose records are listed.
    pub zone: String,
    pub forward: Vec<NetworkRecordView>,
    pub reverse: Vec<NetworkRecordView>,
    /// Lists every record in `zone` rather than only those in the
    /// network's subnet.
    pub show_all: bool,
    pub records_error: String,
    pub reverse_error: String,
    pub zone_names: Vec<String>,
}
