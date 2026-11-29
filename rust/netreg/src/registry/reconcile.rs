use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use chrono::{DateTime, Utc};

use crate::config::DnsConfig;
use crate::db::{self, AddressMode, Device};
use crate::macaddr;
use crate::unifi::NetworkClient;

use super::naming::{disambiguate, resolve, taken_key};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChangeKind {
    #[default]
    Create,
    Update,
    Delete,
}

/// One DNS action that needs to be applied against Technitium to bring it
/// in line with the registry's desired state.
#[derive(Debug, Clone, Default)]
pub struct Change {
    pub kind: ChangeKind,
    pub mac: String,
    /// "A" or "AAAA". Always set explicitly by every constructor in this
    /// module -- never left to `Change::default()`'s empty string.
    pub record_type: String,

    /// The desired new values (Create, Update).
    pub hostname: String,
    pub ip_address: String,
    pub zone: String,

    /// Identifies the existing record to modify or remove (Update, Delete).
    pub previous_hostname: String,
    pub previous_ip_address: String,
    pub previous_zone: String,
}

/// The outcome of a reconciliation pass: the full set of device rows to
/// persist, and the DNS changes needed to match them.
#[derive(Debug, Default)]
pub struct ReconcileResult {
    pub devices: Vec<Device>,
    pub changes: Vec<Change>,
}

/// What the caller knows, from locally-stored UnifiNetwork mappings, about
/// the network/VLAN a client is on.
#[derive(Debug, Clone, Default)]
pub struct NetworkInfo {
    /// The local UnifiNetwork row id, `None` if no known network's subnet
    /// contains the client's address.
    pub network_id: Option<i32>,
    /// The resolved target DNS zone: the network's mapped zone, or the
    /// caller's controller/global fallback already applied.
    pub zone: String,
    /// The network's configured DHCP lease time, 0 if unknown.
    pub lease_seconds: i32,
}

/// Computes the desired registry state from the current set of UniFi
/// clients (all belonging to `controller_id`) and the previously known
/// devices. It is a pure function: no I/O, fully deterministic given its
/// inputs, so it can be unit tested without a live UniFi controller or
/// Technitium server.
///
/// `skip_dns` is the set of MACs that belong to an Identity: their own
/// per-MAC DNS record is never created/updated/deleted here, since another
/// MAC speaks for them, but they are still tracked -- IP/last_seen/network
/// fields update every cycle exactly like any other device.
pub fn reconcile(
    now: DateTime<Utc>,
    controller_id: i32,
    existing: &[Device],
    seen: &[NetworkClient],
    cfg: &DnsConfig,
    resolve_network: impl Fn(&NetworkClient) -> NetworkInfo,
    skip_dns: &HashSet<String>,
) -> ReconcileResult {
    let mut existing_by_mac: HashMap<String, Device> = HashMap::with_capacity(existing.len());
    for d in existing {
        existing_by_mac.insert(d.mac.clone(), d.clone());
    }

    let mut taken: HashMap<String, String> = HashMap::with_capacity(existing.len());
    for d in existing {
        if !d.excluded {
            taken.insert(taken_key(&d.zone, &d.hostname), d.mac.clone());
        }
    }

    let mut seen_macs: HashSet<String> = HashSet::with_capacity(seen.len());
    let mut result = ReconcileResult::default();

    for client in seen {
        seen_macs.insert(client.mac.clone());
        let mut client = client.clone();
        let existing_device = existing_by_mac.get(&client.mac).cloned();
        let found = existing_device.is_some();

        // A static device configures its own address, so DNS follows the
        // address registered for it rather than whatever UniFi last saw.
        if let Some(ed) = &existing_device {
            if ed.address_mode == AddressMode::Static && has_valid_ip(&ed.assigned_ip) {
                client.ip = ed.assigned_ip.clone();
            }
        }

        let has_ip = has_valid_ip(&client.ip);

        // The network is decided by the address (see NetworkMatcher), so
        // it's resolved only after a static address has replaced UniFi's.
        let mut info = resolve_network(&client);
        // With no address there is no subnet to place the device in: it
        // stays on the network, and in the zone, it was last seen on
        // rather than dropping to the default zone until it reconnects.
        if !has_ip {
            if let Some(ed) = &existing_device {
                if ed.network_id.is_some() {
                    info.network_id = ed.network_id;
                    if !ed.zone.is_empty() {
                        info.zone = ed.zone.clone();
                    }
                }
            }
        }
        let mut zone = info.zone.clone();
        // An admin-pinned zone wins over whatever the client's network
        // maps to.
        if let Some(ed) = &existing_device {
            if !ed.zone_override.is_empty() {
                zone = ed.zone_override.clone();
            }
        }

        if let Some(ed) = &existing_device {
            if ed.excluded || skip_dns.contains(&client.mac) {
                let mut dev = ed.clone();
                dev.controller_id = controller_id;
                if has_ip {
                    dev.ip_address = client.ip.clone();
                }
                if has_valid_ipv6(&client.ipv6) {
                    dev.ipv6_address = client.ipv6.clone();
                }
                dev.unifi_name = unifi_display_name(&client);
                dev.unifi_network_name = client.network.clone();
                apply_connection_details(&mut dev, &client);
                dev.network_id = info.network_id;
                dev.is_fixed_ip = client.is_fixed_ip;
                apply_address_mode(&mut dev, &client);
                dev.lease_estimated_expiry =
                    estimate_lease_expiry(now, client.is_fixed_ip, info.lease_seconds);
                dev.last_seen = now;
                if db::is_zero_time(dev.first_seen) {
                    dev.first_seen = now;
                }
                result.devices.push(dev);
                continue;
            }
        }

        let (r#override, current_hostname) = match &existing_device {
            Some(ed) => (ed.override_hostname.clone(), ed.hostname.clone()),
            None => (None, String::new()),
        };
        let hostname = disambiguate(
            &resolve(
                &client,
                r#override.as_deref(),
                &current_hostname,
                &cfg.fallback_pattern,
            ),
            &client.mac,
            &zone,
            &taken,
        );
        taken.insert(taken_key(&zone, &hostname), client.mac.clone());

        if !found {
            // A newly-seen client with a locally administered ("private")
            // MAC address is almost always a randomized address generated
            // by the device's OS for privacy, reassigned on every
            // reconnect -- not a stable identity worth publishing to DNS.
            // Such devices are tracked like any other but start excluded
            // from sync; an admin can still explicitly include one via the
            // dashboard if they know it's actually stable.
            let private = macaddr::is_private(&client.mac);

            let mut dev = Device {
                mac: client.mac.clone(),
                controller_id,
                hostname: hostname.clone(),
                zone: zone.clone(),
                unifi_name: unifi_display_name(&client),
                unifi_network_name: client.network.clone(),
                network_id: info.network_id,
                is_fixed_ip: client.is_fixed_ip,
                lease_estimated_expiry: estimate_lease_expiry(now, client.is_fixed_ip, info.lease_seconds),
                first_seen: now,
                last_seen: now,
                excluded: private,
                ..Default::default()
            };
            apply_connection_details(&mut dev, &client);
            apply_address_mode(&mut dev, &client);
            // A client with no valid address yet (still negotiating DHCP,
            // or disconnected) is tracked for visibility but never gets a
            // DNS record until it actually has one. Identity members are
            // tracked (including their addresses) exactly like any other
            // device, but never get their own DNS record -- another MAC
            // speaks for them.
            let has_ipv6 = has_valid_ipv6(&client.ipv6);
            if has_ip {
                dev.ip_address = client.ip.clone();
            }
            if has_ipv6 {
                dev.ipv6_address = client.ipv6.clone();
            }
            if !skip_dns.contains(&client.mac) && !private {
                if has_ip {
                    result.changes.push(Change {
                        kind: ChangeKind::Create,
                        mac: client.mac.clone(),
                        record_type: "A".to_string(),
                        hostname: hostname.clone(),
                        ip_address: client.ip.clone(),
                        zone: zone.clone(),
                        ..Default::default()
                    });
                }
                if has_ipv6 {
                    result.changes.push(Change {
                        kind: ChangeKind::Create,
                        mac: client.mac.clone(),
                        record_type: "AAAA".to_string(),
                        hostname: hostname.clone(),
                        ip_address: client.ipv6.clone(),
                        zone: zone.clone(),
                        ..Default::default()
                    });
                }
            }
            result.devices.push(dev);
            continue;
        }

        let mut dev = existing_device.unwrap();
        dev.controller_id = controller_id;
        let has_ipv6 = has_valid_ipv6(&client.ipv6);

        // The device no longer having a usable address (disconnected, or
        // mid-DHCP-renewal) takes its record down rather than leaving a
        // stale A/AAAA record pointing at its last known address. A and
        // AAAA are reconciled independently -- losing one doesn't affect
        // the other.
        result.changes.extend(address_changes(
            "A", dev.dns_record_synced, &dev.hostname, &dev.ip_address, &dev.zone, &dev.mac, has_ip, &hostname, &client.ip, &zone,
        ));
        result.changes.extend(address_changes(
            "AAAA", dev.ipv6_dns_record_synced, &dev.hostname, &dev.ipv6_address, &dev.zone, &dev.mac, has_ipv6, &hostname, &client.ipv6, &zone,
        ));

        dev.hostname = hostname.clone();
        dev.zone = zone.clone();
        dev.unifi_name = unifi_display_name(&client);
        dev.unifi_network_name = client.network.clone();
        apply_connection_details(&mut dev, &client);
        dev.network_id = info.network_id;
        dev.is_fixed_ip = client.is_fixed_ip;
        apply_address_mode(&mut dev, &client);
        dev.lease_estimated_expiry = estimate_lease_expiry(now, client.is_fixed_ip, info.lease_seconds);
        // Once a record is taken down for having no valid address, don't
        // keep showing the stale address as if it were still current.
        dev.ip_address = String::new();
        if has_ip {
            dev.ip_address = client.ip.clone();
        }
        dev.ipv6_address = String::new();
        if has_ipv6 {
            dev.ipv6_address = client.ipv6.clone();
        }
        dev.last_seen = now;
        // A device registered before it ever connected has no first_seen
        // yet.
        if db::is_zero_time(dev.first_seen) {
            dev.first_seen = now;
        }
        result.devices.push(dev);
    }

    for d in existing {
        if seen_macs.contains(&d.mac) {
            continue;
        }
        let mut dev = d.clone();
        if dev.managed && dev.address_mode == AddressMode::Static && has_valid_ip(&dev.assigned_ip) {
            // A managed static device's record is published and kept in
            // sync every cycle from its assigned address, whether or not
            // UniFi currently reports it connected (e.g. a VPN client).
            // Before its first connection it has no zone yet (neither its
            // own nor a pinned override), so there's nothing to publish to
            // until one is set -- same "pending" state as any other
            // not-yet-connected registration.
            let mut zone = dev.zone.clone();
            if !dev.zone_override.is_empty() {
                zone = dev.zone_override.clone();
            }
            if !zone.is_empty() {
                let hostname = dev.effective_hostname().to_string();
                let assigned_ip = dev.assigned_ip.clone();
                result
                    .changes
                    .extend(record_changes(&dev, &hostname, &assigned_ip, &zone));
                dev.hostname = hostname;
                dev.zone = zone;
                dev.ip_address = assigned_ip;
            }
        } else if should_remove(&dev, now, cfg) {
            result.changes.push(Change {
                kind: ChangeKind::Delete,
                mac: dev.mac.clone(),
                record_type: "A".to_string(),
                previous_hostname: dev.hostname.clone(),
                previous_ip_address: dev.ip_address.clone(),
                previous_zone: dev.zone.clone(),
                ..Default::default()
            });
            dev.dns_record_synced = false;
            if dev.ipv6_dns_record_synced {
                result.changes.push(Change {
                    kind: ChangeKind::Delete,
                    mac: dev.mac.clone(),
                    record_type: "AAAA".to_string(),
                    previous_hostname: dev.hostname.clone(),
                    previous_ip_address: dev.ipv6_address.clone(),
                    previous_zone: dev.zone.clone(),
                    ..Default::default()
                });
                dev.ipv6_dns_record_synced = false;
            }
        }
        result.devices.push(dev);
    }

    result
}

/// Computes the [`Change`](s) needed to bring a device's published A record
/// in line with the given desired hostname/ip/zone (a zone move needs a
/// delete-then-create pair; everything else is at most one Create/Update),
/// or none if it already matches. The caller is responsible for deciding
/// the device has a valid address to publish in the first place -- this
/// never produces a delete-for-no-address change; see [`address_changes`]
/// for that.
fn record_changes(dev: &Device, hostname: &str, ip: &str, zone: &str) -> Vec<Change> {
    record_changes_for("A", dev.dns_record_synced, &dev.hostname, &dev.ip_address, &dev.zone, &dev.mac, hostname, ip, zone)
}

/// Same computation as [`record_changes`], generalized over record type (A
/// or AAAA) and the previous hostname/ip/zone a record was published
/// under, so the same create/zone-move/update logic serves both the IPv4
/// and IPv6 address families.
#[allow(clippy::too_many_arguments)]
fn record_changes_for(
    record_type: &str,
    has_record: bool,
    prev_hostname: &str,
    prev_ip: &str,
    prev_zone: &str,
    mac: &str,
    hostname: &str,
    ip: &str,
    zone: &str,
) -> Vec<Change> {
    let zone_changed = !prev_zone.is_empty() && prev_zone != zone;
    let hostname_changed = prev_hostname != hostname;
    let ip_changed = prev_ip != ip;

    if !has_record {
        // No confirmed record currently exists (never created, or taken
        // down in an earlier cycle) -- create fresh rather than "update" a
        // record that isn't there.
        vec![Change {
            kind: ChangeKind::Create,
            mac: mac.to_string(),
            record_type: record_type.to_string(),
            hostname: hostname.to_string(),
            ip_address: ip.to_string(),
            zone: zone.to_string(),
            ..Default::default()
        }]
    } else if zone_changed {
        // Technitium records live in a specific zone; moving a client to a
        // newly-mapped zone means deleting the old record and creating a
        // fresh one, not an in-place update.
        vec![
            Change {
                kind: ChangeKind::Delete,
                mac: mac.to_string(),
                record_type: record_type.to_string(),
                previous_hostname: prev_hostname.to_string(),
                previous_ip_address: prev_ip.to_string(),
                previous_zone: prev_zone.to_string(),
                ..Default::default()
            },
            Change {
                kind: ChangeKind::Create,
                mac: mac.to_string(),
                record_type: record_type.to_string(),
                hostname: hostname.to_string(),
                ip_address: ip.to_string(),
                zone: zone.to_string(),
                ..Default::default()
            },
        ]
    } else if hostname_changed || ip_changed {
        vec![Change {
            kind: ChangeKind::Update,
            mac: mac.to_string(),
            record_type: record_type.to_string(),
            hostname: hostname.to_string(),
            ip_address: ip.to_string(),
            zone: zone.to_string(),
            previous_hostname: prev_hostname.to_string(),
            previous_ip_address: prev_ip.to_string(),
            previous_zone: prev_zone.to_string(),
        }]
    } else {
        vec![]
    }
}

/// Computes the [`Change`](s) needed for one address family (A or AAAA),
/// including taking the record down if the device no longer has a valid
/// address of that family -- the counterpart to [`record_changes_for`],
/// which assumes a valid new address. `has_record`/`prev_*` describe the
/// record as last known; `has_valid_new`/the trailing hostname/ip/zone
/// describe the desired state this cycle.
#[allow(clippy::too_many_arguments)]
fn address_changes(
    record_type: &str,
    has_record: bool,
    prev_hostname: &str,
    prev_ip: &str,
    prev_zone: &str,
    mac: &str,
    has_valid_new: bool,
    hostname: &str,
    ip: &str,
    zone: &str,
) -> Vec<Change> {
    if !has_valid_new {
        if has_record {
            return vec![Change {
                kind: ChangeKind::Delete,
                mac: mac.to_string(),
                record_type: record_type.to_string(),
                previous_hostname: prev_hostname.to_string(),
                previous_ip_address: prev_ip.to_string(),
                previous_zone: prev_zone.to_string(),
                ..Default::default()
            }];
        }
        return vec![];
    }
    record_changes_for(record_type, has_record, prev_hostname, prev_ip, prev_zone, mac, hostname, ip, zone)
}

/// Mirrors UniFi's fixed-IP setting onto a non-static device: a client with
/// a UniFi reservation is Reserved at that address, anything else is Dhcp.
/// Static devices are left alone -- only netreg sets or clears that mode.
fn apply_address_mode(dev: &mut Device, client: &NetworkClient) {
    if dev.address_mode == AddressMode::Static {
        return;
    }
    if client.is_fixed_ip {
        dev.address_mode = AddressMode::Reserved;
        dev.assigned_ip = client.ip.clone();
    } else {
        dev.address_mode = AddressMode::Dhcp;
        dev.assigned_ip = String::new();
    }
}

/// Reports whether `ip` is a non-empty, parseable IPv4 address. Devices are
/// only synced to DNS while they have one; a blank or malformed address
/// (disconnected, mid-DHCP-negotiation, garbage from the API) takes any
/// existing record down instead of leaving it pointed at a stale value.
/// IPv6 doesn't count: the sync engine only ever publishes an A record, and
/// Technitium rejects an A record write with an IPv6 value ("Invalid IP
/// address family") rather than treating it as AAAA -- a dual-stack client
/// surfacing its IPv6 address instead of its IPv4 one (UniFi reports
/// whichever "ip" it currently has) would otherwise fail every write until
/// its IPv4 address reappears.
pub fn has_valid_ip(ip: &str) -> bool {
    if ip.is_empty() {
        return false;
    }
    matches!(ip.parse::<IpAddr>(), Ok(IpAddr::V4(_)))
}

/// The AAAA counterpart to [`has_valid_ip`]: a non-empty, parseable,
/// non-loopback, non-link-local IPv6 address. Link-local (fe80::/10)
/// addresses are excluded since they're only valid on their local segment
/// and aren't meaningful as a published DNS address.
pub fn has_valid_ipv6(ip: &str) -> bool {
    if ip.is_empty() {
        return false;
    }
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => !v6.is_loopback() && !v6.is_unicast_link_local(),
        _ => false,
    }
}

fn should_remove(dev: &Device, now: DateTime<Utc>, cfg: &DnsConfig) -> bool {
    if dev.excluded || dev.managed || !dev.dns_record_synced {
        return false;
    }
    if cfg.remove_after_absence_days <= 0 {
        return false;
    }
    let absence = chrono::Duration::days(cfg.remove_after_absence_days);
    now.signed_duration_since(dev.last_seen) > absence
}

/// Returns a best-effort estimated DHCP lease expiry for a
/// dynamically-addressed client: `now` (since this is only called while the
/// client is being seen) plus its network's configured lease time. UniFi's
/// local API doesn't reliably expose the true lease expiry, so `None` is
/// returned whenever the lease time isn't known, or the client has a
/// static/fixed IP instead of a DHCP lease.
fn estimate_lease_expiry(now: DateTime<Utc>, is_fixed_ip: bool, lease_seconds: i32) -> Option<DateTime<Utc>> {
    if is_fixed_ip || lease_seconds <= 0 {
        return None;
    }
    Some(now + chrono::Duration::seconds(lease_seconds as i64))
}

/// Copies the extended, purely-informational UniFi connection fields
/// (signal, radio, port, data usage, etc.) onto `dev`. These never affect
/// DNS sync decisions, so refreshing them is safe on every branch of
/// [`reconcile`], including the excluded/skip_dns passthrough.
fn apply_connection_details(dev: &mut Device, c: &NetworkClient) {
    dev.essid = c.essid.clone();
    dev.radio_proto = c.radio_proto.clone();
    dev.signal = c.signal;
    dev.sw_port = c.sw_port;
    dev.uptime_seconds = c.uptime_seconds;
    dev.rx_bytes = c.rx_bytes;
    dev.tx_bytes = c.tx_bytes;
    dev.blocked = c.blocked;
}

fn unifi_display_name(c: &NetworkClient) -> String {
    if !c.name.is_empty() {
        c.name.clone()
    } else {
        c.hostname.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::networks::NetworkMatcher;
    use crate::db::UnifiNetwork;

    fn test_dns_config() -> DnsConfig {
        DnsConfig {
            fallback_pattern: "{vendor}-{macsuffix}".to_string(),
            remove_after_absence_days: 0,
        }
    }

    const TEST_ZONE: &str = "lan.example.com";

    fn fixed_zone(zone: &'static str) -> impl Fn(&NetworkClient) -> NetworkInfo {
        move |_| NetworkInfo { zone: zone.to_string(), ..Default::default() }
    }

    fn make_client(mac: &str, name: &str, hostname: &str) -> NetworkClient {
        NetworkClient {
            mac: mac.to_string(),
            name: name.to_string(),
            hostname: hostname.to_string(),
            ip: "192.168.1.100".to_string(),
            online: true,
            ..Default::default()
        }
    }

    fn no_skip() -> HashSet<String> {
        HashSet::new()
    }

    #[test]
    fn creates_new_device() {
        let now = Utc::now();
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.devices.len(), 1);
        assert_eq!(result.devices[0].hostname, "laptop");
        assert_eq!(result.devices[0].controller_id, 1);
        assert_eq!(result.devices[0].zone, TEST_ZONE);
        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Create);
        assert_eq!(result.changes[0].zone, TEST_ZONE);
    }

    #[test]
    fn no_change_when_nothing_changed() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
        assert_eq!(result.devices[0].last_seen, now);
    }

    #[test]
    fn reassigns_device_seen_under_different_controller() {
        let now = Utc::now();
        let existing = Device {
            id: 7,
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            controller_id: 1,
            ip_address: "192.168.1.100".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 2, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.devices.len(), 1);
        assert_eq!(result.devices[0].id, 7);
        assert_eq!(result.devices[0].controller_id, 2);
        assert_eq!(result.changes.len(), 0);
    }

    #[test]
    fn updates_on_ip_change() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.50".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Update);
        assert_eq!(result.changes[0].ip_address, "192.168.1.100");
        assert_eq!(result.changes[0].previous_ip_address, "192.168.1.50");
    }

    #[test]
    fn zone_change_emits_delete_and_create() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: "old.example.com".into(),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone("new.example.com"), &no_skip());

        assert_eq!(result.changes.len(), 2);
        assert_eq!(result.changes[0].kind, ChangeKind::Delete);
        assert_eq!(result.changes[0].previous_zone, "old.example.com");
        assert_eq!(result.changes[1].kind, ChangeKind::Create);
        assert_eq!(result.changes[1].zone, "new.example.com");
    }

    #[test]
    fn excluded_device_never_synced() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            excluded: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
        assert!(result.devices[0].excluded);
    }

    #[test]
    fn override_hostname_wins() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            override_hostname: Some("my-custom-name".into()),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].hostname, "my-custom-name");
    }

    #[test]
    fn collision_gets_disambiguated() {
        let now = Utc::now();
        let clients = vec![
            make_client("10:bb:cc:dd:ee:01", "Laptop", ""),
            make_client("10:bb:cc:dd:ee:02", "Laptop", ""),
        ];

        let result = reconcile(now, 1, &[], &clients, &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        let names: HashSet<String> = result.devices.iter().map(|d| d.hostname.clone()).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains("laptop"));
    }

    #[test]
    fn same_name_different_zones_not_disambiguated() {
        let now = Utc::now();
        let clients = vec![
            make_client("10:bb:cc:dd:ee:01", "Laptop", ""),
            make_client("10:bb:cc:dd:ee:02", "Laptop", ""),
        ];
        let resolver = |c: &NetworkClient| NetworkInfo {
            zone: if c.mac == "10:bb:cc:dd:ee:01" { "lan.example.com".into() } else { "iot.example.com".into() },
            ..Default::default()
        };

        let result = reconcile(now, 1, &[], &clients, &test_dns_config(), resolver, &no_skip());

        for d in &result.devices {
            assert_eq!(d.hostname, "laptop");
        }
    }

    #[test]
    fn does_not_remove_by_default_when_absent() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::days(30),
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
    }

    #[test]
    fn removes_after_configured_absence() {
        let now = Utc::now();
        let cfg = DnsConfig { fallback_pattern: "{vendor}-{macsuffix}".into(), remove_after_absence_days: 7 };
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::days(10),
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &cfg, fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Delete);
    }

    #[test]
    fn does_not_remove_before_absence_threshold() {
        let now = Utc::now();
        let cfg = DnsConfig { fallback_pattern: "{vendor}-{macsuffix}".into(), remove_after_absence_days: 7 };
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::days(3),
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &cfg, fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
    }

    #[test]
    fn managed_device_never_removed_for_absence() {
        let now = Utc::now();
        let cfg = DnsConfig { fallback_pattern: "{vendor}-{macsuffix}".into(), remove_after_absence_days: 7 };
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "vpn-host".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.50".into(),
            address_mode: AddressMode::Static,
            assigned_ip: "192.168.1.50".into(),
            dns_record_synced: true,
            managed: true,
            last_seen: now - chrono::Duration::days(30),
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &cfg, fixed_zone(TEST_ZONE), &no_skip());

        assert!(!result.changes.iter().any(|c| c.kind == ChangeKind::Delete));
    }

    #[test]
    fn managed_static_device_published_while_unseen() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:02".into(),
            hostname: "vpn-host".into(),
            zone_override: TEST_ZONE.into(),
            address_mode: AddressMode::Static,
            assigned_ip: "10.9.0.5".into(),
            managed: true,
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Create);
        assert_eq!(result.changes[0].ip_address, "10.9.0.5");
        assert_eq!(result.changes[0].zone, TEST_ZONE);
        assert_eq!(result.devices[0].ip_address, "10.9.0.5");
        assert_eq!(result.devices[0].zone, TEST_ZONE);
    }

    #[test]
    fn managed_static_device_updated_while_unseen() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:03".into(),
            hostname: "vpn-host".into(),
            zone: TEST_ZONE.into(),
            ip_address: "10.9.0.5".into(),
            address_mode: AddressMode::Static,
            assigned_ip: "10.9.0.6".into(),
            managed: true,
            dns_record_synced: true,
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Update);
        assert_eq!(result.changes[0].ip_address, "10.9.0.6");
    }

    #[test]
    fn managed_device_not_published_without_zone() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:04".into(),
            hostname: "vpn-host".into(),
            address_mode: AddressMode::Static,
            assigned_ip: "10.9.0.5".into(),
            managed: true,
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
    }

    #[test]
    fn estimates_lease_expiry_for_dhcp_client() {
        let now = Utc::now();
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        let resolver = |_: &NetworkClient| NetworkInfo { zone: TEST_ZONE.into(), lease_seconds: 3600, ..Default::default() };

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), resolver, &no_skip());

        let dev = &result.devices[0];
        assert_eq!(dev.lease_estimated_expiry, Some(now + chrono::Duration::hours(1)));
    }

    #[test]
    fn new_client_with_no_ip_is_tracked_but_not_synced() {
        let now = Utc::now();
        let mut client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        client.ip = String::new();

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
        assert_eq!(result.devices.len(), 1);
        assert_eq!(result.devices[0].ip_address, "");
        assert!(!result.devices[0].dns_record_synced);
    }

    #[test]
    fn new_client_with_malformed_ip_is_not_synced() {
        let now = Utc::now();
        let mut client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        client.ip = "not-an-ip".into();

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
    }

    #[test]
    fn takes_down_record_when_ip_becomes_invalid() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let mut client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        client.ip = String::new();

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Delete);
        assert_eq!(result.changes[0].previous_ip_address, "192.168.1.100");
        assert_eq!(result.devices[0].ip_address, "");
    }

    #[test]
    fn does_not_redelete_already_unsynced_device() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: false,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let mut client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        client.ip = String::new();

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
    }

    #[test]
    fn recreates_record_when_ip_returns_after_being_taken_down() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: false,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Create);
        assert_eq!(result.changes[0].ip_address, "192.168.1.100");
    }

    #[test]
    fn has_valid_ip_cases() {
        let cases: &[(&str, bool)] = &[
            ("192.168.1.1", true),
            ("::1", false),
            ("2001:db8::1", false),
            ("fe80::1", false),
            ("", false),
            ("not-an-ip", false),
            ("999.1.1.1", false),
        ];
        for (ip, want) in cases {
            assert_eq!(has_valid_ip(ip), *want, "has_valid_ip({ip:?})");
        }
    }

    #[test]
    fn has_valid_ipv6_cases() {
        let cases: &[(&str, bool)] = &[
            ("2001:db8::1", true),
            ("::1", false),
            ("fe80::1", false),
            ("192.168.1.1", false),
            ("", false),
            ("not-an-ip", false),
        ];
        for (ip, want) in cases {
            assert_eq!(has_valid_ipv6(ip), *want, "has_valid_ipv6({ip:?})");
        }
    }

    #[test]
    fn creates_aaaa_alongside_a_for_new_device() {
        let now = Utc::now();
        let mut client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        client.ipv6 = "2001:db8::1".to_string();

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 2);
        assert!(result.changes.iter().any(|c| c.record_type == "A" && c.kind == ChangeKind::Create));
        assert!(result.changes.iter().any(|c| c.record_type == "AAAA" && c.kind == ChangeKind::Create && c.ip_address == "2001:db8::1"));
        assert_eq!(result.devices[0].ipv6_address, "2001:db8::1");
    }

    #[test]
    fn ipv6_change_independent_of_ipv4() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: true,
            ipv6_address: "2001:db8::1".into(),
            ipv6_dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        // IPv4 stays the same; IPv6 disappears.
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].record_type, "AAAA");
        assert_eq!(result.changes[0].kind, ChangeKind::Delete);
        assert_eq!(result.changes[0].previous_ip_address, "2001:db8::1");
        assert_eq!(result.devices[0].ipv6_address, "");
        // IPv4 untouched.
        assert_eq!(result.devices[0].ip_address, "192.168.1.100");
    }

    #[test]
    fn ipv6_update_on_change() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.100".into(),
            dns_record_synced: true,
            ipv6_address: "2001:db8::1".into(),
            ipv6_dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let mut client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        client.ipv6 = "2001:db8::2".to_string();

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].record_type, "AAAA");
        assert_eq!(result.changes[0].kind, ChangeKind::Update);
        assert_eq!(result.changes[0].ip_address, "2001:db8::2");
        assert_eq!(result.changes[0].previous_ip_address, "2001:db8::1");
    }

    #[test]
    fn absence_removal_also_takes_down_aaaa() {
        let now = Utc::now();
        let cfg = DnsConfig { fallback_pattern: "{vendor}-{macsuffix}".into(), remove_after_absence_days: 7 };
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            dns_record_synced: true,
            ipv6_address: "2001:db8::1".into(),
            ipv6_dns_record_synced: true,
            last_seen: now - chrono::Duration::days(10),
            ..Default::default()
        };

        let result = reconcile(now, 1, &[existing], &[], &cfg, fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 2);
        assert!(result.changes.iter().any(|c| c.record_type == "A" && c.kind == ChangeKind::Delete));
        assert!(result.changes.iter().any(|c| c.record_type == "AAAA" && c.kind == ChangeKind::Delete));
        assert!(!result.devices[0].ipv6_dns_record_synced);
    }

    #[test]
    fn skip_dns_suppresses_record_for_existing_device() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.50".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        let skip: HashSet<String> = ["10:bb:cc:dd:ee:01".to_string()].into_iter().collect();

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &skip);

        assert_eq!(result.changes.len(), 0);
        assert_eq!(result.devices[0].ip_address, "192.168.1.100");
        assert_eq!(result.devices[0].last_seen, now);
    }

    #[test]
    fn skip_dns_suppresses_record_for_new_device() {
        let now = Utc::now();
        let client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        let skip: HashSet<String> = ["10:bb:cc:dd:ee:01".to_string()].into_iter().collect();

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &skip);

        assert_eq!(result.changes.len(), 0);
        assert_eq!(result.devices.len(), 1);
        assert_eq!(result.devices[0].ip_address, "192.168.1.100");
    }

    #[test]
    fn no_lease_expiry_for_fixed_ip_client() {
        let now = Utc::now();
        let mut client = make_client("10:bb:cc:dd:ee:01", "Laptop", "");
        client.is_fixed_ip = true;
        let resolver = |_: &NetworkClient| NetworkInfo { zone: TEST_ZONE.into(), lease_seconds: 3600, ..Default::default() };

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), resolver, &no_skip());

        assert!(result.devices[0].lease_estimated_expiry.is_none());
    }

    #[test]
    fn new_device_with_private_mac_is_tracked_but_not_synced() {
        let now = Utc::now();
        // 0x8a has the U/L bit set: a locally administered / randomized MAC.
        let client = make_client("8a:bb:cc:dd:ee:01", "Phone", "");

        let result = reconcile(now, 1, &[], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
        assert_eq!(result.devices.len(), 1);
        let dev = &result.devices[0];
        assert!(dev.excluded);
        assert_eq!(dev.ip_address, "192.168.1.100");
    }

    #[test]
    fn existing_private_mac_device_keeps_syncing_once_included() {
        let now = Utc::now();
        let existing = Device {
            mac: "8a:bb:cc:dd:ee:01".into(),
            hostname: "phone".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.50".into(),
            dns_record_synced: true,
            excluded: false,
            first_seen: now - chrono::Duration::hours(1),
            last_seen: now - chrono::Duration::hours(1),
            ..Default::default()
        };
        let mut client = make_client("8a:bb:cc:dd:ee:01", "Phone", "");
        client.ip = "192.168.1.51".into();

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 1);
        assert_eq!(result.changes[0].kind, ChangeKind::Update);
    }

    #[test]
    fn pre_registered_device_gets_record_on_first_connection() {
        let pre = Device {
            id: 1,
            mac: "aa:bb:cc:dd:ee:01".into(),
            hostname: "front-printer".into(),
            override_hostname: Some("front-printer".into()),
            registered: true,
            ..Default::default()
        };
        let now = Utc::now();
        let seen = vec![make_client("aa:bb:cc:dd:ee:01", "", "")];

        let res = reconcile(now, 7, &[pre], &seen, &test_dns_config(), fixed_zone("lan.example.com"), &no_skip());

        assert_eq!(res.changes.len(), 1);
        assert_eq!(res.changes[0].kind, ChangeKind::Create);
        assert_eq!(res.changes[0].hostname, "front-printer");
        let dev = &res.devices[0];
        assert_eq!(dev.controller_id, 7);
        assert!(!db::is_zero_time(dev.first_seen));
        assert_eq!(dev.last_seen, now);
    }

    #[test]
    fn zone_override_beats_network_zone() {
        let resolve_fn = |_: &NetworkClient| NetworkInfo { zone: "net.example.com".into(), ..Default::default() };
        let seen = vec![make_client("aa:bb:cc:dd:ee:02", "cam", "")];

        // Not yet published: created straight into the pinned zone.
        let dev = Device {
            id: 1,
            mac: "aa:bb:cc:dd:ee:02".into(),
            hostname: "cam".into(),
            zone_override: "iot.example.com".into(),
            ..Default::default()
        };
        let res = reconcile(Utc::now(), 1, &[dev.clone()], &seen, &test_dns_config(), resolve_fn, &no_skip());
        assert_eq!(res.changes.len(), 1);
        assert_eq!(res.changes[0].zone, "iot.example.com");
        assert_eq!(res.devices[0].zone, "iot.example.com");

        // Already published in the network zone: moved (delete + create).
        let mut dev = dev;
        dev.zone = "net.example.com".into();
        dev.dns_record_synced = true;
        dev.ip_address = "192.168.1.100".into();
        let res = reconcile(Utc::now(), 1, &[dev], &seen, &test_dns_config(), resolve_fn, &no_skip());
        assert_eq!(res.changes.len(), 2);
        assert_eq!(res.changes[0].kind, ChangeKind::Delete);
        assert_eq!(res.changes[0].previous_zone, "net.example.com");
        assert_eq!(res.changes[1].kind, ChangeKind::Create);
        assert_eq!(res.changes[1].zone, "iot.example.com");
    }

    #[test]
    fn static_device_keeps_assigned_ip() {
        let now = Utc::now();
        let existing = Device {
            mac: "aa:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: TEST_ZONE.into(),
            ip_address: "192.168.1.10".into(),
            address_mode: AddressMode::Static,
            assigned_ip: "192.168.1.10".into(),
            dns_record_synced: true,
            last_seen: now - chrono::Duration::minutes(1),
            ..Default::default()
        };
        // UniFi reports no address at all (e.g. only seen via /stat/alluser).
        let mut client = make_client("aa:bb:cc:dd:ee:01", "Laptop", "");
        client.ip = String::new();

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        assert_eq!(result.changes.len(), 0);
        let dev = &result.devices[0];
        assert_eq!(dev.ip_address, "192.168.1.10");
        assert_eq!(dev.address_mode, AddressMode::Static);
    }

    #[test]
    fn mirrors_unifi_reservation() {
        let now = Utc::now();
        let mut client = make_client("aa:bb:cc:dd:ee:01", "Laptop", "");
        client.is_fixed_ip = true;

        let result = reconcile(now, 1, &[], &[client.clone()], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());

        let dev = &result.devices[0];
        assert_eq!(dev.address_mode, AddressMode::Reserved);
        assert_eq!(dev.assigned_ip, client.ip);

        // Reservation removed in UniFi: the device drops back to DHCP.
        client.is_fixed_ip = false;
        let result = reconcile(now, 1, &result.devices, &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());
        let dev = &result.devices[0];
        assert_eq!(dev.address_mode, AddressMode::Dhcp);
        assert_eq!(dev.assigned_ip, "");
    }

    #[test]
    fn reconcile_keeps_network_while_addressless() {
        let net_id: i32 = 7;
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:01".into(),
            hostname: "laptop".into(),
            zone: "iot.example.com".into(),
            network_id: Some(net_id),
            controller_id: 1,
            ..Default::default()
        };
        let mut client = make_client(&existing.mac, "Laptop", "");
        client.ip = String::new();

        let result = reconcile(now, 1, &[existing], &[client], &test_dns_config(), fixed_zone(TEST_ZONE), &no_skip());
        let dev = &result.devices[0];
        assert_eq!(dev.network_id, Some(net_id));
        assert_eq!(dev.zone, "iot.example.com");
    }

    #[test]
    fn reconcile_resolves_static_device_by_assigned_ip() {
        let now = Utc::now();
        let existing = Device {
            mac: "10:bb:cc:dd:ee:02".into(),
            hostname: "nas".into(),
            address_mode: AddressMode::Static,
            assigned_ip: "10.0.30.5".into(),
            controller_id: 1,
            ..Default::default()
        };
        let client = make_client(&existing.mac, "NAS", "");
        let resolved_ip = std::cell::RefCell::new(String::new());
        let resolver = |c: &NetworkClient| {
            *resolved_ip.borrow_mut() = c.ip.clone();
            NetworkInfo { zone: TEST_ZONE.into(), ..Default::default() }
        };
        reconcile(now, 1, &[existing], &[client], &test_dns_config(), resolver, &no_skip());
        assert_eq!(*resolved_ip.borrow(), "10.0.30.5");
    }

    #[test]
    fn network_matcher() {
        let networks = vec![
            UnifiNetwork { id: 1, controller_id: 1, name: "LAN".into(), ip_subnet: "10.0.0.1/16".into(), ..Default::default() },
            UnifiNetwork { id: 2, controller_id: 1, name: "IoT".into(), ip_subnet: "10.0.20.1/24".into(), ..Default::default() },
            UnifiNetwork { id: 3, controller_id: 2, name: "Branch IoT".into(), ip_subnet: "10.0.20.1/24".into(), ..Default::default() },
            UnifiNetwork { id: 4, controller_id: 2, name: "Branch LAN".into(), ip_subnet: "10.1.0.1/24".into(), ..Default::default() },
            UnifiNetwork { id: 5, manual: true, name: "Lab".into(), ip_subnet: "10.1.0.0/24".into(), ..Default::default() },
            UnifiNetwork { id: 6, controller_id: 1, name: "Broken".into(), ip_subnet: "not-a-subnet".into(), ..Default::default() },
        ];
        let m = NetworkMatcher::new(networks);

        let cases: &[(&str, i32, i32)] = &[
            ("10.0.5.9", 1, 1),
            ("10.0.20.9", 1, 2),
            ("10.0.20.9", 2, 3),
            ("10.1.0.9", 2, 5),
            ("192.168.1.1", 1, 0),
            ("", 1, 0),
        ];
        for (ip, ctrl, want) in cases {
            let got = m.r#match(ip, *ctrl);
            if *want == 0 {
                assert!(got.is_none(), "{ip}: expected no match");
            } else {
                assert_eq!(got.map(|n| n.id), Some(*want), "{ip} via console {ctrl}");
            }
        }
    }
}
