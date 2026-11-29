use std::collections::HashMap;

use anyhow::{Context, Result};
use reqwest::Method;
use serde::Deserialize;

use crate::macaddr;

use super::client::Api;
use super::types::{Meta, NetworkClient};

/// The raw shape of one entry from /stat/device: a UniFi infrastructure
/// device (access point, switch, gateway, ...) adopted by the controller.
/// Only the fields netreg cares about are modeled.
/// NOTE: field availability/naming has not been confirmed against a live
/// controller across firmware versions -- verify before relying on it.
#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct ApiDevice {
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub name: String,
    /// The device's management address. On a gateway this is usually its
    /// WAN address, not the LAN one -- see [`device_ip`].
    #[serde(default)]
    pub ip: String,
    /// The address the device last informed the controller from. On a
    /// gateway this is its LAN-side address.
    #[serde(default)]
    pub connect_request_ip: String,
    /// "uap", "usw", "ugw", "udm", "uxg", ...
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub model: String,
    /// 1 = connected; anything else is offline, adopting, upgrading, ...
    #[serde(default)]
    pub state: i32,
    #[serde(default)]
    pub adopted: bool,
    #[serde(default)]
    pub uptime: i32,
}

#[derive(Debug, Default, Deserialize)]
struct DeviceResponse {
    #[serde(default)]
    meta: Meta,
    #[serde(default)]
    data: Vec<ApiDevice>,
}

impl Api {
    /// Returns the controller's adopted infrastructure devices (APs,
    /// switches, gateways, ...) shaped as [`NetworkClient`]s, so they can be
    /// reconciled and synced to DNS exactly like ordinary clients.
    pub async fn fetch_devices(&self) -> Result<Vec<NetworkClient>> {
        let path = "/stat/device";
        let body = self.do_request(Method::GET, path, None).await.context("fetching unifi devices")?;
        let parsed: DeviceResponse =
            serde_json::from_slice(&body).with_context(|| format!("decoding response from {path}"))?;
        if !parsed.meta.rc.is_empty() && parsed.meta.rc != "ok" {
            anyhow::bail!("unifi API error from {path}: {}", parsed.meta.msg);
        }
        Ok(parsed
            .data
            .iter()
            .filter(|d| d.adopted && !d.mac.is_empty())
            .map(to_network_client)
            .collect())
    }
}

/// Folds `devices` into `clients`, keyed by MAC. A device the client lists
/// don't mention is added as-is. One they do (some controllers list a
/// device among the clients of the switch/AP it hangs off) keeps the client
/// entry, which has fresher per-session data, filling in only the name and
/// address it lacks.
pub(super) fn merge_devices(clients: &mut HashMap<String, NetworkClient>, devices: Vec<NetworkClient>) {
    for dev in devices {
        match clients.get_mut(&dev.mac) {
            None => {
                clients.insert(dev.mac.clone(), dev);
            }
            Some(c) => {
                if c.name.is_empty() {
                    c.name = dev.name;
                }
                if c.ip.is_empty() {
                    c.ip = dev.ip;
                }
                c.online |= dev.online;
            }
        }
    }
}

fn to_network_client(d: &ApiDevice) -> NetworkClient {
    let online = d.state == 1;
    NetworkClient {
        mac: macaddr::normalize(&d.mac),
        // An unnamed device would otherwise get the vendor/MAC fallback
        // name; its model ("U6-Pro", "USW-Lite-8-PoE") is more useful.
        name: if d.name.is_empty() { d.model.clone() } else { d.name.clone() },
        ip: device_ip(d),
        is_wired: true,
        online,
        uptime_seconds: if online { d.uptime } else { 0 },
        ..Default::default()
    }
}

/// Picks the address to publish for a device. A gateway's `ip` is its WAN
/// address, which doesn't belong in a LAN zone, so for gateways the
/// address it informs the controller from (its LAN side) wins.
fn device_ip(d: &ApiDevice) -> String {
    let is_gateway = matches!(d.kind.as_str(), "ugw" | "udm" | "uxg");
    if is_gateway && !d.connect_request_ip.is_empty() {
        d.connect_request_ip.clone()
    } else {
        d.ip.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_network_client_maps_fields() {
        let ap = ApiDevice {
            mac: "AA:BB:CC:00:00:01".into(),
            name: "Living Room AP".into(),
            ip: "10.0.0.20".into(),
            kind: "uap".into(),
            model: "U6-Pro".into(),
            state: 1,
            adopted: true,
            uptime: 42,
            ..Default::default()
        };
        let c = to_network_client(&ap);
        assert_eq!(c.mac, macaddr::normalize("AA:BB:CC:00:00:01"));
        assert_eq!(c.name, "Living Room AP");
        assert_eq!(c.ip, "10.0.0.20");
        assert!(c.online && c.is_wired);
        assert_eq!(c.uptime_seconds, 42);

        let unnamed_offline = ApiDevice { name: String::new(), state: 0, ..ap };
        let c = to_network_client(&unnamed_offline);
        assert_eq!(c.name, "U6-Pro");
        assert!(!c.online);
    }

    #[test]
    fn device_ip_prefers_lan_side_on_gateways() {
        let cases = [
            ("udm", "203.0.113.7", "192.168.1.1", "192.168.1.1"),
            ("ugw", "203.0.113.7", "", "203.0.113.7"),
            ("usw", "10.0.0.2", "10.0.0.99", "10.0.0.2"),
        ];
        for (kind, ip, connect_ip, want) in cases {
            let d = ApiDevice { kind: kind.into(), ip: ip.into(), connect_request_ip: connect_ip.into(), ..Default::default() };
            assert_eq!(device_ip(&d), want, "{kind}");
        }
    }

    #[test]
    fn merge_devices_adds_new_and_fills_gaps() {
        let mut clients = HashMap::from([(
            "aa".to_string(),
            NetworkClient { mac: "aa".into(), name: "alias".into(), ..Default::default() },
        )]);
        merge_devices(
            &mut clients,
            vec![
                NetworkClient { mac: "aa".into(), name: "device-name".into(), ip: "10.0.0.5".into(), online: true, ..Default::default() },
                NetworkClient { mac: "bb".into(), name: "switch".into(), ip: "10.0.0.6".into(), ..Default::default() },
            ],
        );
        assert_eq!(clients.len(), 2);
        assert_eq!(clients["aa"].name, "alias");
        assert_eq!(clients["aa"].ip, "10.0.0.5");
        assert!(clients["aa"].online);
        assert_eq!(clients["bb"].name, "switch");
    }
}
