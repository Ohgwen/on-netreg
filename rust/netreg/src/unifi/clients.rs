use std::collections::HashMap;
use std::net::Ipv6Addr;

use anyhow::{Context, Result};
use reqwest::Method;
use serde_json::Value;

use crate::macaddr;

use super::client::Api;
use super::devices::merge_devices;
use super::types::{ApiClient, ApiResponse, NetworkClient};

impl Api {
    /// Returns the current set of known clients, merging the active-client
    /// list (/stat/sta) with the historical known-client list
    /// (/stat/alluser) so devices that are asleep/offline are still
    /// included. Active clients take precedence for IP/name freshness. When
    /// the controller has device sync enabled, its adopted infrastructure
    /// devices (/stat/device) are merged in too.
    pub async fn fetch_clients(&self) -> Result<Vec<NetworkClient>> {
        let active = self
            .fetch(Method::GET, "/stat/sta")
            .await
            .context("fetching active clients")?;
        let all = self
            .fetch(Method::GET, "/stat/alluser")
            .await
            .context("fetching known clients")?;

        let mut by_mac: HashMap<String, NetworkClient> = HashMap::with_capacity(all.len());
        for c in all {
            let nc = to_network_client(&c, false);
            by_mac.insert(nc.mac.clone(), nc);
        }
        for c in active {
            let nc = to_network_client(&c, true);
            by_mac.insert(nc.mac.clone(), nc);
        }

        // A failure here fails the whole fetch rather than syncing clients
        // only: reconciling without the devices would treat every one of
        // them as gone and pull its DNS record.
        if self.sync_devices {
            merge_devices(&mut by_mac, self.fetch_devices().await?);
        }

        Ok(by_mac.into_values().collect())
    }

    async fn fetch(&self, method: Method, path: &str) -> Result<Vec<ApiClient>> {
        let body = self.do_request(method, path, None).await?;
        let parsed: ApiResponse =
            serde_json::from_slice(&body).with_context(|| format!("decoding response from {path}"))?;
        if !parsed.meta.rc.is_empty() && parsed.meta.rc != "ok" {
            anyhow::bail!("unifi API error from {path}: {}", parsed.meta.msg);
        }
        Ok(parsed.data)
    }
}

fn to_network_client(c: &ApiClient, online: bool) -> NetworkClient {
    let mut ip = c.ip.clone();
    if c.use_fixed_ip && !c.fixed_ip.is_empty() {
        ip = c.fixed_ip.clone();
    }
    // Some connected clients are listed without an "ip" -- notably IP
    // phones on a tagged voice VLAN, which UniFi attributes to the port's
    // native network and never resolves an address for -- while last_ip
    // still holds the address it last learned. Use it for clients that are
    // connected now; for offline ones it would just be a stale address.
    if ip.is_empty() && online {
        ip = c.last_ip.clone();
    }
    NetworkClient {
        mac: macaddr::normalize(&c.mac),
        name: c.name.clone(),
        hostname: c.hostname.clone(),
        ip,
        ipv6: first_ipv6(&c.extra).unwrap_or_default(),
        is_wired: c.is_wired,
        is_guest: c.is_guest,
        is_fixed_ip: c.use_fixed_ip && !c.fixed_ip.is_empty(),
        network_id: c.network_id.clone(),
        network: c.network.clone(),
        vlan: c.vlan,
        online,
        essid: c.essid.clone(),
        radio_proto: c.radio_proto.clone(),
        signal: c.signal,
        sw_port: c.sw_port,
        uptime_seconds: c.uptime,
        rx_bytes: c.rx_bytes,
        tx_bytes: c.tx_bytes,
        blocked: c.blocked,
    }
}

/// Looks for a global-scope IPv6 address among `extra`'s raw fields, since
/// no known UniFi API (official or private) documents one for a client --
/// see the comment on [`NetworkClient::ipv6`]. Scans every key containing
/// "ipv6" (case-insensitive), accepting either a bare string or an array of
/// strings, and returns the first value that parses as a non-link-local,
/// non-loopback IPv6 address. `HashMap` iteration order is unspecified, so
/// with more than one matching key the choice among them isn't stable --
/// acceptable since real clients are only expected to report at most one
/// such field.
fn first_ipv6(extra: &HashMap<String, Value>) -> Option<String> {
    let is_usable = |ip: &Ipv6Addr| !ip.is_loopback() && !ip.is_unicast_link_local();

    for (key, value) in extra {
        if !key.to_ascii_lowercase().contains("ipv6") {
            continue;
        }
        let candidates: Vec<&str> = match value {
            Value::String(s) => vec![s.as_str()],
            Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
            _ => continue,
        };
        for c in candidates {
            if let Ok(ip) = c.parse::<Ipv6Addr>() {
                if is_usable(&ip) {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_network_client_ip() {
        let cases: Vec<(&str, ApiClient, bool, &str)> = vec![
            (
                "reported ip wins",
                ApiClient { ip: "10.0.0.5".into(), last_ip: "10.0.0.9".into(), ..Default::default() },
                true,
                "10.0.0.5",
            ),
            (
                "fixed ip wins",
                ApiClient {
                    ip: "10.0.0.5".into(),
                    use_fixed_ip: true,
                    fixed_ip: "10.0.0.7".into(),
                    ..Default::default()
                },
                true,
                "10.0.0.7",
            ),
            (
                "online without ip falls back to last_ip",
                ApiClient { last_ip: "10.203.70.20".into(), ..Default::default() },
                true,
                "10.203.70.20",
            ),
            (
                "offline never uses last_ip",
                ApiClient { last_ip: "10.203.70.20".into(), ..Default::default() },
                false,
                "",
            ),
            (
                "unused fixed_ip is ignored",
                ApiClient { fixed_ip: "10.50.139.33".into(), ..Default::default() },
                true,
                "",
            ),
        ];
        for (name, client, online, want) in cases {
            assert_eq!(to_network_client(&client, online).ip, want, "{name}");
        }
    }

    #[test]
    fn first_ipv6_scans_unknown_fields() {
        let cases: Vec<(&str, HashMap<String, Value>, &str)> = vec![
            (
                "a plausible string field",
                HashMap::from([("ipv6_address".to_string(), Value::String("2001:db8::1".to_string()))]),
                "2001:db8::1",
            ),
            (
                "a plausible array field",
                HashMap::from([(
                    "ipv6_addresses".to_string(),
                    Value::Array(vec![Value::String("fe80::1".to_string()), Value::String("2001:db8::2".to_string())]),
                )]),
                "2001:db8::2",
            ),
            (
                "link-local only is ignored",
                HashMap::from([("ipv6_addr".to_string(), Value::String("fe80::1".to_string()))]),
                "",
            ),
            ("no matching key", HashMap::from([("hostname".to_string(), Value::String("2001:db8::1".to_string()))]), ""),
            ("not an ipv6 literal", HashMap::from([("ipv6".to_string(), Value::String("not-an-ip".to_string()))]), ""),
        ];
        for (name, extra, want) in cases {
            assert_eq!(first_ipv6(&extra).unwrap_or_default(), want, "{name}");
        }
    }
}
