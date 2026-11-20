use std::collections::HashMap;

use anyhow::{Context, Result};
use reqwest::Method;

use crate::macaddr;

use super::client::Api;
use super::types::{ApiClient, ApiResponse, NetworkClient};

impl Api {
    /// Returns the current set of known clients, merging the active-client
    /// list (/stat/sta) with the historical known-client list
    /// (/stat/alluser) so devices that are asleep/offline are still
    /// included. Active clients take precedence for IP/name freshness.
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
}
