use anyhow::{Context, Result};
use reqwest::Method;

use super::client::Api;
use super::types::{Network, NetworkConfResponse};

impl Api {
    /// Returns the networks/VLANs configured on this controller's site,
    /// used to map clients to a DNS zone by which network they're on.
    pub async fn fetch_networks(&self) -> Result<Vec<Network>> {
        let body = self
            .do_request(Method::GET, "/rest/networkconf", None)
            .await
            .context("fetching networks")?;

        let parsed: NetworkConfResponse =
            serde_json::from_slice(&body).context("decoding networks response")?;
        if !parsed.meta.rc.is_empty() && parsed.meta.rc != "ok" {
            anyhow::bail!(
                "unifi API error from /rest/networkconf: {}",
                parsed.meta.msg
            );
        }

        Ok(parsed
            .data
            .into_iter()
            .map(|n| Network {
                id: n.id,
                name: n.name,
                vlan: n.vlan,
                ip_subnet: n.ip_subnet,
                dhcp_lease_time_seconds: if n.dhcpd_enabled { n.dhcpd_leasetime } else { 0 },
            })
            .collect())
    }
}
