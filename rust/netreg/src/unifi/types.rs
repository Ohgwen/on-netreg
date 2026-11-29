use std::collections::HashMap;

use serde::Deserialize;

/// A normalized view of a client reported by the UniFi Network API, merged
/// from the active-client and known-client endpoints.
#[derive(Debug, Clone, Default)]
pub struct NetworkClient {
    pub mac: String,
    /// The user-set alias for this client in the UniFi UI, if any.
    pub name: String,
    /// The DHCP-reported hostname, if any.
    pub hostname: String,
    pub ip: String,
    /// The first global-scope IPv6 address found among this client's raw
    /// fields, if any -- see [`super::clients::first_ipv6`]. Empty if none
    /// found; the exact raw field UniFi reports this under (if any) is
    /// unconfirmed, since neither UniFi's official API nor any community
    /// client library models one.
    pub ipv6: String,
    pub is_wired: bool,
    pub is_guest: bool,
    pub is_fixed_ip: bool,
    /// The controller's network/VLAN id (_id) this client is on, if
    /// reported. Used to resolve which DNS zone it syncs to.
    pub network_id: String,
    /// The network/VLAN's display name, if reported.
    pub network: String,
    pub vlan: i32,
    /// Reflects whether the client was present in the active-client list
    /// (/stat/sta) this cycle, as opposed to only /stat/alluser.
    pub online: bool,

    /// The wireless network (SSID) the client is associated to. Empty for
    /// wired clients.
    pub essid: String,
    /// The wireless radio protocol/band, e.g. "ng", "na", "6e". Empty for
    /// wired clients.
    pub radio_proto: String,
    /// The client's RSSI in dBm, as last reported. 0 if unknown or not
    /// applicable (wired clients).
    pub signal: i32,
    /// The switch port number a wired client is connected to. 0 if unknown
    /// or not applicable (wireless clients).
    pub sw_port: i32,
    /// How long the client has been continuously connected, as last
    /// reported by the controller.
    pub uptime_seconds: i32,
    /// Cumulative bytes received/transmitted by the client for its current
    /// session, as last reported.
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    /// Reflects whether the controller is currently blocking this client's
    /// network access.
    pub blocked: bool,
}

/// The raw shape of one entry from /stat/sta or /stat/alluser. Only the
/// fields netreg cares about are modeled; the rest are ignored.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApiClient {
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub ip: String,
    /// The last address the controller learned for the client.
    #[serde(default, rename = "last_ip")]
    pub last_ip: String,
    #[serde(default, rename = "fixed_ip")]
    pub fixed_ip: String,
    #[serde(default, rename = "use_fixedip")]
    pub use_fixed_ip: bool,
    #[serde(default, rename = "is_wired")]
    pub is_wired: bool,
    #[serde(default, rename = "is_guest")]
    pub is_guest: bool,
    #[serde(default, rename = "network_id")]
    pub network_id: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub vlan: i32,
    #[serde(default)]
    pub essid: String,
    #[serde(default, rename = "radio_proto")]
    pub radio_proto: String,
    #[serde(default)]
    pub signal: i32,
    #[serde(default, rename = "sw_port")]
    pub sw_port: i32,
    #[serde(default)]
    pub uptime: i32,
    #[serde(default, rename = "rx_bytes")]
    pub rx_bytes: i64,
    #[serde(default, rename = "tx_bytes")]
    pub tx_bytes: i64,
    #[serde(default)]
    pub blocked: bool,

    /// Every other field UniFi sent that isn't modeled above, kept so
    /// [`super::clients::first_ipv6`] can look for an IPv6 address under
    /// whatever key the controller actually uses -- see [`NetworkClient::ipv6`].
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// A normalized view of a network/VLAN configured on a UniFi controller, as
/// returned by GET /rest/networkconf.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Network {
    pub id: String,
    pub name: String,
    pub vlan: i32,
    pub ip_subnet: String,
    /// The network's configured DHCP lease time, if DHCP is enabled on it.
    /// Used to estimate a client's lease expiry.
    pub dhcp_lease_time_seconds: i32,
}

/// The raw shape of one entry from /rest/networkconf.
/// NOTE: field availability/naming has not been confirmed against a live
/// controller across firmware versions -- verify before relying on it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApiNetwork {
    #[serde(default, rename = "_id")]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub vlan: i32,
    #[serde(default, rename = "ip_subnet")]
    pub ip_subnet: String,
    #[serde(default, rename = "dhcpd_enabled")]
    pub dhcpd_enabled: bool,
    #[serde(default, rename = "dhcpd_leasetime")]
    pub dhcpd_leasetime: i32,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Meta {
    #[serde(default)]
    pub rc: String,
    #[serde(default)]
    pub msg: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NetworkConfResponse {
    #[serde(default)]
    pub meta: Meta,
    #[serde(default)]
    pub data: Vec<ApiNetwork>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApiResponse {
    #[serde(default)]
    pub meta: Meta,
    #[serde(default)]
    pub data: Vec<ApiClient>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub remember: bool,
}
