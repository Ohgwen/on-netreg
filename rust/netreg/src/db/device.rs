//! A network client tracked by the registry, keyed by MAC address.

use sea_orm::entity::prelude::*;
use sea_orm::DeriveActiveEnum;
use serde::{Deserialize, Serialize};

/// How a device is addressed: a dynamic DHCP lease, a DHCP reservation
/// (UniFi fixed IP), or a static address set on the device.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, EnumIter, DeriveActiveEnum, Serialize, Deserialize, Default,
)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(16))")]
#[serde(rename_all = "snake_case")]
pub enum AddressMode {
    #[sea_orm(string_value = "dhcp")]
    #[default]
    Dhcp,
    #[sea_orm(string_value = "reserved")]
    Reserved,
    #[sea_orm(string_value = "static")]
    Static,
}

impl std::str::FromStr for AddressMode {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "dhcp" => Ok(AddressMode::Dhcp),
            "reserved" => Ok(AddressMode::Reserved),
            "static" => Ok(AddressMode::Static),
            _ => Err(()),
        }
    }
}

impl std::fmt::Display for AddressMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            AddressMode::Dhcp => "dhcp",
            AddressMode::Reserved => "reserved",
            AddressMode::Static => "static",
        };
        write!(f, "{s}")
    }
}

impl AddressMode {
    /// The human-readable name of the mode for templates.
    pub fn label(&self) -> &'static str {
        match self {
            AddressMode::Reserved => "DHCP reserved",
            AddressMode::Static => "Static",
            AddressMode::Dhcp => "DHCP",
        }
    }
}

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "devices")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

    /// Normalized to lowercase colon-separated form, e.g. aa:bb:cc:dd:ee:ff.
    #[sea_orm(unique, column_type = "String(StringLen::N(17))")]
    pub mac: String,

    /// The DNS label currently in effect (after override/fallback resolution).
    #[sea_orm(column_type = "String(StringLen::N(63))")]
    pub hostname: String,
    /// The raw name/hostname UniFi reported for this client, if any.
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub unifi_name: String,
    /// When set, takes precedence over the derived hostname.
    #[sea_orm(column_type = "String(StringLen::N(63))", nullable)]
    pub override_hostname: Option<String>,

    #[sea_orm(column_type = "String(StringLen::N(45))")]
    pub ip_address: String,
    /// The global-scope IPv6 address UniFi reports for this client, if any.
    /// Link-local (fe80::/10) addresses are never stored here. Kept
    /// separate from `ip_address` (rather than overloading it) since the A
    /// and AAAA records are reconciled and applied independently.
    #[sea_orm(column_type = "String(StringLen::N(45))")]
    pub ipv6_address: String,

    /// The UnifiController this device was last seen on.
    #[sea_orm(indexed)]
    pub controller_id: i32,

    /// When set, this device's MAC is a member of an Identity: another MAC
    /// speaks for it in DNS, and this device's own record is intentionally
    /// never created/updated by the sync engine. Denormalized from
    /// IdentityMember for cheap lookups from the dashboard/device pages.
    #[sea_orm(indexed)]
    pub identity_id: Option<i32>,
    /// The UnifiNetwork (VLAN) this device is on, decided by which known
    /// network's subnet contains its address. Nil when no known subnet
    /// contains it.
    pub network_id: Option<i32>,
    /// The raw network name as reported by the controller. Display only.
    pub unifi_network_name: String,

    pub essid: String,
    pub radio_proto: String,
    pub signal: i32,
    pub sw_port: i32,
    pub uptime_seconds: i32,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    /// Reflects whether the UniFi controller is currently blocking this
    /// client's network access.
    pub blocked: bool,

    /// The DNS zone the device's current DNS record actually lives in.
    pub zone: String,

    /// Reflects whether UniFi reports this client with a fixed-IP DHCP
    /// reservation, as opposed to a dynamically leased address.
    pub is_fixed_ip: bool,

    pub address_mode: AddressMode,
    /// The reserved (Reserved) or self-configured (Static) address. Empty
    /// for Dhcp.
    #[sea_orm(column_type = "String(StringLen::N(45))")]
    pub assigned_ip: String,
    pub lease_estimated_expiry: Option<DateTimeUtc>,

    /// Marks a device an admin registered by hand.
    pub registered: bool,
    pub registered_by: String,

    /// When set, pins the device's DNS zone regardless of which
    /// network/VLAN it is on; blank means "follow the network's mapped zone".
    pub zone_override: String,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub os: String,
    #[sea_orm(column_type = "String(StringLen::N(500))")]
    pub description: String,

    #[sea_orm(indexed)]
    pub owner_username: String,
    pub owner_name: String,
    pub owner_email: String,

    /// Excluded devices are tracked but never synced to DNS.
    pub excluded: bool,

    /// Managed devices with AddressMode Static have their DNS record
    /// published and kept in sync every cycle from AssignedIP even while
    /// UniFi doesn't currently report them connected, and are never torn
    /// down by absence-based deletion.
    pub managed: bool,

    /// Reflects whether the current Hostname/IPAddress pair has been
    /// successfully written to Technitium.
    pub dns_record_synced: bool,
    pub last_sync_error: String,
    /// Mirrors `dns_record_synced`/`last_sync_error` for the AAAA record,
    /// tracked separately since it succeeds/fails independently of the A
    /// record.
    pub ipv6_dns_record_synced: bool,
    pub ipv6_last_sync_error: String,

    pub first_seen: DateTimeUtc,
    #[sea_orm(indexed)]
    pub last_seen: DateTimeUtc,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

impl Default for Model {
    fn default() -> Self {
        let zero = super::zero_time();
        Model {
            id: 0,
            mac: String::new(),
            hostname: String::new(),
            unifi_name: String::new(),
            override_hostname: None,
            ip_address: String::new(),
            ipv6_address: String::new(),
            controller_id: 0,
            identity_id: None,
            network_id: None,
            unifi_network_name: String::new(),
            essid: String::new(),
            radio_proto: String::new(),
            signal: 0,
            sw_port: 0,
            uptime_seconds: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            blocked: false,
            zone: String::new(),
            is_fixed_ip: false,
            address_mode: AddressMode::default(),
            assigned_ip: String::new(),
            lease_estimated_expiry: None,
            registered: false,
            registered_by: String::new(),
            zone_override: String::new(),
            os: String::new(),
            description: String::new(),
            owner_username: String::new(),
            owner_name: String::new(),
            owner_email: String::new(),
            excluded: false,
            managed: false,
            dns_record_synced: false,
            last_sync_error: String::new(),
            ipv6_dns_record_synced: false,
            ipv6_last_sync_error: String::new(),
            first_seen: zero,
            last_seen: zero,
            created_at: zero,
            updated_at: zero,
        }
    }
}

impl Model {
    /// Returns the override hostname if set, else the hostname.
    pub fn effective_hostname(&self) -> &str {
        match &self.override_hostname {
            Some(s) if !s.is_empty() => s,
            _ => &self.hostname,
        }
    }

    /// Returns the override hostname as a plain string, or "" if none is set.
    pub fn override_value(&self) -> &str {
        self.override_hostname.as_deref().unwrap_or("")
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
