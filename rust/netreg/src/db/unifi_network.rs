//! A network/VLAN netreg knows about, mapped to the DNS zone its clients
//! should sync to.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Most networks are imported from a UnifiController; Manual ones are added
/// by an admin in netreg. Either way, a device belongs to whichever
/// network's ip_subnet contains its address.
#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "unifi_networks")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

    /// The controller this network was imported from; 0 for a Manual network.
    #[sea_orm(indexed)]
    pub controller_id: i32,

    /// The controller's own id (_id) for this network, used to upsert on
    /// refresh without losing the user-assigned zone. For a Manual network
    /// it is a generated "manual:" id that only keeps the unique index
    /// happy.
    #[sea_orm(column_type = "String(StringLen::N(64))")]
    pub unifi_network_id: String,

    /// Marks a network added in netreg rather than imported from a
    /// controller. Manual networks win over imported ones with the same
    /// subnet, and a controller refresh never touches them.
    pub manual: bool,

    pub name: String,
    pub vlan: i32,
    pub ip_subnet: String,

    /// If known, used to compute an estimated lease expiry for devices on
    /// this network (last_seen + this duration).
    pub dhcp_lease_time_seconds: i32,

    /// The DNS zone clients on this network sync to. Empty means
    /// "unmapped" -- falls back to the controller's default_zone.
    pub zone: String,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

impl Default for Model {
    fn default() -> Self {
        let zero = super::zero_time();
        Model {
            id: 0,
            controller_id: 0,
            unifi_network_id: String::new(),
            manual: false,
            name: String::new(),
            vlan: 0,
            ip_subnet: String::new(),
            dhcp_lease_time_seconds: 0,
            zone: String::new(),
            created_at: zero,
            updated_at: zero,
        }
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
