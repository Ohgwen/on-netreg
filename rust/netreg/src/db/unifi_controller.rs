//! One UniFi OS console (UDM, UDM-Pro, Cloud Gateway, classic controller)
//! whose clients netreg pulls in and syncs to DNS. Credentials are stored
//! encrypted; see crate::settings.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "unifi_controllers")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

    #[sea_orm(unique, column_type = "String(StringLen::N(100))")]
    pub name: String,
    pub base_url: String,
    pub username: String,
    pub password_encrypted: String,
    pub site: String,
    pub insecure_skip_verify: bool,
    /// Also sync this controller's own infrastructure devices (APs,
    /// switches, gateways) to DNS, not just its clients.
    pub sync_devices: bool,

    /// Used for any client whose network has no explicit UnifiNetwork::zone
    /// mapping.
    pub default_zone: String,

    pub enabled: bool,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
