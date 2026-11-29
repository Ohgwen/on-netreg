//! Groups multiple MAC addresses that represent the same logical device
//! under a single DNS record.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "identities")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

    /// The DNS hostname label, unless override_hostname is set.
    #[sea_orm(column_type = "String(StringLen::N(63))")]
    pub name: String,
    #[sea_orm(column_type = "String(StringLen::N(63))", nullable)]
    pub override_hostname: Option<String>,

    /// A fixed, admin-chosen DNS zone. Unlike a per-MAC Device, an
    /// Identity's zone does not follow whichever site/network the active
    /// member is currently on.
    pub zone: String,

    /// Excluded identities are tracked but never synced to DNS.
    pub excluded: bool,

    /// The member MAC currently backing the DNS record.
    #[sea_orm(column_type = "String(StringLen::N(17))")]
    pub active_mac: String,
    #[sea_orm(column_type = "String(StringLen::N(45))")]
    pub ip_address: String,
    /// The hostname label currently reflected in the DNS record.
    #[sea_orm(column_type = "String(StringLen::N(63))")]
    pub synced_hostname: String,
    pub dns_record_synced: bool,
    pub last_sync_error: String,

    /// The outcome of the most recent post-write DNS lookup confirming the
    /// record actually resolves as expected.
    pub last_verified_at: Option<DateTimeUtc>,
    pub last_verify_error: String,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

impl Model {
    /// Returns the override hostname if set, else the name.
    pub fn effective_hostname(&self) -> &str {
        match &self.override_hostname {
            Some(s) if !s.is_empty() => s,
            _ => &self.name,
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
