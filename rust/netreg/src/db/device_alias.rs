//! An extra DNS name (a CNAME) pointing at a device's own hostname.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Lives in Zone, or in the device's current zone when Zone is blank. The
/// Synced* fields mirror what is actually in DNS right now, so a rename, a
/// zone move or the device's record going away can locate and remove the
/// old CNAME.
#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "device_aliases")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

    #[sea_orm(indexed)]
    pub device_id: i32,
    /// The name relative to the zone; a device may have several labels
    /// (e.g. "www.east" in zone "example.com").
    #[sea_orm(column_type = "String(StringLen::N(253))")]
    pub label: String,
    /// Pins the alias to a zone other than the device's; blank means "the
    /// device's current zone".
    pub zone: String,

    pub synced: bool,
    pub synced_name: String,
    pub synced_target: String,
    pub synced_zone: String,
    /// The most recent DNS failure for this alias, cleared on success.
    pub last_sync_error: String,

    pub created_by: String,
    pub created_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
