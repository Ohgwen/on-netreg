//! An append-only audit log entry: either a sync-loop action taken against a
//! device's DNS record, or an admin action taken from the dashboard/settings
//! UI.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, EnumIter, DeriveActiveEnum, Serialize, Deserialize,
)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(32))")]
#[serde(rename_all = "snake_case")]
pub enum SyncEventAction {
    #[sea_orm(string_value = "create")]
    Create,
    #[sea_orm(string_value = "update")]
    Update,
    #[sea_orm(string_value = "delete")]
    Delete,
    #[sea_orm(string_value = "error")]
    Error,
    // Admin-driven actions, logged from the dashboard/settings handlers
    // rather than the sync engine.
    #[sea_orm(string_value = "override")]
    Override,
    #[sea_orm(string_value = "exclude")]
    Exclude,
    #[sea_orm(string_value = "include")]
    Include,
    #[sea_orm(string_value = "managed")]
    Managed,
    #[sea_orm(string_value = "forget")]
    Forget,
    #[sea_orm(string_value = "manual_sync")]
    ManualSync,
    #[sea_orm(string_value = "addressing")]
    Addressing,
    #[sea_orm(string_value = "push_name")]
    PushName,
    #[sea_orm(string_value = "ptr")]
    Ptr,
    /// A record recreated because the live Technitium state didn't match
    /// what netreg expected there.
    #[sea_orm(string_value = "repair")]
    Repair,
    #[sea_orm(string_value = "settings_change")]
    SettingsChange,
    #[sea_orm(string_value = "register")]
    Register,
    #[sea_orm(string_value = "assign")]
    Assign,
    #[sea_orm(string_value = "alias")]
    Alias,
    #[sea_orm(string_value = "dns_record")]
    DnsRecord,
    #[sea_orm(string_value = "network")]
    Network,
}

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "sync_events")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

    pub device_id: Option<i32>,
    #[sea_orm(indexed, column_type = "String(StringLen::N(17))")]
    pub mac: String,

    pub action: SyncEventAction,
    pub detail: String,
    pub success: bool,

    /// SystemActor for sync-engine events, or the logged-in user's display
    /// name/email for actions taken from the webapp.
    #[sea_orm(indexed)]
    pub actor: String,

    #[sea_orm(indexed)]
    pub created_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
