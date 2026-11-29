//! A cached snapshot of a FreeIPA/LDAP user, refreshed periodically by
//! `crate::freeipa::sync_once` so the user profile page (`/users/:username`)
//! doesn't need a live LDAP round-trip on every view.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "ipa_users")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

    /// The directory login name (ldap.username_attr), e.g. "jdoe".
    #[sea_orm(unique, indexed, column_type = "String(StringLen::N(255))")]
    pub username: String,
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub display_name: String,
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub email: String,
    #[sea_orm(column_type = "String(StringLen::N(50))")]
    pub phone: String,
    #[sea_orm(column_type = "String(StringLen::N(50))")]
    pub mobile: String,
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub title: String,
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub department: String,
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub street: String,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub city: String,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub state: String,
    #[sea_orm(column_type = "String(StringLen::N(20))")]
    pub postal_code: String,
    /// The resolved username of the `manager` DN, if it pointed at another
    /// cached user; blank if unset or unresolved.
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub manager_username: String,
    /// Comma-joined group CNs from `memberOf`.
    pub groups: String,
    /// The full LDAP distinguished name, kept for troubleshooting.
    pub dn: String,

    pub synced_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
