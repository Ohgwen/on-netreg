//! A cached snapshot of a FreeIPA host entry, refreshed periodically by
//! `crate::freeipa::sync_once`. Matched to a `Device` by FQDN
//! (hostname.zone) to show/link its FreeIPA host page.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "ipa_hosts")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    /// The host's fully-qualified domain name (ldap.host_fqdn_attr).
    #[sea_orm(unique, indexed, column_type = "String(StringLen::N(255))")]
    pub fqdn: String,
    #[sea_orm(column_type = "String(StringLen::N(500))")]
    pub description: String,
    /// Comma-joined MAC addresses, if the host entry records any.
    pub mac_addresses: String,
    /// Comma-joined hostgroup CNs from `memberOf`.
    pub groups: String,
    /// The full LDAP distinguished name, kept for troubleshooting.
    pub dn: String,

    pub synced_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
