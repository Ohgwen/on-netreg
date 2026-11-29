//! A server-side record of an active OIDC login, keyed by the IdP's `sid`
//! claim -- see `crate::oidc_sessions` for the create/check/revoke lifecycle
//! and why this exists despite sessions otherwise living entirely in the
//! browser cookie (`crate::session::Session`).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "oidc_sessions")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    #[sea_orm(unique)]
    pub sid: String,
    pub subject: String,
    pub username: String,
    pub created_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
