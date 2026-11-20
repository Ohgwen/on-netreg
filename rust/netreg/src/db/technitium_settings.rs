//! The (singleton, id=1) connection to the Technitium DNS server used to
//! write records.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "technitium_settings")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    pub base_url: String,
    pub username: String,
    pub password_encrypted: String,
    pub ttl: i32,
    pub create_ptr: bool,
    /// The host (or host:port) queried for the post-write "does this
    /// actually resolve" check instead of the Technitium server itself
    /// (derived from base_url).
    pub verify_dns_server: String,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
