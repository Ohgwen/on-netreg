//! The (singleton, id=1) connection to the Technitium DNS server used to
//! write records.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "technitium_settings")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,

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

impl Default for Model {
    fn default() -> Self {
        let zero = super::zero_time();
        Model {
            id: 0,
            base_url: String::new(),
            username: String::new(),
            password_encrypted: String::new(),
            ttl: 0,
            create_ptr: false,
            verify_dns_server: String::new(),
            created_at: zero,
            updated_at: zero,
        }
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
