//! Authenticates a caller of /api/v1/... as a bearer token.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// Caps what an API key can do, checked on every /api/v1/... request.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, EnumIter, DeriveActiveEnum, Serialize, Deserialize, Default,
)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(16))")]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyScope {
    /// Permits only GET endpoints.
    #[sea_orm(string_value = "read")]
    #[default]
    Read,
    /// Additionally permits device mutations, alias mutations,
    /// registration, and sync triggers -- day-to-day automation, but not
    /// infrastructure config.
    #[sea_orm(string_value = "device_write")]
    DeviceWrite,
    /// Permits everything, including UniFi/Technitium credentials,
    /// networks, identities, and API key management itself.
    #[sea_orm(string_value = "admin")]
    Admin,
}

impl ApiKeyScope {
    /// Reports whether a key with this scope is allowed to perform an
    /// operation that requires at least `need`.
    pub fn permits(&self, need: ApiKeyScope) -> bool {
        *self >= need
    }
}

impl std::str::FromStr for ApiKeyScope {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "read" => Ok(ApiKeyScope::Read),
            "device_write" => Ok(ApiKeyScope::DeviceWrite),
            "admin" => Ok(ApiKeyScope::Admin),
            _ => Err(()),
        }
    }
}

impl std::fmt::Display for ApiKeyScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ApiKeyScope::Read => "read",
            ApiKeyScope::DeviceWrite => "device_write",
            ApiKeyScope::Admin => "admin",
        };
        write!(f, "{s}")
    }
}

/// Only the SHA-256 hash of the raw key is stored; the raw key is shown
/// once, at creation, and can't be recovered afterwards.
#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "api_keys")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    pub name: String,
    /// The first 8 characters of the raw key, kept so the dashboard can show
    /// which key is which without storing the whole thing.
    #[sea_orm(column_type = "String(StringLen::N(8))")]
    pub key_prefix: String,
    /// hex(sha256(raw key)), looked up on every API request.
    #[sea_orm(unique, column_type = "String(StringLen::N(64))")]
    pub key_hash: String,
    /// Caps what this key can do. Defaults to the least-privileged tier, so
    /// a key created before scopes existed never silently ends up with
    /// admin access.
    pub scope: ApiKeyScope,

    pub created_by: String,
    pub created_at: DateTimeUtc,
    pub last_used_at: Option<DateTimeUtc>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
