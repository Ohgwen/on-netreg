//! One MAC address belonging to an Identity, with a priority (lower = tried
//! first) used by SelectActive to choose which member backs the shared DNS
//! record when more than one is currently up.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "identity_members")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    #[sea_orm(indexed)]
    pub identity_id: u32,
    #[sea_orm(column_type = "String(StringLen::N(17))")]
    pub mac: String,

    pub priority: i32,
    #[sea_orm(column_type = "String(StringLen::N(100))")]
    pub label: String,

    pub created_at: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
