//! The (singleton, id=1) set of global sync defaults, editable from the
//! webapp's General settings page.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "app_settings")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    /// The last-resort fallback zone for any client whose controller also
    /// has no default_zone set.
    pub default_zone: String,

    pub fallback_pattern: String,
    pub remove_after_absence_days: i64,
    /// Stored as whole seconds (unlike Go's time.Duration/nanoseconds).
    pub poll_interval_secs: i64,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

impl Model {
    pub fn poll_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.poll_interval_secs.max(0) as u64)
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
