pub use sea_orm_migration::prelude::*;

mod m20240101_000001_init;
mod m20251121_000002_schema_repair;
mod m20251121_000003_backfill_sync_event_mac;
mod m20251121_000004_add_ipv6;
mod m20251121_000005_freeipa_cache;
mod m20251121_000006_settings_tables;
mod m20251121_000007_oauth_settings;
mod m20251121_000008_oidc_sessions;
mod m20261129_000009_controller_sync_devices;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20240101_000001_init::Migration),
            Box::new(m20251121_000002_schema_repair::Migration),
            Box::new(m20251121_000003_backfill_sync_event_mac::Migration),
            Box::new(m20251121_000004_add_ipv6::Migration),
            Box::new(m20251121_000005_freeipa_cache::Migration),
            Box::new(m20251121_000006_settings_tables::Migration),
            Box::new(m20251121_000007_oauth_settings::Migration),
            Box::new(m20251121_000008_oidc_sessions::Migration),
            Box::new(m20261129_000009_controller_sync_devices::Migration),
        ]
    }
}
