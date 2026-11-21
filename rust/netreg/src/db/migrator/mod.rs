pub use sea_orm_migration::prelude::*;

mod m20240101_000001_init;
mod m20251121_000002_schema_repair;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20240101_000001_init::Migration),
            Box::new(m20251121_000002_schema_repair::Migration),
        ]
    }
}
