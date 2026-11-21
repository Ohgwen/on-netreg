use sea_orm::Statement;
use sea_orm_migration::prelude::*;

/// Same root cause as the previous repair migration: `sync_events.mac` was
/// created (by an earlier iteration of this schema) without the `NOT NULL
/// DEFAULT ''` the current migration declares, and some historical rows
/// have a literal NULL there. sea-orm decodes the column as a non-nullable
/// `String`, so any query touching one of those rows -- e.g. loading the
/// sync log -- fails with "a null value was encountered while decoding
/// mac". New rows are never affected (every insert in this codebase sets
/// `mac` explicitly), so a one-time backfill is enough.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_table("sync_events").await? {
            return Ok(());
        }
        let conn = manager.get_connection();
        let backend = conn.get_database_backend();
        conn.execute(Statement::from_string(backend, "UPDATE sync_events SET mac = '' WHERE mac IS NULL".to_owned()))
            .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}
