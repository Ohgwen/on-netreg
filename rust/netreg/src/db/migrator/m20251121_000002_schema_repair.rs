use sea_orm_migration::prelude::*;

/// The single squashed init migration only *creates* tables/indexes that
/// are missing; on a database that already has these tables from an
/// earlier iteration of this schema (built before some of its columns
/// were renamed), `IF NOT EXISTS` means the rename never happens and the
/// app fails at runtime with "no such column". This migration repairs
/// that drift for columns known to have been renamed.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        rename_column_if_needed(manager, "app_settings", "poll_interval", "poll_interval_secs").await?;
        // Older iterations of this schema spelled the enum variant
        // `UniFiName`/`UniFiNetworkName` (capital F), which the DeriveIden
        // macro split into "uni_fi_*"; it was later fixed to `UnifiName`/
        // `UnifiNetworkName`, which maps to "unifi_*".
        rename_column_if_needed(manager, "devices", "uni_fi_name", "unifi_name").await?;
        rename_column_if_needed(manager, "devices", "uni_fi_network_name", "unifi_network_name").await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

async fn rename_column_if_needed(manager: &SchemaManager<'_>, table: &str, from: &str, to: &str) -> Result<(), DbErr> {
    if !manager.has_table(table).await? {
        return Ok(());
    }
    if manager.has_column(table, to).await? {
        return Ok(());
    }
    if !manager.has_column(table, from).await? {
        return Ok(());
    }
    manager
        .alter_table(
            Table::alter()
                .table(Alias::new(table))
                .rename_column(Alias::new(from), Alias::new(to))
                .to_owned(),
        )
        .await
}
