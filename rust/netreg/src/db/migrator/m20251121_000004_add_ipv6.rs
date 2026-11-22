use sea_orm_migration::prelude::*;

/// Adds IPv6 tracking to devices: the address UniFi reports (if any), and
/// whether/why its AAAA record is in sync, mirroring the existing
/// `ip_address`/`dns_record_synced`/`last_sync_error` trio for IPv4. Kept
/// as separate columns (rather than reusing the IPv4 ones) because the A
/// and AAAA records are reconciled and applied independently -- a device
/// can have a working A record and a failing AAAA record, or vice versa.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        add_column_if_missing(manager, "devices", "ipv6_address", ColumnDef::new(Alias::new("ipv6_address")).string_len(45).not_null().default("").take()).await?;
        add_column_if_missing(manager, "devices", "ipv6_dns_record_synced", ColumnDef::new(Alias::new("ipv6_dns_record_synced")).boolean().not_null().default(false).take()).await?;
        add_column_if_missing(manager, "devices", "ipv6_last_sync_error", ColumnDef::new(Alias::new("ipv6_last_sync_error")).text().not_null().default("").take()).await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

async fn add_column_if_missing(manager: &SchemaManager<'_>, table: &str, column: &str, def: ColumnDef) -> Result<(), DbErr> {
    if !manager.has_table(table).await? {
        return Ok(());
    }
    if manager.has_column(table, column).await? {
        return Ok(());
    }
    manager.alter_table(Table::alter().table(Alias::new(table)).add_column(def).to_owned()).await
}
