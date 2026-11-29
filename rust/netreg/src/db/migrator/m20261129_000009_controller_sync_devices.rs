use sea_orm_migration::prelude::*;

/// Adds `unifi_controllers.sync_devices`: whether a controller's own
/// infrastructure devices (APs, switches, gateways) are pulled in and
/// synced to DNS alongside its clients. Off by default, so existing
/// controllers keep syncing exactly what they did before.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_table("unifi_controllers").await? || manager.has_column("unifi_controllers", "sync_devices").await? {
            return Ok(());
        }
        manager
            .alter_table(
                Table::alter()
                    .table(Alias::new("unifi_controllers"))
                    .add_column(ColumnDef::new(Alias::new("sync_devices")).boolean().not_null().default(false))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}
