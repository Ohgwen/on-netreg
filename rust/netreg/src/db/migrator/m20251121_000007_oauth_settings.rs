use sea_orm_migration::prelude::*;

/// Adds the OIDC connection fields (issuer/client/secret/redirect/scopes)
/// to `oidc_settings`, so the whole OAuth/OIDC connection -- not just the
/// admin-group gate added by `m20251121_000006_settings_tables` -- becomes
/// editable from the Settings UI, with config.yaml/env still able to
/// override any field (see `settings::load_oidc`). Changing these still
/// needs a restart: `web::Authenticator` bakes in a provider-discovery
/// client at startup and the `/login`/`/auth/callback` routes are only
/// registered if one was built.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        add_column_if_missing(manager, "oidc_settings", "issuer_url", ColumnDef::new(Alias::new("issuer_url")).text().not_null().default("").take()).await?;
        add_column_if_missing(manager, "oidc_settings", "client_id", ColumnDef::new(Alias::new("client_id")).text().not_null().default("").take()).await?;
        add_column_if_missing(manager, "oidc_settings", "client_secret_encrypted", ColumnDef::new(Alias::new("client_secret_encrypted")).text().not_null().default("").take()).await?;
        add_column_if_missing(manager, "oidc_settings", "redirect_url", ColumnDef::new(Alias::new("redirect_url")).text().not_null().default("").take()).await?;
        add_column_if_missing(manager, "oidc_settings", "scopes", ColumnDef::new(Alias::new("scopes")).text().not_null().default("").take()).await?;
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
