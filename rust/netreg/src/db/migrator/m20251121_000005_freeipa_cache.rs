use sea_orm_migration::prelude::*;

/// Creates the FreeIPA profile cache tables (`ipa_users`, `ipa_hosts`),
/// populated periodically by `crate::freeipa::sync_once` rather than on
/// every page view -- see the user-page/host-linking feature plan.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(IpaUser::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(IpaUser::Id).integer().not_null().auto_increment().primary_key())
                    .col(ColumnDef::new(IpaUser::Username).string_len(255).not_null().unique_key())
                    .col(ColumnDef::new(IpaUser::DisplayName).string_len(255).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Email).string_len(255).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Phone).string_len(50).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Mobile).string_len(50).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Title).string_len(255).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Department).string_len(255).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Street).string_len(255).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::City).string_len(100).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::State).string_len(100).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::PostalCode).string_len(20).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::ManagerUsername).string_len(255).not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Groups).text().not_null().default(""))
                    .col(ColumnDef::new(IpaUser::Dn).text().not_null().default(""))
                    .col(ColumnDef::new(IpaUser::SyncedAt).timestamp_with_time_zone().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(IpaHost::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(IpaHost::Id).integer().not_null().auto_increment().primary_key())
                    .col(ColumnDef::new(IpaHost::Fqdn).string_len(255).not_null().unique_key())
                    .col(ColumnDef::new(IpaHost::Description).string_len(500).not_null().default(""))
                    .col(ColumnDef::new(IpaHost::MacAddresses).text().not_null().default(""))
                    .col(ColumnDef::new(IpaHost::Groups).text().not_null().default(""))
                    .col(ColumnDef::new(IpaHost::Dn).text().not_null().default(""))
                    .col(ColumnDef::new(IpaHost::SyncedAt).timestamp_with_time_zone().not_null())
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(IpaHost::Table).if_exists().to_owned()).await?;
        manager.drop_table(Table::drop().table(IpaUser::Table).if_exists().to_owned()).await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
enum IpaUser {
    #[sea_orm(iden = "ipa_users")]
    Table,
    Id,
    Username,
    DisplayName,
    Email,
    Phone,
    Mobile,
    Title,
    Department,
    Street,
    City,
    State,
    PostalCode,
    ManagerUsername,
    Groups,
    Dn,
    SyncedAt,
}

#[derive(DeriveIden)]
enum IpaHost {
    #[sea_orm(iden = "ipa_hosts")]
    Table,
    Id,
    Fqdn,
    Description,
    MacAddresses,
    Groups,
    Dn,
    SyncedAt,
}
