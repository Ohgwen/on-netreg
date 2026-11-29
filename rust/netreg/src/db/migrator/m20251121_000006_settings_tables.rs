use sea_orm_migration::prelude::*;

/// Creates the `ldap_settings` and `oidc_settings` singleton tables, so
/// LDAP/FreeIPA and the OIDC admin-group gate become editable from the
/// Settings UI (see `settings::load_ldap`/`load_oidc`) instead of
/// config.yaml-only.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(LdapSettings::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(LdapSettings::Id).integer().not_null().primary_key())
                    .col(ColumnDef::new(LdapSettings::Url).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::BindDn).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::BindPasswordEncrypted).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::BaseDn).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::StartTls).boolean().not_null().default(false))
                    .col(ColumnDef::new(LdapSettings::InsecureSkipVerify).boolean().not_null().default(false))
                    .col(ColumnDef::new(LdapSettings::UserFilter).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::UsernameAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::DisplayNameAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::MailAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::TimeoutSecs).big_integer().not_null().default(0))
                    .col(ColumnDef::new(LdapSettings::PhoneAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::MobileAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::TitleAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::DepartmentAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::StreetAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::CityAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::StateAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::PostalCodeAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::ManagerAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::MemberofAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::HostsBaseDn).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::HostObjectClass).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::HostFqdnAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::HostMacaddressAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::HostDescriptionAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::HostMemberofAttr).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::WebUrl).text().not_null().default(""))
                    .col(ColumnDef::new(LdapSettings::CacheSyncIntervalSecs).big_integer().not_null().default(0))
                    .col(ColumnDef::new(LdapSettings::CreatedAt).timestamp_with_time_zone().not_null())
                    .col(ColumnDef::new(LdapSettings::UpdatedAt).timestamp_with_time_zone().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(OidcSettings::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(OidcSettings::Id).integer().not_null().primary_key())
                    .col(ColumnDef::new(OidcSettings::GroupsClaim).text().not_null().default(""))
                    .col(ColumnDef::new(OidcSettings::AdminGroup).text().not_null().default(""))
                    .col(ColumnDef::new(OidcSettings::CreatedAt).timestamp_with_time_zone().not_null())
                    .col(ColumnDef::new(OidcSettings::UpdatedAt).timestamp_with_time_zone().not_null())
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(OidcSettings::Table).if_exists().to_owned()).await?;
        manager.drop_table(Table::drop().table(LdapSettings::Table).if_exists().to_owned()).await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
enum LdapSettings {
    #[sea_orm(iden = "ldap_settings")]
    Table,
    Id,
    Url,
    BindDn,
    BindPasswordEncrypted,
    BaseDn,
    StartTls,
    InsecureSkipVerify,
    UserFilter,
    UsernameAttr,
    DisplayNameAttr,
    MailAttr,
    TimeoutSecs,
    PhoneAttr,
    MobileAttr,
    TitleAttr,
    DepartmentAttr,
    StreetAttr,
    CityAttr,
    StateAttr,
    PostalCodeAttr,
    ManagerAttr,
    MemberofAttr,
    HostsBaseDn,
    HostObjectClass,
    HostFqdnAttr,
    HostMacaddressAttr,
    HostDescriptionAttr,
    HostMemberofAttr,
    WebUrl,
    CacheSyncIntervalSecs,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum OidcSettings {
    #[sea_orm(iden = "oidc_settings")]
    Table,
    Id,
    GroupsClaim,
    AdminGroup,
    CreatedAt,
    UpdatedAt,
}
