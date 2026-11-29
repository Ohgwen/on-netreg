use sea_orm_migration::prelude::*;

/// Creates `oidc_sessions`: the server-side record of an active OIDC login,
/// keyed by the IdP's `sid` claim. The session cookie itself stays
/// client-side-only (see `session::Session`), but front-channel and
/// back-channel logout (OpenID Connect Front/Back-Channel Logout 1.0) are
/// both IdP-initiated with no reliable access to that cookie -- front-channel
/// is a cross-site iframe GET (SameSite=Lax cookies aren't sent on cross-site
/// subresource loads) and back-channel is a server-to-server POST with no
/// browser involved at all. This table is what either mechanism revokes by
/// `sid` (or by `subject`, for a Logout Token that omits `sid`), and what
/// `require_session` cross-checks on every authenticated request.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(OidcSession::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(OidcSession::Id).integer().not_null().auto_increment().primary_key())
                    .col(ColumnDef::new(OidcSession::Sid).text().not_null().unique_key())
                    .col(ColumnDef::new(OidcSession::Subject).text().not_null())
                    .col(ColumnDef::new(OidcSession::Username).text().not_null())
                    .col(ColumnDef::new(OidcSession::CreatedAt).timestamp_with_time_zone().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_oidc_sessions_subject")
                    .table(OidcSession::Table)
                    .col(OidcSession::Subject)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(OidcSession::Table).if_exists().to_owned()).await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
enum OidcSession {
    #[sea_orm(iden = "oidc_sessions")]
    Table,
    Id,
    Sid,
    Subject,
    Username,
    CreatedAt,
}
