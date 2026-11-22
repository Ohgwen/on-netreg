//! The (singleton, id=1) OAuth/OIDC connection settings, editable from the
//! webapp's Settings > OAuth/OIDC page. Mirrors `config::OidcConfig`
//! field-for-field (`scopes` stored as a comma-separated string, since
//! there's one text column per field); see
//! `settings::load_oidc` for how config.yaml overlays on top of this row.
//! Editing any of this still needs a restart -- `web::Authenticator`
//! bakes in a provider-discovery client at startup, and the
//! `/login`/`/auth/callback` routes are only registered if one was built.

use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
#[sea_orm(table_name = "oidc_settings")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: u32,

    pub issuer_url: String,
    pub client_id: String,
    pub client_secret_encrypted: String,
    pub redirect_url: String,
    pub scopes: String,
    pub groups_claim: String,
    pub admin_group: String,

    pub created_at: DateTimeUtc,
    pub updated_at: DateTimeUtc,
}

impl Default for Model {
    fn default() -> Self {
        let zero = super::zero_time();
        Model {
            id: 0,
            issuer_url: String::new(),
            client_id: String::new(),
            client_secret_encrypted: String::new(),
            redirect_url: String::new(),
            scopes: String::new(),
            groups_claim: String::new(),
            admin_group: String::new(),
            created_at: zero,
            updated_at: zero,
        }
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
