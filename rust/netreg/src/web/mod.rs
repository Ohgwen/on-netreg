//! The authenticated dashboard and JSON API: viewing devices, editing
//! hostname overrides, excluding devices from DNS sync, forgetting
//! devices, triggering a manual sync, viewing the sync/audit log, the
//! admin-only Settings pages, and the `/api/v1/...` JSON equivalent of all
//! of it.

pub mod addressing;
pub mod aliases;
mod apikey_mw;
pub mod apikeys_admin;
pub mod api;
pub mod devices;
pub mod identities;
pub mod networks;
pub mod oidc;
pub mod records;
pub mod redirect;
pub mod register;
pub mod settings;
pub mod static_assets;
mod templates;
#[cfg(test)]
mod tests;
pub mod users;
mod views;

use std::ops::Deref;
use std::sync::Arc;

use axum::extract::FromRef;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::{Key, PrivateCookieJar};
use sea_orm::DatabaseConnection;
use serde_json::json;

use crate::config::Config;
use crate::directory::Directory;
use crate::sync::Engine;

pub use apikey_mw::require_api_key;
pub use oidc::Authenticator;

/// A problem with what the caller/admin entered (as opposed to a server
/// fault), safe to show back on a form or as a 400 JSON error.
#[derive(Debug, Clone)]
pub struct InputError(pub String);

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for InputError {}

/// The shared error type for both the HTML and JSON handler families. An
/// [`AppError::Input`] is the caller's fault (safe to echo back); anything
/// else is a server-side fault.
#[derive(Debug)]
pub enum AppError {
    Input(String),
    NotFound(String),
    Forbidden(String),
    BadGateway(String),
    Internal(anyhow::Error),
}

impl AppError {
    fn status_and_message(&self) -> (StatusCode, String) {
        match self {
            AppError::Input(m) => (StatusCode::BAD_REQUEST, m.clone()),
            AppError::NotFound(m) => (StatusCode::NOT_FOUND, m.clone()),
            AppError::Forbidden(m) => (StatusCode::FORBIDDEN, m.clone()),
            AppError::BadGateway(m) => (StatusCode::BAD_GATEWAY, m.clone()),
            AppError::Internal(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppError::Input(m) | AppError::NotFound(m) | AppError::Forbidden(m) | AppError::BadGateway(m) => write!(f, "{m}"),
            AppError::Internal(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for AppError {}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        if e.downcast_ref::<InputError>().is_some() {
            return AppError::Input(e.to_string());
        }
        AppError::Internal(e)
    }
}

impl From<InputError> for AppError {
    fn from(e: InputError) -> Self {
        AppError::Input(e.0)
    }
}

impl From<sea_orm::DbErr> for AppError {
    fn from(e: sea_orm::DbErr) -> Self {
        AppError::Internal(e.into())
    }
}

/// Renders an [`AppError`] as Go's `http.Error` would: a plain-text body
/// with the matching status code. Used by the HTML dashboard handlers.
pub struct HtmlError(pub AppError);
impl From<AppError> for HtmlError {
    fn from(e: AppError) -> Self {
        HtmlError(e)
    }
}
impl From<anyhow::Error> for HtmlError {
    fn from(e: anyhow::Error) -> Self {
        HtmlError(e.into())
    }
}
impl From<sea_orm::DbErr> for HtmlError {
    fn from(e: sea_orm::DbErr) -> Self {
        HtmlError(e.into())
    }
}
impl IntoResponse for HtmlError {
    fn into_response(self) -> Response {
        let (status, msg) = self.0.status_and_message();
        (status, msg).into_response()
    }
}

/// Renders an [`AppError`] as `{"error": "..."}`. Used by the `/api/v1/...`
/// handlers.
pub struct JsonError(pub AppError);
impl From<AppError> for JsonError {
    fn from(e: AppError) -> Self {
        JsonError(e)
    }
}
impl From<anyhow::Error> for JsonError {
    fn from(e: anyhow::Error) -> Self {
        JsonError(e.into())
    }
}
impl From<sea_orm::DbErr> for JsonError {
    fn from(e: sea_orm::DbErr) -> Self {
        JsonError(e.into())
    }
}
impl IntoResponse for JsonError {
    fn into_response(self) -> Response {
        let (status, msg) = self.0.status_and_message();
        (status, Json(json!({"error": msg}))).into_response()
    }
}

pub struct Inner {
    pub conn: DatabaseConnection,
    pub secret_key: [u8; 32],
    pub cookie_key: Key,
    pub engine: Arc<Engine>,
    pub templates: templates::Templates,
    pub authenticator: Option<Authenticator>,
    pub auth_enabled: bool,
    /// The config.yaml/env-loaded config, kept around so `settings::load_*`
    /// calls can overlay it onto DB/UI-managed values -- see
    /// `settings::overlay`. Never re-read from disk after startup.
    pub cfg: Config,
    /// Test-only seam: when set, `directory()` returns this directly
    /// instead of building an `LdapDirectory` from the merged DB/config
    /// settings, so tests can inject a fake without a real LDAP server.
    /// Always `None` outside `for_test`.
    pub directory_override: Option<Arc<dyn Directory>>,
}

/// The shared application state handed to every axum handler. A thin,
/// `Clone`-cheap wrapper around an `Arc<Inner>` -- see the
/// [`axum_extra::extract::cookie::PrivateCookieJar`] docs for why this
/// can't just be `Arc<Inner>` directly (its `Key` extractor needs
/// `FromRef<S>`, which can't be implemented through an opaque `Arc`).
#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        state.0.cookie_key.clone()
    }
}

impl AppState {
    /// Builds a minimal AppState for unit tests: auth disabled, no OIDC,
    /// and an Engine whose UniFi/DNS client factories panic if ever
    /// actually invoked (every web-layer code path under test reaches DNS
    /// and UniFi only through `dns_client()`/`unifi_writer()`, which fail
    /// closed when those services simply aren't configured in the test
    /// DB -- the same as a real, not-yet-configured instance).
    #[cfg(test)]
    pub fn for_test(conn: DatabaseConnection, directory: Option<Arc<dyn Directory>>) -> Self {
        let new_unifi: crate::sync::NewUnifiClientFn = Box::new(|_: &crate::config::UnifiConfig| -> anyhow::Result<Arc<dyn crate::sync::UnifiClient>> {
            anyhow::bail!("no unifi client in test")
        });
        let new_dns: crate::sync::NewDnsClientFn = Box::new(|_: &crate::config::TechnitiumConfig| -> Arc<dyn crate::sync::DnsClient> { panic!("no dns client in test") });
        let engine = Arc::new(Engine::new(conn.clone(), [0u8; 32], Config::default(), new_unifi, new_dns));
        AppState(Arc::new(Inner {
            conn,
            secret_key: [0u8; 32],
            cookie_key: Key::from(&[0u8; 64]),
            engine,
            templates: templates::Templates::load(),
            authenticator: None,
            auth_enabled: false,
            cfg: Config::default(),
            directory_override: directory,
        }))
    }

    pub fn new(
        conn: DatabaseConnection,
        cfg: &Config,
        engine: Arc<Engine>,
        authenticator: Option<Authenticator>,
    ) -> Self {
        let secret_key = crate::settings::key(&cfg.server.session_secret);
        let cookie_key = Key::derive_from(cfg.server.session_secret.as_bytes());
        AppState(Arc::new(Inner {
            conn,
            secret_key,
            cookie_key,
            engine,
            templates: templates::Templates::load(),
            authenticator,
            auth_enabled: cfg.server.auth_enabled,
            cfg: cfg.clone(),
            directory_override: None,
        }))
    }

    pub async fn dns_client(&self) -> Result<crate::technitium::Client, AppError> {
        let cfg = crate::settings::load_technitium(&self.conn, &self.secret_key, &self.cfg)
            .await
            .map_err(AppError::from)?;
        Ok(crate::technitium::Client::new(&cfg))
    }

    /// Returns the merged (DB, with config.yaml overlaid) LDAP/FreeIPA
    /// settings. A read error is logged and treated the same as "LDAP not
    /// configured" by callers that only check `.enabled()` --
    /// `directory()`/`ipa_web_url()` below never fail outright for it.
    pub async fn ldap_config(&self) -> Option<crate::config::LdapConfig> {
        match crate::settings::load_ldap(&self.conn, &self.secret_key, &self.cfg).await {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                tracing::warn!(error = %e, "loading ldap settings failed");
                None
            }
        }
    }

    /// Builds an LDAP directory client from the merged settings, fresh on
    /// every call -- mirrors `dns_client()`/`unifi_writer()`, so editing
    /// LDAP settings from the Settings UI takes effect immediately, no
    /// restart required. `None` when LDAP isn't configured (or a test has
    /// injected a fake via `for_test`).
    pub async fn directory(&self) -> Option<Arc<dyn Directory>> {
        if let Some(d) = &self.directory_override {
            return Some(d.clone());
        }
        match self.ldap_config().await {
            Some(cfg) if cfg.enabled() => Some(Arc::new(crate::directory::LdapDirectory::new(cfg)) as Arc<dyn Directory>),
            _ => None,
        }
    }

    /// The FreeIPA WebUI base URL from the merged LDAP settings, or "" if
    /// unset/unconfigured.
    pub async fn ipa_web_url(&self) -> String {
        self.ldap_config().await.map(|c| c.web_url).unwrap_or_default()
    }

    /// The display name/email and admin-ness of the logged-in user, from
    /// the session cookie -- or, with auth disabled, "" and admin=true for
    /// every visitor (matching Go's `-disable-auth` behavior).
    pub fn actor(&self, jar: &PrivateCookieJar) -> (String, bool) {
        if !self.auth_enabled {
            return (String::new(), true);
        }
        let session = crate::session::Session::from_jar(jar);
        (oidc::current_user(&session), oidc::current_user_is_admin(&session))
    }

    /// Records an admin-driven action taken from the dashboard, so it
    /// shows up in the same unified audit log the sync engine writes to.
    pub async fn log_audit(&self, mac: &str, actor: &str, action: crate::db::sync_event::SyncEventAction, detail: impl Into<String>, success: bool) {
        use sea_orm::ActiveValue::Set;
        let actor = if actor.is_empty() { crate::db::SYSTEM_ACTOR } else { actor };
        let event = crate::db::sync_event::ActiveModel {
            mac: Set(mac.to_string()),
            action: Set(action),
            detail: Set(detail.into()),
            success: Set(success),
            actor: Set(actor.to_string()),
            created_at: Set(chrono::Utc::now()),
            ..Default::default()
        };
        if let Err(e) = sea_orm::ActiveModelTrait::insert(event, &self.conn).await {
            tracing::error!(error = %e, "failed to record audit event");
        }
    }

    pub async fn unifi_writer(&self, controller_id: i32) -> Result<crate::unifi::Api, AppError> {
        let controllers = crate::settings::load_controllers(&self.conn, &self.secret_key, &self.cfg)
            .await
            .map_err(AppError::from)?;
        let ctrl = controllers
            .into_iter()
            .find(|c| c.id == controller_id)
            .ok_or_else(|| AppError::Internal(anyhow::anyhow!("unifi controller {controller_id} not found or disabled")))?;
        crate::unifi::Api::new(&ctrl.config).map_err(AppError::Internal)
    }
}
