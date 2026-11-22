//! Settings page for API keys: issuing and revoking bearer tokens for
//! `/api/v1/...`.

use axum::extract::{Form, Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use serde::Deserialize;
use std::str::FromStr;

use crate::db::{ApiKey, ApiKeyScope, SyncEventAction};
use crate::web::devices::FlashQuery;
use crate::web::redirect::with_flash;
use crate::web::views::new_api_key_view;
use crate::web::{AppError, AppState, HtmlError};

pub async fn api_keys_page(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let keys = crate::apikeys::list(&st.conn).await.map_err(AppError::Internal)?;
    let views: Vec<_> = keys.into_iter().map(new_api_key_view).collect();
    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · API Keys",
        api_keys => views,
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_api_keys", ctx)?))
}

#[derive(Debug, Deserialize, Default)]
pub struct AddKeyForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub scope: String,
}

pub async fn add_api_key(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<AddKeyForm>) -> Result<Response, HtmlError> {
    if form.name.is_empty() {
        return Ok(Redirect::to(&with_flash("/settings/api-keys", "Enter a name for the key.")).into_response());
    }
    let Ok(scope) = ApiKeyScope::from_str(&form.scope) else {
        return Ok(Redirect::to(&with_flash("/settings/api-keys", "Choose a valid scope.")).into_response());
    };
    let (actor, _) = st.actor(&jar);
    let (raw, _) = create_api_key(&st, &form.name, scope, &actor).await?;
    let flash = format!("Created key: {raw} -- copy it now, it won't be shown again.");
    Ok(Redirect::to(&with_flash("/settings/api-keys", &flash)).into_response())
}

/// Generates a new API key and records the audit event.
pub async fn create_api_key(st: &AppState, name: &str, scope: ApiKeyScope, actor: &str) -> Result<(String, ApiKey), AppError> {
    let (raw, rec) = crate::apikeys::generate(&st.conn, name, actor, scope).await.map_err(AppError::Internal)?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("created API key {name:?} (scope {scope})"), true).await;
    Ok((raw, rec))
}

pub async fn delete_api_key(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    remove_api_key(&st, id, &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/api-keys", "Key revoked.")).into_response())
}

/// Revokes an API key and records the audit event.
pub async fn remove_api_key(st: &AppState, id: u32, actor: &str) -> Result<(), AppError> {
    crate::apikeys::revoke(&st.conn, id).await.map_err(AppError::Internal)?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, "revoked API key", true).await;
    Ok(())
}
