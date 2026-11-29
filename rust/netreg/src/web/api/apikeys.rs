use std::str::FromStr;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::db::ApiKeyScope;
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::apikeys_admin::{create_api_key, remove_api_key};
use crate::web::{AppError, AppState, JsonError};

use super::require_scope;

pub async fn list_api_keys(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let keys = crate::apikeys::list(&st.conn).await.map_err(AppError::Internal)?;
    Ok(Json(keys).into_response())
}

#[derive(Debug, Deserialize)]
pub struct CreateKeyBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    scope: String,
}

pub async fn create_api_key_handler(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<CreateKeyBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    if body.name.is_empty() {
        return Err(JsonError(AppError::Input("name is required".into())));
    }
    let Ok(scope) = ApiKeyScope::from_str(&body.scope) else {
        return Err(JsonError(AppError::Input("scope must be one of read, device_write, admin".into())));
    };
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let (raw, rec) = create_api_key(&st, &body.name, scope, &actor).await?;
    Ok((axum::http::StatusCode::CREATED, Json(json!({"key": rec, "raw_key": raw}))).into_response())
}

pub async fn delete_api_key_handler(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    remove_api_key(&st, id, &actor).await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}
