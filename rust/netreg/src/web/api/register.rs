use std::time::Duration;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::db::{AddressMode, ApiKeyScope};
use crate::directory::Directory;
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::register::{addressing_changed, register_device, RegisterInput};
use crate::web::{AppError, AppState, JsonError};

use super::require_scope;

pub async fn register(State(st): State<AppState>, key: MaybeApiKey, Json(input): Json<RegisterInput>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let (mut dev, existed) = register_device(&st, &actor, &input).await?;

    let mode = input.mode.parse::<AddressMode>().ok();
    if addressing_changed(&dev, mode, &input.ip) {
        match crate::web::addressing::change_addressing(&st, dev.clone(), mode.unwrap(), &input.ip, &actor).await {
            Ok((d, _)) => dev = d,
            Err(e) => return Ok(Json(json!({"device": dev, "existed": existed, "addressing_error": e.to_string()})).into_response()),
        }
    }
    if existed && dev.controller_id != 0 {
        st.engine.kick();
    }
    let status = if existed { axum::http::StatusCode::OK } else { axum::http::StatusCode::CREATED };
    Ok((status, Json(json!({"device": dev, "existed": existed}))).into_response())
}

pub async fn user_search(State(st): State<AppState>, key: MaybeApiKey, Query(q): Query<std::collections::HashMap<String, String>>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let Some(dir) = st.directory().await else {
        return Err(JsonError(AppError::NotFound("LDAP is not configured".into())));
    };
    let query = q.get("q").cloned().unwrap_or_default();
    let query = query.trim();
    let users = if query.len() >= 2 {
        match tokio::time::timeout(Duration::from_secs(10), dir.search(query)).await {
            Ok(Ok(u)) => u,
            Ok(Err(e)) => return Err(JsonError(AppError::BadGateway(format!("directory search failed: {e}")))),
            Err(_) => return Err(JsonError(AppError::BadGateway("directory search failed: timed out".into()))),
        }
    } else {
        vec![]
    };
    Ok(Json(users).into_response())
}
