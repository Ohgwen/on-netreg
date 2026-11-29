use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use sea_orm::entity::prelude::*;
use sea_orm::{QueryOrder, QuerySelect};
use serde_json::json;

use crate::db::{sync_event, ApiKeyScope, SyncEventAction};
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::{AppState, JsonError};

use super::require_scope;

pub async fn trigger_sync(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let (success, message) = match tokio::time::timeout(Duration::from_secs(60), st.engine.run_once()).await {
        Ok(Ok(())) => (true, "Sync completed.".to_string()),
        Ok(Err(e)) => (false, format!("Sync failed: {e}")),
        Err(_) => (false, "Sync failed: timed out".to_string()),
    };
    st.log_audit("", &actor, SyncEventAction::ManualSync, &message, success).await;
    let status = if success { StatusCode::OK } else { StatusCode::INTERNAL_SERVER_ERROR };
    Ok((status, Json(json!({"success": success, "message": message}))).into_response())
}

pub async fn repair_ptrs(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    match st.engine.repair_ptrs().await {
        Err(e) => {
            st.log_audit("", &actor, SyncEventAction::Ptr, format!("Reverse DNS repair failed: {e}"), false).await;
            Err(JsonError(crate::web::AppError::Internal(e)))
        }
        Ok(report) => {
            let message = format!("Reverse DNS: checked {}, fixed {}.", report.checked, report.fixed.len());
            st.log_audit("", &actor, SyncEventAction::Ptr, &message, report.errors.is_empty()).await;
            Ok(Json(json!({
                "checked": report.checked, "fixed": report.fixed, "conflicts": report.conflicts, "errors": report.errors,
            }))
            .into_response())
        }
    }
}

pub async fn repair_records(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    match st.engine.repair_records().await {
        Err(e) => {
            st.log_audit("", &actor, SyncEventAction::Repair, format!("DNS record repair failed: {e}"), false).await;
            Err(JsonError(crate::web::AppError::Internal(e)))
        }
        Ok(report) => {
            let message = format!("DNS records: checked {}, fixed {}.", report.checked, report.fixed.len());
            st.log_audit("", &actor, SyncEventAction::Repair, &message, report.errors.is_empty()).await;
            Ok(Json(json!({"checked": report.checked, "fixed": report.fixed, "errors": report.errors})).into_response())
        }
    }
}

pub async fn events(State(st): State<AppState>, key: MaybeApiKey, Query(q): Query<std::collections::HashMap<String, String>>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let mut query = sync_event::Entity::find().order_by_desc(sync_event::Column::CreatedAt).limit(200);
    if let Some(mac) = q.get("mac") {
        query = query.filter(sync_event::Column::Mac.eq(mac));
    }
    if let Some(actor) = q.get("actor") {
        query = query.filter(sync_event::Column::Actor.eq(actor));
    }
    let events = query.all(&st.conn).await.map_err(|e| JsonError(e.into()))?;
    Ok(Json(events).into_response())
}
