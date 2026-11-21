use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sea_orm::entity::prelude::*;
use sea_orm::QueryOrder;
use serde::Deserialize;
use serde_json::json;

use crate::db::{identity, identity_member, ApiKeyScope};
use crate::macaddr;
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::identities::{add_member, create_identity, remove_identity, remove_member, save_identity, save_member};
use crate::web::views::new_identity_view;
use crate::web::{AppError, AppState, JsonError};

use super::require_scope;

async fn api_identity_by_id(conn: &DatabaseConnection, id: u32) -> Result<identity::Model, JsonError> {
    identity::Entity::find_by_id(id).one(conn).await.map_err(|e| JsonError(e.into()))?.ok_or_else(|| JsonError(AppError::NotFound("identity not found".into())))
}

async fn api_member_by_id(conn: &DatabaseConnection, id: u32) -> Result<identity_member::Model, JsonError> {
    identity_member::Entity::find_by_id(id).one(conn).await.map_err(|e| JsonError(e.into()))?.ok_or_else(|| JsonError(AppError::NotFound("member not found".into())))
}

pub async fn list_identities(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let identities = identity::Entity::find().order_by_asc(identity::Column::Name).all(&st.conn).await.map_err(|e| JsonError(e.into()))?;
    let members = identity_member::Entity::find().order_by_asc(identity_member::Column::Priority).all(&st.conn).await.map_err(|e| JsonError(e.into()))?;
    let mut by_identity: HashMap<u32, Vec<identity_member::Model>> = HashMap::new();
    for m in members {
        by_identity.entry(m.identity_id).or_default().push(m);
    }
    let views: Vec<_> = identities.into_iter().map(|i| new_identity_view(i.clone(), by_identity.remove(&i.id).unwrap_or_default())).collect();
    Ok(Json(views).into_response())
}

#[derive(Debug, Deserialize)]
pub struct IdentityBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    zone: String,
}

pub async fn add_identity(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<IdentityBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let ident = create_identity(&st, &body.name, &body.zone, &actor).await?;
    Ok((axum::http::StatusCode::CREATED, Json(ident)).into_response())
}

#[derive(Debug, Deserialize)]
pub struct EditIdentityBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    zone: String,
    #[serde(default)]
    override_hostname: String,
    #[serde(default)]
    excluded: bool,
}

pub async fn edit_identity(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<u32>, Json(body): Json<EditIdentityBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let ident = api_identity_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let override_hostname = if body.override_hostname.is_empty() { None } else { Some(body.override_hostname) };
    let ident = save_identity(&st, ident, &body.name, &body.zone, override_hostname, body.excluded, &actor).await?;
    Ok(Json(ident).into_response())
}

pub async fn delete_identity(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<u32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let ident = api_identity_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    remove_identity(&st, ident, &actor).await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

#[derive(Debug, Deserialize)]
pub struct AddMemberBody {
    #[serde(default, rename = "MAC")]
    mac: String,
    #[serde(default, rename = "Priority")]
    priority: i32,
    #[serde(default, rename = "Label")]
    label: String,
}

pub async fn add_identity_member(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<u32>, Json(body): Json<AddMemberBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let ident = api_identity_by_id(&st.conn, id).await?;
    let mac = macaddr::normalize(&body.mac);
    if mac.is_empty() {
        return Err(JsonError(AppError::Input("a MAC address is required".into())));
    }
    let member = add_member(&st, &ident, &mac, body.priority, &body.label).await?;
    Ok((axum::http::StatusCode::CREATED, Json(member)).into_response())
}

#[derive(Debug, Deserialize)]
pub struct EditMemberBody {
    #[serde(default, rename = "Priority")]
    priority: i32,
    #[serde(default, rename = "Label")]
    label: String,
}

pub async fn edit_identity_member(State(st): State<AppState>, key: MaybeApiKey, Path((_id, member_id)): Path<(u32, u32)>, Json(body): Json<EditMemberBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let member = api_member_by_id(&st.conn, member_id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let member = save_member(&st, member, body.priority, &body.label, &actor).await?;
    Ok(Json(member).into_response())
}

pub async fn delete_identity_member(State(st): State<AppState>, key: MaybeApiKey, Path((_id, member_id)): Path<(u32, u32)>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let member = api_member_by_id(&st.conn, member_id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    remove_member(&st, member, &actor).await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}
