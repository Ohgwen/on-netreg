use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, QueryOrder};
use serde::Deserialize;

use crate::config;
use crate::db::{technitium_settings, unifi_controller, ApiKeyScope};
use crate::technitium::ZoneInfo;
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::settings;
use crate::web::{AppError, AppState, JsonError};

use super::require_scope;

pub async fn general(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let app = settings::load_app(&st).await?;
    Ok(Json(app).into_response())
}

#[derive(Debug, Deserialize)]
pub struct SaveGeneralBody {
    #[serde(default, rename = "DefaultZone")]
    default_zone: String,
    #[serde(default, rename = "FallbackPattern")]
    fallback_pattern: String,
    #[serde(default, rename = "RemoveAfterAbsenceDays")]
    remove_after_absence_days: i64,
    #[serde(default, rename = "PollInterval")]
    poll_interval: String,
}

pub async fn save_general(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<SaveGeneralBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let poll_interval = config::parse_go_duration(&body.poll_interval).filter(|d| !d.is_zero()).unwrap_or(config::Config::default().unifi.poll_interval);
    let row = settings::save_general_settings(&st, &body.default_zone, &body.fallback_pattern, body.remove_after_absence_days, poll_interval.as_secs() as i64, &actor).await?;
    Ok(Json(row).into_response())
}

pub async fn list_controllers(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let rows = unifi_controller::Entity::find().order_by_asc(unifi_controller::Column::Name).all(&st.conn).await.map_err(|e| JsonError(e.into()))?;
    Ok(Json(rows).into_response())
}

#[derive(Debug, Deserialize)]
pub struct ControllerBody {
    #[serde(default, rename = "Name")]
    name: String,
    #[serde(default, rename = "BaseURL")]
    base_url: String,
    #[serde(default, rename = "Username")]
    username: String,
    #[serde(default, rename = "Password")]
    password: String,
    #[serde(default, rename = "Site")]
    site: String,
    #[serde(default, rename = "DefaultZone")]
    default_zone: String,
    #[serde(default, rename = "InsecureSkipVerify")]
    insecure_skip_verify: bool,
    #[serde(default, rename = "SyncDevices")]
    sync_devices: bool,
    #[serde(default, rename = "Enabled")]
    enabled: bool,
}

async fn api_controller_by_id(conn: &DatabaseConnection, id: i32) -> Result<unifi_controller::Model, JsonError> {
    unifi_controller::Entity::find_by_id(id).one(conn).await.map_err(|e| JsonError(e.into()))?.ok_or_else(|| JsonError(AppError::NotFound("controller not found".into())))
}

pub async fn add_controller(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<ControllerBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let site = if body.site.is_empty() { "default".to_string() } else { body.site };
    let active = unifi_controller::ActiveModel {
        name: Set(body.name),
        base_url: Set(body.base_url),
        username: Set(body.username),
        site: Set(site),
        insecure_skip_verify: Set(body.insecure_skip_verify),
        sync_devices: Set(body.sync_devices),
        default_zone: Set(body.default_zone),
        enabled: Set(true),
        ..Default::default()
    };
    let plain = if body.password.is_empty() { None } else { Some(body.password.as_str()) };
    let ctrl = crate::settings::save_controller(&st.conn, &st.secret_key, active, plain).await.map_err(AppError::Internal)?;
    st.log_audit("", &actor, crate::db::SyncEventAction::SettingsChange, format!("added unifi controller {:?}", ctrl.name), true).await;
    Ok((axum::http::StatusCode::CREATED, Json(ctrl)).into_response())
}

pub async fn edit_controller(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<ControllerBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let ctrl = api_controller_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let mut active: unifi_controller::ActiveModel = ctrl.into();
    active = active.reset_all();
    active.name = Set(body.name);
    active.base_url = Set(body.base_url);
    active.username = Set(body.username);
    active.site = Set(body.site);
    active.default_zone = Set(body.default_zone);
    active.insecure_skip_verify = Set(body.insecure_skip_verify);
    active.sync_devices = Set(body.sync_devices);
    active.enabled = Set(body.enabled);
    let plain = if body.password.is_empty() { None } else { Some(body.password.as_str()) };
    let ctrl = crate::settings::save_controller(&st.conn, &st.secret_key, active, plain).await.map_err(AppError::Internal)?;
    st.log_audit("", &actor, crate::db::SyncEventAction::SettingsChange, format!("updated unifi controller {:?}", ctrl.name), true).await;
    Ok(Json(ctrl).into_response())
}

pub async fn delete_controller(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let ctrl = api_controller_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let name = ctrl.name.clone();
    unifi_controller::Entity::delete_by_id(ctrl.id).exec(&st.conn).await.map_err(|e| JsonError(e.into()))?;
    st.log_audit("", &actor, crate::db::SyncEventAction::SettingsChange, format!("deleted unifi controller {name:?}"), true).await;
    Ok(Json(serde_json::json!({"status": "ok"})).into_response())
}

pub async fn test_controller(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let ctrl = api_controller_by_id(&st.conn, id).await?;
    let password = crate::settings::decrypt(&st.secret_key, &ctrl.password_encrypted).map_err(AppError::Internal)?;
    let client = crate::unifi::Api::new(&config::UnifiConfig {
        base_url: ctrl.base_url, username: ctrl.username, password, site: ctrl.site, insecure_skip_verify: ctrl.insecure_skip_verify, sync_devices: ctrl.sync_devices, poll_interval: Default::default(),
    })
    .map_err(AppError::Internal)?;
    client.fetch_clients().await.map_err(|e| JsonError(AppError::BadGateway(format!("connection failed: {e}"))))?;
    Ok(Json(serde_json::json!({"status": "ok"})).into_response())
}

pub async fn refresh_networks(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let ctrl = api_controller_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let networks = settings::do_refresh_networks(&st, &ctrl, &actor).await?;
    Ok(Json(networks).into_response())
}

pub async fn technitium(State(st): State<AppState>) -> Result<Response, JsonError> {
    let row = technitium_settings::Entity::find_by_id(1i32).one(&st.conn).await.map_err(|e| JsonError(e.into()))?.unwrap_or_default();
    Ok(Json(row).into_response())
}

#[derive(Debug, Deserialize)]
pub struct TechnitiumBody {
    #[serde(default, rename = "BaseURL")]
    base_url: String,
    #[serde(default, rename = "Username")]
    username: String,
    #[serde(default, rename = "Password")]
    password: String,
    #[serde(default, rename = "VerifyDNSServer")]
    verify_dns_server: String,
    #[serde(default, rename = "TTL")]
    ttl: i32,
    #[serde(default, rename = "CreatePTR")]
    create_ptr: bool,
}

pub async fn save_technitium(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<TechnitiumBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let active = technitium_settings::ActiveModel {
        base_url: Set(body.base_url), username: Set(body.username), ttl: Set(body.ttl), create_ptr: Set(body.create_ptr), verify_dns_server: Set(body.verify_dns_server), ..Default::default()
    };
    let plain = if body.password.is_empty() { None } else { Some(body.password.as_str()) };
    let row = crate::settings::save_technitium(&st.conn, &st.secret_key, active, plain).await.map_err(AppError::Internal)?;
    st.log_audit("", &actor, crate::db::SyncEventAction::SettingsChange, "updated technitium connection", true).await;
    Ok(Json(row).into_response())
}

pub async fn test_technitium(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let client = st.dns_client().await?;
    client.list_zones().await.map_err(|e| JsonError(AppError::BadGateway(format!("connection failed: {e}"))))?;
    Ok(Json(serde_json::json!({"status": "ok"})).into_response())
}

pub async fn list_zones(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let client = st.dns_client().await.map_err(|e| JsonError(AppError::BadGateway(format!("Technitium is not configured: {e:?}"))))?;
    let zones = client.list_zones().await.map_err(|e| JsonError(AppError::BadGateway(format!("failed to list zones: {e}"))))?;
    Ok(Json(zones).into_response())
}

#[derive(Debug, Deserialize)]
pub struct CreateZoneBody {
    #[serde(default, rename = "Zone")]
    zone: String,
    #[serde(default, rename = "Type")]
    r#type: String,
}

pub async fn create_zone(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<CreateZoneBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    settings::do_create_zone(&st, &body.zone, &body.r#type, &actor).await?;
    Ok((axum::http::StatusCode::CREATED, Json(ZoneInfo { name: body.zone, r#type: body.r#type, disabled: false })).into_response())
}
