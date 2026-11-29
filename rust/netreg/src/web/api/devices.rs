use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sea_orm::entity::prelude::*;
use serde::Deserialize;
use serde_json::json;

use crate::db::{self, device, AddressMode, ApiKeyScope, SyncEventAction};
use crate::web::aliases::{alias_views, create_alias, remove_alias};
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::devices::{self, DeviceFilters};
use crate::web::views::DeviceDetail;
use crate::web::{AppError, AppState, JsonError};

use super::require_scope;

async fn api_device_by_id(conn: &DatabaseConnection, id: i32) -> Result<device::Model, JsonError> {
    device::Entity::find_by_id(id).one(conn).await.map_err(|e| JsonError(e.into()))?.ok_or_else(|| JsonError(AppError::NotFound("device not found".into())))
}

pub async fn list_devices(State(st): State<AppState>, key: MaybeApiKey, Query(f): Query<DeviceFilters>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let devices = devices::filtered_devices(&st.conn, &f).await?;
    Ok(Json(devices).into_response())
}

pub async fn device_detail(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let aliases = alias_views(&st.conn, &dev).await?;
    let (records, dns_error) = match crate::web::records::device_records(&st, &dev, &aliases).await {
        Ok(r) => (r, String::new()),
        Err(e) => (vec![], e.to_string()),
    };
    let detail = DeviceDetail { device: dev, aliases, dns_records: records, dns_error };
    Ok(Json(detail).into_response())
}

#[derive(Debug, Deserialize)]
pub struct OverrideBody {
    #[serde(default)]
    hostname: String,
}

pub async fn set_override(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<OverrideBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let mut dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();

    let detail = if body.hostname.is_empty() {
        dev.override_hostname = None;
        "cleared hostname override".to_string()
    } else {
        dev.override_hostname = Some(body.hostname.clone());
        format!("set hostname override to {}", body.hostname)
    };
    dev.dns_record_synced = false;
    let mac = dev.mac.clone();
    let dev = devices::save_device(&st, dev).await?;
    st.log_audit(&mac, &actor, SyncEventAction::Override, detail, true).await;
    st.engine.kick();
    Ok(Json(dev).into_response())
}

#[derive(Debug, Deserialize)]
pub struct AddressingBody {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    ip: String,
}

pub async fn set_addressing(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<AddressingBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let mode = body.mode.parse::<AddressMode>().unwrap_or(AddressMode::Dhcp);
    let (dev, message) = crate::web::addressing::change_addressing(&st, dev, mode, &body.ip, &actor).await?;
    Ok(Json(json!({"device": dev, "message": message})).into_response())
}

pub async fn push_name(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let mut dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let name = dev.effective_hostname().to_string();

    let result: Result<(), AppError> = async {
        let client = st.unifi_writer(dev.controller_id).await?;
        client.set_name(&dev.mac, &name).await.map_err(AppError::Internal)
    }
    .await;
    if let Err(e) = result {
        st.log_audit(&dev.mac, &actor, SyncEventAction::PushName, format!("push name to UniFi: {e:?}"), false).await;
        return Err(JsonError(AppError::BadGateway(format!("UniFi update failed: {e:?}"))));
    }
    dev.unifi_name = name.clone();
    let dev = devices::save_device(&st, dev).await?;
    st.log_audit(&dev.mac, &actor, SyncEventAction::PushName, format!("set UniFi name to {name}"), true).await;
    Ok(Json(dev).into_response())
}

#[derive(Debug, Deserialize)]
pub struct ExcludedBody {
    #[serde(default)]
    excluded: Option<bool>,
}

pub async fn toggle_exclude(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<ExcludedBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let excluded = body.excluded.unwrap_or(!dev.excluded);
    let dev = devices::set_excluded(&st, dev, excluded, &actor).await?;
    Ok(Json(dev).into_response())
}

#[derive(Debug, Deserialize)]
pub struct ManagedBody {
    #[serde(default)]
    managed: Option<bool>,
}

pub async fn toggle_managed(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<ManagedBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let managed = body.managed.unwrap_or(!dev.managed);
    let dev = devices::set_managed(&st, dev, managed, &actor).await?;
    Ok(Json(dev).into_response())
}

pub async fn forget_device(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    devices::forget_one(&st, &dev, &actor).await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

pub async fn repair_device_record(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let result = st.engine.repair_device_record(&dev.mac).await;
    let already_matched = result.as_ref().err().map(|e| e.downcast_ref::<crate::sync::ErrNothingToRepair>().is_some()).unwrap_or(false);
    if result.is_err() && !already_matched {
        let e = result.unwrap_err();
        st.log_audit(&dev.mac, &actor, SyncEventAction::Repair, format!("DNS record repair failed: {e}"), false).await;
        return Err(JsonError(AppError::Internal(e)));
    }
    let msg = if already_matched { "DNS record already matched; nothing to repair." } else { "DNS record repaired." };
    st.log_audit(&dev.mac, &actor, SyncEventAction::Repair, msg, true).await;
    Ok(Json(json!({"status": "ok", "message": msg})).into_response())
}

#[derive(Debug, Deserialize)]
pub struct OwnerBody {
    #[serde(default)]
    owner: String,
}

pub async fn set_owner(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<OwnerBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let message = crate::web::register::assign_owner(&st, dev, &body.owner, &actor).await?;
    Ok(Json(json!({"message": message})).into_response())
}

#[derive(Debug, Deserialize)]
pub struct BulkBody {
    #[serde(default)]
    action: String,
    #[serde(default)]
    ids: Vec<i32>,
    #[serde(default)]
    owner: String,
}

pub async fn bulk_action(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<BulkBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    if body.ids.is_empty() {
        return Err(JsonError(AppError::Input("no device ids given".into())));
    }
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    if body.action == "assign" {
        if body.owner.is_empty() {
            return Err(JsonError(AppError::Input("owner is required for action=assign".into())));
        }
        crate::web::register::lookup_owner(&st, &body.owner).await?;
    }

    let mut count = 0;
    for id in &body.ids {
        let Ok(Some(dev)) = device::Entity::find_by_id(*id).one(&st.conn).await else { continue };
        let ok = match body.action.as_str() {
            "include" => devices::set_excluded(&st, dev, false, &actor).await.is_ok(),
            "exclude" => devices::set_excluded(&st, dev, true, &actor).await.is_ok(),
            "forget" => devices::forget_one(&st, &dev, &actor).await.is_ok(),
            "assign" => crate::web::register::assign_owner(&st, dev, &body.owner, &actor).await.is_ok(),
            "unassign" => crate::web::register::assign_owner(&st, dev, "", &actor).await.is_ok(),
            other => return Err(JsonError(AppError::Input(format!("unknown action {other}")))),
        };
        if ok {
            count += 1;
        }
    }
    Ok(Json(json!({"action": body.action, "applied": count})).into_response())
}

#[derive(Debug, Deserialize)]
pub struct AddAliasBody {
    #[serde(default)]
    label: String,
}

pub async fn add_alias(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<AddAliasBody>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let message = create_alias(&st, &dev, &body.label, &actor).await?;
    if dev.dns_record_synced {
        st.engine.kick();
    }
    Ok((axum::http::StatusCode::CREATED, Json(json!({"message": message}))).into_response())
}

pub async fn delete_alias(State(st): State<AppState>, key: MaybeApiKey, Path((id, alias_id)): Path<(i32, i32)>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::DeviceWrite)?;
    let dev = api_device_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let alias = db::device_alias::Entity::find()
        .filter(db::device_alias::Column::Id.eq(alias_id))
        .filter(db::device_alias::Column::DeviceId.eq(dev.id))
        .one(&st.conn)
        .await
        .map_err(|e| JsonError(e.into()))?
        .ok_or_else(|| JsonError(AppError::NotFound("alias not found".into())))?;
    remove_alias(&st, &dev, alias, &actor).await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

