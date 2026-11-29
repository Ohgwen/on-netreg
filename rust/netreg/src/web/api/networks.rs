use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sea_orm::entity::prelude::*;
use sea_orm::QueryOrder;
use serde_json::json;

use crate::db::{device, unifi_network, ApiKeyScope};
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::networks::{self, network_views, NetworkForm, NetworkFormRaw};
use crate::web::register::valid_zone_name;
use crate::web::{AppError, AppState, JsonError};

use super::require_scope;

async fn api_network_by_id(conn: &DatabaseConnection, id: i32) -> Result<unifi_network::Model, JsonError> {
    unifi_network::Entity::find_by_id(id).one(conn).await.map_err(|e| JsonError(e.into()))?.ok_or_else(|| JsonError(AppError::NotFound("network not found".into())))
}

/// Turns a flat JSON object body into the raw form shape the shared
/// parse_network_form/build_record_request helpers expect.
fn json_to_form(body: &HashMap<String, String>) -> NetworkFormRaw {
    NetworkFormRaw {
        name: body.get("name").cloned().unwrap_or_default(),
        subnet: body.get("subnet").cloned().unwrap_or_default(),
        zone: body.get("zone").cloned().unwrap_or_default(),
        vlan: body.get("vlan").cloned().unwrap_or_default(),
        lease_hours: body.get("lease_hours").cloned().unwrap_or_default(),
    }
}

pub async fn list_networks(State(st): State<AppState>, key: MaybeApiKey) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let rows = unifi_network::Entity::find()
        .order_by_desc(unifi_network::Column::Manual)
        .order_by_asc(unifi_network::Column::ControllerId)
        .order_by_asc(unifi_network::Column::Name)
        .all(&st.conn)
        .await
        .map_err(|e| JsonError(e.into()))?;
    let views = network_views(&st, rows).await?;
    Ok(Json(views).into_response())
}

pub async fn add_network(State(st): State<AppState>, key: MaybeApiKey, Json(body): Json<HashMap<String, String>>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let form: NetworkForm = networks::parse_network_form(&st, &json_to_form(&body), 0).await?;
    let n = networks::create_network(&st, &form, &actor).await?;
    Ok((axum::http::StatusCode::CREATED, Json(n)).into_response())
}

pub async fn network_detail(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Read)?;
    let n = api_network_by_id(&st.conn, id).await?;
    let views = network_views(&st, vec![n.clone()]).await?;
    let devices = device::Entity::find().filter(device::Column::NetworkId.eq(n.id)).order_by_asc(device::Column::Hostname).all(&st.conn).await.map_err(|e| JsonError(e.into()))?;
    Ok(Json(json!({"network": views[0], "devices": devices})).into_response())
}

pub async fn edit_network(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<HashMap<String, String>>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let mut n = api_network_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    if !n.manual {
        let zone = body.get("zone").cloned().unwrap_or_default().trim().to_lowercase().trim_end_matches('.').to_string();
        if !zone.is_empty() && !valid_zone_name(&zone) {
            return Err(JsonError(AppError::Input("not a valid zone name".into())));
        }
        n.zone = zone;
    } else {
        let f = networks::parse_network_form(&st, &json_to_form(&body), n.id).await?;
        n.name = f.name;
        n.ip_subnet = f.subnet;
        n.vlan = f.vlan;
        n.dhcp_lease_time_seconds = f.lease_seconds;
        n.zone = f.zone;
    }
    let n = networks::save_network(&st, n, &actor).await?;
    Ok(Json(n).into_response())
}

pub async fn delete_network(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let n = api_network_by_id(&st.conn, id).await?;
    if !n.manual {
        return Err(JsonError(AppError::Input("networks imported from UniFi can't be deleted here; remove them on the controller".into())));
    }
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    networks::remove_network(&st, n, &actor).await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}

pub async fn set_network_zone(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<HashMap<String, String>>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let n = api_network_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let zone = body.get("zone").cloned().unwrap_or_default();
    let new_zone = body.get("new_zone").cloned().unwrap_or_default();
    let n = networks::apply_network_zone(&st, n, &zone, &new_zone, &actor).await?;
    Ok(Json(n).into_response())
}

pub async fn add_network_record(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<HashMap<String, String>>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    let n = api_network_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let views = network_views(&st, vec![n.clone()]).await?;
    let form = networks::AddRecordForm {
        r#type: body.get("type").cloned().unwrap_or_default(),
        name: body.get("name").cloned().unwrap_or_default(),
        value: body.get("value").cloned().unwrap_or_default(),
        ttl: body.get("ttl").cloned().unwrap_or_default(),
        ptr: body.get("ptr").cloned(),
    };
    let req = networks::build_record_request(&n, &views[0].effective_zone, &form)?;
    networks::publish_network_record(&st, &req, &actor).await.map_err(|e| JsonError(AppError::BadGateway(format!("DNS server refused the record: {e:?}"))))?;
    Ok((axum::http::StatusCode::CREATED, Json(req)).into_response())
}

pub async fn delete_network_record(State(st): State<AppState>, key: MaybeApiKey, Path(id): Path<i32>, Json(body): Json<HashMap<String, String>>) -> Result<Response, JsonError> {
    require_scope(&key, ApiKeyScope::Admin)?;
    api_network_by_id(&st.conn, id).await?;
    let actor = key.0.as_ref().map(|k| k.name.clone()).unwrap_or_default();
    let rtype = body.get("type").cloned().unwrap_or_default().to_uppercase();
    let name = body.get("name").cloned().unwrap_or_default();
    let value = body.get("value").cloned().unwrap_or_default();
    let zone = body.get("zone").cloned().unwrap_or_default();
    networks::remove_network_record(&st, &rtype, &name, &value, &zone, &actor).await?;
    Ok(Json(json!({"status": "ok"})).into_response())
}
