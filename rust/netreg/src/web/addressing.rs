//! Changes how a device is addressed: Reserved and DHCP are written
//! straight through to the device's UniFi controller (set or clear its
//! fixed IP); Static clears any UniFi reservation and pins the device's
//! DNS record to the address entered here.

use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

use axum::extract::{Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use sea_orm::entity::prelude::*;
use serde::Deserialize;

use crate::db::{device, unifi_network, AddressMode, SyncEventAction};
use crate::registry;
use crate::web::devices::{device_by_id, device_url, save_device};
use crate::web::redirect::with_flash;
use crate::web::settings::load_networks;
use crate::web::{AppError, AppState, HtmlError, InputError};

/// Validates and applies a new addressing mode to `dev`: the UniFi
/// reservation first (so a controller failure leaves netreg unchanged),
/// then the device row and an audit event. Returns the saved device and a
/// message for the admin; validation and UniFi failures are
/// [`AppError::Input`], safe to show on a form.
pub async fn change_addressing(st: &AppState, mut dev: device::Model, mode: AddressMode, ip: &str, actor: &str) -> Result<(device::Model, String), AppError> {
    if mode != AddressMode::Dhcp {
        validate_assigned_ip(st, &dev, mode, ip).await?;
    }

    apply_reservation(st, &dev, mode, ip).await.map_err(|e| {
        tracing::error!(mac = %dev.mac, mode = %mode, error = ?e, "failed to update unifi reservation");
        AppError::Input(format!("UniFi update failed: {e}"))
    })?;

    dev.address_mode = mode;
    dev.assigned_ip = if mode != AddressMode::Dhcp { ip.to_string() } else { String::new() };
    dev.is_fixed_ip = mode == AddressMode::Reserved;

    let mac = dev.mac.clone();
    let assigned_ip = dev.assigned_ip.clone();
    let dev = save_device(st, dev).await?;

    let mut detail = format!("set addressing to {}", mode.label());
    if !assigned_ip.is_empty() {
        detail += &format!(" {assigned_ip}");
    }
    st.log_audit(&mac, actor, SyncEventAction::Addressing, detail, true).await;
    st.engine.kick();

    let msg = if mode == AddressMode::Reserved {
        "Reserved in UniFi. The device picks up the new address when it next renews its lease (reconnect it to apply now).".to_string()
    } else {
        "Saved. DNS updates within a few seconds.".to_string()
    };
    Ok((dev, msg))
}

async fn unifi_writer(st: &AppState, dev: &device::Model) -> Result<crate::unifi::Api, AppError> {
    if dev.controller_id == 0 {
        return Err(InputError("this device hasn't been seen by a UniFi console yet; connect it once, then try again".into()).into());
    }
    st.unifi_writer(dev.controller_id).await
}

/// Brings the device's UniFi fixed-IP setting in line with `mode`. Only
/// Reserved needs a reservation; DHCP and Static clear one if UniFi
/// currently has it.
async fn apply_reservation(st: &AppState, dev: &device::Model, mode: AddressMode, ip: &str) -> Result<(), AppError> {
    if mode != AddressMode::Reserved && !dev.is_fixed_ip {
        return Ok(());
    }
    let client = unifi_writer(st, dev).await?;
    if mode != AddressMode::Reserved {
        return client.clear_fixed_ip(&dev.mac).await.map_err(AppError::Internal);
    }
    let network = reservation_network(st, dev, ip).await?;
    client.set_fixed_ip(&dev.mac, ip, &network.unifi_network_id).await.map_err(AppError::Internal)
}

/// Checks that `ip` is usable as a reserved or static address for `dev`: a
/// valid IPv4 address inside a known network (for a reservation, one
/// imported from the device's own controller, since UniFi reservations are
/// per network), and not already claimed by another device. The address
/// decides which network the device ends up on.
pub async fn validate_assigned_ip(st: &AppState, dev: &device::Model, mode: AddressMode, ip: &str) -> Result<(), AppError> {
    if mode != AddressMode::Reserved && mode != AddressMode::Static {
        return Err(InputError(format!("unknown addressing mode {mode:?}")).into());
    }
    if Ipv4Addr::from_str(ip).is_err() {
        return Err(InputError(format!("{ip:?} is not a valid IPv4 address")).into());
    }

    if mode == AddressMode::Reserved {
        reservation_network(st, dev, ip).await?;
    } else {
        require_known_subnet(st, ip).await?;
    }

    let other = device::Entity::find()
        .filter(device::Column::Id.ne(dev.id))
        .filter(sea_orm::Condition::any().add(device::Column::IpAddress.eq(ip)).add(device::Column::AssignedIp.eq(ip)))
        .one(&st.conn)
        .await?;
    if let Some(other) = other {
        return Err(InputError(format!("{ip} is already in use by {} ({})", other.effective_hostname(), other.mac)).into());
    }
    Ok(())
}

/// Rejects an address outside every known network, so a typo can't
/// silently put a device on no network. With no networks defined at all
/// there's nothing to check against, and any address is accepted.
async fn require_known_subnet(st: &AppState, ip: &str) -> Result<(), AppError> {
    let networks = load_networks(&st.conn).await?;
    if networks.is_empty() {
        return Ok(());
    }
    let matcher = registry::NetworkMatcher::new(networks);
    if matcher.r#match(ip, 0).is_none() {
        return Err(InputError(format!("{ip} isn't inside any known network's subnet; add the network under Settings > Networks first")).into());
    }
    Ok(())
}

/// Finds the network on `dev`'s own controller whose subnet contains `ip`
/// -- the UniFi network a reservation for `ip` must be made on.
pub(crate) async fn reservation_network(st: &AppState, dev: &device::Model, ip: &str) -> Result<unifi_network::Model, AppError> {
    if dev.controller_id == 0 {
        return Err(InputError("this device hasn't been seen by a UniFi console yet; connect it once, then try again".into()).into());
    }
    let imported = unifi_network::Entity::find()
        .filter(unifi_network::Column::ControllerId.eq(dev.controller_id))
        .filter(unifi_network::Column::Manual.eq(false))
        .all(&st.conn)
        .await?;
    let matcher = registry::NetworkMatcher::new(imported);
    matcher
        .r#match(ip, dev.controller_id)
        .ok_or_else(|| InputError(format!("{ip} isn't inside any network on this device's UniFi console; refresh networks under Settings > Controllers")).into())
}

/// Loads the network `dev`'s address places it on.
pub async fn device_network(conn: &DatabaseConnection, dev: &device::Model) -> Result<unifi_network::Model, AppError> {
    let Some(nid) = dev.network_id else {
        return Err(AppError::Internal(anyhow::anyhow!("this device's address isn't inside any known network")));
    };
    unifi_network::Entity::find_by_id(nid)
        .one(conn)
        .await?
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("loading device network: not found")))
}

// ---- HTML handlers ----

#[derive(Debug, Deserialize)]
pub struct AddressingForm {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub ip: String,
}

pub async fn set_addressing(
    State(st): State<AppState>,
    Path(id): Path<u32>,
    jar: PrivateCookieJar,
    Form(form): Form<AddressingForm>,
) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let mode = AddressMode::from_str(&form.mode).unwrap_or(AddressMode::Dhcp);
    let flash = match change_addressing(&st, dev.clone(), mode, &form.ip, &actor).await {
        Ok((_, msg)) => msg,
        Err(AppError::Input(msg)) => msg,
        Err(e) => return Err(e.into()),
    };
    Ok(Redirect::to(&with_flash(&device_url(dev.id), &flash)).into_response())
}

pub async fn push_name(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let mut dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let name = dev.effective_hostname().to_string();

    let result = async {
        let client = unifi_writer(&st, &dev).await?;
        tokio::time::timeout(Duration::from_secs(30), client.set_name(&dev.mac, &name))
            .await
            .map_err(|_| AppError::Internal(anyhow::anyhow!("timed out")))?
            .map_err(AppError::Internal)
    }
    .await;

    if let Err(e) = result {
        tracing::error!(mac = %dev.mac, name = %name, error = ?e, "failed to push name to unifi");
        st.log_audit(&dev.mac, &actor, SyncEventAction::PushName, format!("push name {name:?} to UniFi: {e:?}"), false).await;
        return Ok(Redirect::to(&with_flash(&device_url(dev.id), &format!("UniFi update failed: {e:?}"))).into_response());
    }

    dev.unifi_name = name.clone();
    let dev = save_device(&st, dev).await?;
    st.log_audit(&dev.mac, &actor, SyncEventAction::PushName, format!("set UniFi name to {name:?}"), true).await;
    Ok(Redirect::to(&with_flash(&device_url(dev.id), &format!("UniFi name set to {name:?}."))).into_response())
}
