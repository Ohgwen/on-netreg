//! A DeviceAlias publishes an extra CNAME pointing at a device's own DNS
//! name.

use axum::extract::{Form, Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, DatabaseTransaction, QueryOrder, TransactionTrait};
use serde::Deserialize;

use crate::db::{device, device_alias, SyncEventAction};
use crate::registry;
use crate::web::devices::{device_by_id, device_url};
use crate::web::redirect::with_flash;
use crate::web::views::AliasView;
use crate::web::{AppError, AppState, HtmlError, InputError};

pub async fn alias_views(conn: &DatabaseConnection, dev: &device::Model) -> Result<Vec<AliasView>, AppError> {
    let aliases = device_alias::Entity::find()
        .filter(device_alias::Column::DeviceId.eq(dev.id))
        .order_by_asc(device_alias::Column::Label)
        .all(conn)
        .await?;
    Ok(aliases
        .into_iter()
        .map(|a| {
            let zone = alias_zone(&a, dev);
            let fqdn = if !a.synced_name.is_empty() {
                a.synced_name.clone()
            } else if !zone.is_empty() {
                format!("{}.{}", a.label, zone)
            } else {
                a.label.clone()
            };
            AliasView { alias: a, fqdn }
        })
        .collect())
}

/// The zone an alias lives in: its own pin, else its device's zone
/// (falling back to the device's pinned zone before it has connected).
fn alias_zone(a: &device_alias::Model, dev: &device::Model) -> String {
    if !a.zone.is_empty() {
        a.zone.clone()
    } else if !dev.zone.is_empty() {
        dev.zone.clone()
    } else {
        dev.zone_override.clone()
    }
}

/// Turns what the admin typed into a zone-relative label and a zone. A
/// bare name ("www") lives in the device's zone (zone ""). A fully
/// qualified name ("www.other.example.com") is matched against the known
/// zones, longest first, and pins the alias there unless that is the
/// device's own zone.
pub(crate) async fn parse_alias(st: &AppState, dev: &device::Model, raw: &str) -> Result<(String, String), AppError> {
    let name = raw.trim().to_lowercase().trim_end_matches('.').to_string();
    if name.is_empty() {
        return Err(InputError("Enter an alias name or a fully qualified domain name.".into()).into());
    }
    let bad = || AppError::from(anyhow::Error::from(InputError("Alias names may only use letters, digits and hyphens.".into())));

    let mut relative = name.clone();
    let mut zone = String::new();
    if name.contains('.') {
        let mut candidates = crate::web::register::zone_choices(st).await;
        candidates.push(dev.zone.clone());
        candidates.push(dev.zone_override.clone());
        let mut best = String::new();
        for z in &candidates {
            if z == &name {
                return Err(InputError(format!("{name:?} is a zone itself, not a name inside one.")).into());
            }
            if !z.is_empty() && name.ends_with(&format!(".{z}")) && z.len() > best.len() {
                best = z.clone();
            }
        }
        if best.is_empty() {
            return Err(InputError(format!("{name:?} isn't in a zone known to this server. Pick a name under one of its zones.")).into());
        }
        relative = name.trim_end_matches(&format!(".{best}")).to_string();
        if best != dev.zone && best != dev.zone_override {
            zone = best;
        }
    }

    let parts: Vec<&str> = relative.split('.').collect();
    for p in &parts {
        if p.is_empty() || registry::sanitize_label(p) != *p {
            return Err(bad());
        }
    }
    let label = parts.join(".");
    if label.len() > 253 {
        return Err(InputError("That name is too long.".into()).into());
    }
    Ok((label, zone))
}

/// Validates what was typed and stores a new alias for `dev`. The CNAME is
/// published by the sync engine once the device has a DNS record.
pub async fn create_alias(st: &AppState, dev: &device::Model, raw: &str, actor: &str) -> Result<String, AppError> {
    if dev.identity_id.is_some() {
        return Err(InputError("That device is a member of an identity; it has no DNS name of its own to alias.".into()).into());
    }
    let (label, zone) = parse_alias(st, dev, raw).await?;
    let effective = if !zone.is_empty() {
        zone.clone()
    } else if !dev.zone.is_empty() {
        dev.zone.clone()
    } else {
        dev.zone_override.clone()
    };

    if label == dev.effective_hostname() && effective == dev.zone {
        return Err(InputError("An alias can't be the same as the device's own hostname.".into()).into());
    }

    let txn = st.conn.begin().await?;
    if !effective.is_empty() && alias_name_taken(&txn, &label, &effective).await? {
        txn.rollback().await.ok();
        return Err(InputError(format!("{label}.{effective} is already a device hostname or alias.")).into());
    }
    let active = device_alias::ActiveModel {
        device_id: Set(dev.id),
        label: Set(label.clone()),
        zone: Set(zone.clone()),
        created_by: Set(actor.to_string()),
        created_at: Set(chrono::Utc::now()),
        ..Default::default()
    };
    if let Err(e) = active.insert(&txn).await {
        txn.rollback().await.ok();
        if is_unique_violation(&e) {
            return Err(InputError(format!("{label:?} is already an alias of this device.")).into());
        }
        return Err(e.into());
    }
    txn.commit().await?;

    let fq = if !effective.is_empty() { format!("{label}.{effective}") } else { label.clone() };
    st.log_audit(&dev.mac, actor, SyncEventAction::Alias, format!("added CNAME alias {fq}"), true).await;
    if !dev.dns_record_synced {
        Ok(format!("Added alias {fq}. It is published once the device has a DNS record."))
    } else {
        Ok(format!("Added alias {fq}."))
    }
}

async fn alias_name_taken(txn: &DatabaseTransaction, label: &str, zone: &str) -> Result<bool, AppError> {
    let device_hit = device::Entity::find()
        .filter(device::Column::Zone.eq(zone))
        .filter(
            sea_orm::Condition::any()
                .add(device::Column::Hostname.eq(label))
                .add(device::Column::OverrideHostname.eq(label)),
        )
        .count(txn)
        .await?;
    if device_hit > 0 {
        return Ok(true);
    }
    let candidates = device_alias::Entity::find().filter(device_alias::Column::Label.eq(label)).all(txn).await?;
    for a in candidates {
        let effective = if !a.zone.is_empty() {
            a.zone.clone()
        } else {
            match device::Entity::find_by_id(a.device_id).one(txn).await? {
                Some(d) => d.zone,
                None => continue,
            }
        };
        if effective == zone {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_unique_violation(e: &DbErr) -> bool {
    let s = e.to_string().to_lowercase();
    s.contains("unique") || s.contains("duplicate")
}

/// Removes `alias`'s live CNAME (if any) and its DB row, and records the
/// audit event.
pub async fn remove_alias(st: &AppState, dev: &device::Model, alias: device_alias::Model, actor: &str) -> Result<(), AppError> {
    if alias.synced {
        if let Err(e) = delete_alias_record(st, &alias).await {
            tracing::error!(name = %alias.synced_name, error = %e, "failed to delete CNAME");
            return Err(e);
        }
    }
    let id = alias.id;
    device_alias::Entity::delete_by_id(id).exec(&st.conn).await?;
    st.log_audit(&dev.mac, actor, SyncEventAction::Alias, format!("removed CNAME alias {}", alias.label), true).await;
    Ok(())
}

/// Removes an alias's CNAME from DNS immediately.
pub async fn delete_alias_record(st: &AppState, a: &device_alias::Model) -> Result<(), AppError> {
    let dns = st.dns_client().await?;
    let result = dns
        .delete_record(&crate::technitium::DeleteRecordRequest {
            domain: a.synced_name.clone(),
            zone: a.synced_zone.clone(),
            r#type: "CNAME".to_string(),
            ..Default::default()
        })
        .await;
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            let s = e.to_string().to_lowercase();
            if s.contains("no such") || s.contains("not exist") || s.contains("not found") {
                Ok(())
            } else {
                Err(AppError::BadGateway(e.to_string()))
            }
        }
    }
}

// ---- HTML handlers ----

#[derive(Debug, Deserialize)]
pub struct AliasForm {
    #[serde(default)]
    pub label: String,
}

pub async fn add_alias(
    State(st): State<AppState>,
    Path(id): Path<i32>,
    jar: PrivateCookieJar,
    Form(form): Form<AliasForm>,
) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let flash = match create_alias(&st, &dev, &form.label, &actor).await {
        Ok(msg) => {
            if dev.dns_record_synced {
                st.engine.kick();
            }
            msg
        }
        Err(AppError::Input(msg)) => msg,
        Err(e) => return Err(e.into()),
    };
    Ok(Redirect::to(&with_flash(&device_url(dev.id), &flash)).into_response())
}

pub async fn delete_alias(
    State(st): State<AppState>,
    Path((id, alias_id)): Path<(i32, i32)>,
    jar: PrivateCookieJar,
) -> Result<Response, HtmlError> {
    let dev = device_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let alias = device_alias::Entity::find()
        .filter(device_alias::Column::Id.eq(alias_id))
        .filter(device_alias::Column::DeviceId.eq(dev.id))
        .one(&st.conn)
        .await?
        .ok_or_else(|| HtmlError(AppError::NotFound("alias not found".into())))?;
    let label = alias.label.clone();
    match remove_alias(&st, &dev, alias, &actor).await {
        Ok(()) => Ok(Redirect::to(&with_flash(&device_url(dev.id), &format!("Removed alias {label}."))).into_response()),
        Err(e) => Ok(Redirect::to(&with_flash(&device_url(dev.id), &format!("Could not remove the DNS record: {e:?}"))).into_response()),
    }
}

