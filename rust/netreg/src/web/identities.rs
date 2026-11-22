//! Settings page for Identities: grouping several MAC addresses under one
//! shared DNS record.

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Form, Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, QueryOrder};
use serde::Deserialize;

use crate::db::{device, identity, identity_member, SyncEventAction};
use crate::macaddr;
use crate::technitium::DeleteRecordRequest;
use crate::web::devices::FlashQuery;
use crate::web::redirect::with_flash;
use crate::web::views::{new_identity_view, IdentityView};
use crate::web::{AppError, AppState, HtmlError, InputError};

async fn identity_by_id(conn: &DatabaseConnection, id: u32) -> Result<identity::Model, AppError> {
    identity::Entity::find_by_id(id).one(conn).await?.ok_or_else(|| AppError::NotFound("identity not found".into()))
}

async fn member_by_id(conn: &DatabaseConnection, id: u32) -> Result<identity_member::Model, AppError> {
    identity_member::Entity::find_by_id(id).one(conn).await?.ok_or_else(|| AppError::NotFound("member not found".into()))
}

pub async fn identities(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let identities = identity::Entity::find().order_by_asc(identity::Column::Name).all(&st.conn).await?;
    let members = identity_member::Entity::find().order_by_asc(identity_member::Column::Priority).all(&st.conn).await?;
    let mut by_identity: HashMap<u32, Vec<identity_member::Model>> = HashMap::new();
    let mut claimed = std::collections::HashSet::new();
    for m in members {
        claimed.insert(m.mac.clone());
        by_identity.entry(m.identity_id).or_default().push(m);
    }
    let views: Vec<IdentityView> = identities.into_iter().map(|i| new_identity_view(i.clone(), by_identity.remove(&i.id).unwrap_or_default())).collect();

    let devices = device::Entity::find().order_by_asc(device::Column::Hostname).all(&st.conn).await?;
    let unclaimed: Vec<String> = devices.into_iter().filter(|d| !claimed.contains(&d.mac)).map(|d| d.mac).collect();

    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · Identities",
        identity_views => views,
        unclaimed_macs => unclaimed,
        zone_names => crate::web::settings::live_zone_names(&st).await,
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_identities", ctx)?))
}

#[derive(Debug, Deserialize, Default)]
pub struct IdentityForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub zone: String,
}

pub async fn add_identity(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<IdentityForm>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    match create_identity(&st, &form.name, &form.zone, &actor).await {
        Ok(_) => Ok(Redirect::to(&with_flash("/settings/identities", "Identity created. Add its member MAC addresses below.")).into_response()),
        Err(AppError::Input(msg)) => Ok(Redirect::to(&with_flash("/settings/identities", &msg)).into_response()),
        Err(e) => Err(e.into()),
    }
}

/// Saves a new Identity and records the audit event.
pub async fn create_identity(st: &AppState, name: &str, zone: &str, actor: &str) -> Result<identity::Model, AppError> {
    if name.is_empty() || zone.is_empty() {
        return Err(InputError("Name and zone are required.".into()).into());
    }
    let active = identity::ActiveModel { name: Set(name.to_string()), zone: Set(zone.to_string()), ..Default::default() };
    let ident = active.insert(&st.conn).await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("created identity {:?}", ident.name), true).await;
    Ok(ident)
}

#[derive(Debug, Deserialize, Default)]
pub struct EditIdentityForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub override_hostname: String,
    #[serde(default)]
    pub excluded: Option<String>,
}

pub async fn edit_identity(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, Form(form): Form<EditIdentityForm>) -> Result<Response, HtmlError> {
    let ident = identity_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let override_hostname = if form.override_hostname.is_empty() { None } else { Some(form.override_hostname) };
    save_identity(&st, ident, &form.name, &form.zone, override_hostname, form.excluded.is_some(), &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/identities", "Identity updated.")).into_response())
}

/// Updates `ident`'s editable fields and records the audit event.
pub async fn save_identity(st: &AppState, mut ident: identity::Model, name: &str, zone: &str, override_hostname: Option<String>, excluded: bool, actor: &str) -> Result<identity::Model, AppError> {
    ident.name = name.to_string();
    ident.zone = zone.to_string();
    ident.override_hostname = override_hostname;
    ident.excluded = excluded;
    let active: identity::ActiveModel = ident.into();
    let ident = active.reset_all().update(&st.conn).await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("updated identity {:?}", ident.name), true).await;
    Ok(ident)
}

pub async fn delete_identity(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let ident = identity_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    remove_identity(&st, ident, &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/identities", "Identity deleted.")).into_response())
}

/// Deletes `ident` and its members, taking its live DNS record down
/// immediately if it had one, and records the audit event.
pub async fn remove_identity(st: &AppState, ident: identity::Model, actor: &str) -> Result<(), AppError> {
    if ident.dns_record_synced && !ident.zone.is_empty() {
        match st.dns_client().await {
            Err(e) => tracing::error!(identity = %ident.name, error = ?e, "failed to build technitium client to delete identity record"),
            Ok(client) => {
                let domain = format!("{}.{}", ident.effective_hostname(), ident.zone);
                let result = tokio::time::timeout(
                    Duration::from_secs(30),
                    client.delete_record(&DeleteRecordRequest { domain: domain.clone(), zone: ident.zone.clone(), r#type: "A".to_string(), ip_address: ident.ip_address.clone(), ..Default::default() }),
                )
                .await;
                if let Ok(Err(e)) = result {
                    tracing::error!(identity = %ident.name, domain = %domain, error = %e, "failed to delete DNS record for identity");
                }
            }
        }
    }

    identity_member::Entity::delete_many().filter(identity_member::Column::IdentityId.eq(ident.id)).exec(&st.conn).await?;
    device::Entity::update_many()
        .col_expr(device::Column::IdentityId, sea_orm::sea_query::Expr::value(sea_orm::Value::from(None::<u32>)))
        .filter(device::Column::IdentityId.eq(ident.id))
        .exec(&st.conn)
        .await?;
    let name = ident.name.clone();
    identity::Entity::delete_by_id(ident.id).exec(&st.conn).await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("deleted identity {name:?}"), true).await;
    Ok(())
}

#[derive(Debug, Deserialize, Default)]
pub struct AddMemberForm {
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub priority: String,
    #[serde(default)]
    pub label: String,
}

pub async fn add_identity_member(State(st): State<AppState>, Path(id): Path<u32>, jar: PrivateCookieJar, Form(form): Form<AddMemberForm>) -> Result<Response, HtmlError> {
    let ident = identity_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let mac = macaddr::normalize(&form.mac);
    if mac.is_empty() {
        return Ok(Redirect::to(&with_flash("/settings/identities", "A MAC address is required.")).into_response());
    }
    let priority: i32 = form.priority.parse().unwrap_or(0);
    if let Err(e) = add_member(&st, &ident, &mac, priority, &form.label).await {
        return Ok(Redirect::to(&with_flash("/settings/identities", &format!("Failed to add member: {e:?}"))).into_response());
    }
    st.log_audit("", &actor, SyncEventAction::SettingsChange, format!("added {mac} to identity {:?}", ident.name), true).await;
    Ok(Redirect::to(&with_flash("/settings/identities", "Member added.")).into_response())
}

/// Adds `mac` as a member of `ident`. If a Device row already exists for
/// that MAC and had a synced DNS record of its own, that record is
/// deleted immediately -- the identity now speaks for it.
pub async fn add_member(st: &AppState, ident: &identity::Model, mac: &str, priority: i32, label: &str) -> Result<identity_member::Model, AppError> {
    let active = identity_member::ActiveModel { identity_id: Set(ident.id), mac: Set(mac.to_string()), priority: Set(priority), label: Set(label.to_string()), created_at: Set(chrono::Utc::now()), ..Default::default() };
    let member = active.insert(&st.conn).await?;

    if let Some(mut dev) = device::Entity::find().filter(device::Column::Mac.eq(mac)).one(&st.conn).await? {
        if dev.dns_record_synced && !dev.excluded && !dev.zone.is_empty() {
            match st.dns_client().await {
                Err(e) => tracing::error!(mac = %mac, error = ?e, "failed to build technitium client to clear device record for new identity member"),
                Ok(client) => {
                    let domain = format!("{}.{}", dev.effective_hostname(), dev.zone);
                    let result = tokio::time::timeout(
                        Duration::from_secs(30),
                        client.delete_record(&DeleteRecordRequest { domain: domain.clone(), zone: dev.zone.clone(), r#type: "A".to_string(), ip_address: dev.ip_address.clone(), ..Default::default() }),
                    )
                    .await;
                    if let Ok(Err(e)) = result {
                        tracing::error!(mac = %mac, domain = %domain, error = %e, "failed to delete device's own DNS record when joining identity");
                    }
                    dev.dns_record_synced = false;
                }
            }
        }
        dev.identity_id = Some(ident.id);
        crate::web::devices::save_device(st, dev).await?;
    }
    Ok(member)
}

#[derive(Debug, Deserialize, Default)]
pub struct EditMemberForm {
    #[serde(default)]
    pub priority: String,
    #[serde(default)]
    pub label: String,
}

pub async fn edit_identity_member(State(st): State<AppState>, Path((_id, member_id)): Path<(u32, u32)>, jar: PrivateCookieJar, Form(form): Form<EditMemberForm>) -> Result<Response, HtmlError> {
    let member = member_by_id(&st.conn, member_id).await?;
    let (actor, _) = st.actor(&jar);
    let priority: i32 = form.priority.parse().unwrap_or(0);
    save_member(&st, member, priority, &form.label, &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/identities", "Member updated.")).into_response())
}

/// Updates `member`'s editable fields and records the audit event.
pub async fn save_member(st: &AppState, mut member: identity_member::Model, priority: i32, label: &str, actor: &str) -> Result<identity_member::Model, AppError> {
    member.priority = priority;
    member.label = label.to_string();
    let mac = member.mac.clone();
    let active: identity_member::ActiveModel = member.into();
    let member = active.reset_all().update(&st.conn).await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("updated identity member {mac}"), true).await;
    Ok(member)
}

pub async fn delete_identity_member(State(st): State<AppState>, Path((_id, member_id)): Path<(u32, u32)>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let member = member_by_id(&st.conn, member_id).await?;
    let (actor, _) = st.actor(&jar);
    remove_member(&st, member, &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/identities", "Member removed.")).into_response())
}

/// Deletes `member` and clears its device's identity_id, if any, and
/// records the audit event.
pub async fn remove_member(st: &AppState, member: identity_member::Model, actor: &str) -> Result<(), AppError> {
    let mac = member.mac.clone();
    identity_member::Entity::delete_by_id(member.id).exec(&st.conn).await?;
    device::Entity::update_many()
        .col_expr(device::Column::IdentityId, sea_orm::sea_query::Expr::value(sea_orm::Value::from(None::<u32>)))
        .filter(device::Column::Mac.eq(&mac))
        .exec(&st.conn)
        .await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("removed {mac} from identity"), true).await;
    Ok(())
}
