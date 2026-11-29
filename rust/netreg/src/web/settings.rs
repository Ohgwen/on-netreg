//! The admin-only Settings pages: general sync defaults, UniFi controller
//! connections and their network->zone mappings, the Technitium
//! connection, and zone management.

use std::time::Duration;

use axum::extract::{Form, Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::PrivateCookieJar;
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, QueryOrder};
use serde::Deserialize;

use crate::config;
use crate::db::{app_settings, ldap_settings, technitium_settings, unifi_controller, unifi_network, SyncEventAction};
use crate::web::devices::FlashQuery;
use crate::web::redirect::with_flash;
use crate::web::views::ControllerView;
use crate::web::{AppError, AppState, HtmlError};

pub async fn load_networks(conn: &DatabaseConnection) -> Result<Vec<unifi_network::Model>, AppError> {
    Ok(unifi_network::Entity::find().all(conn).await?)
}

pub fn kick(st: &AppState) {
    st.engine.kick();
}

/// Best-effort fetches the current zone list from Technitium, for
/// populating a zone `<select>`. A connection failure just means the
/// select falls back to free text -- it isn't fatal to rendering the page.
pub async fn live_zone_names(st: &AppState) -> Vec<String> {
    let Ok(client) = st.dns_client().await else { return vec![] };
    match tokio::time::timeout(Duration::from_secs(15), client.list_zones()).await {
        Ok(Ok(zones)) => zones.into_iter().map(|z| z.name).collect(),
        _ => vec![],
    }
}

// ---- General ----

pub async fn load_app(st: &AppState) -> Result<app_settings::Model, AppError> {
    Ok(crate::settings::load_app(&st.conn, &st.cfg).await?)
}

/// Saves the AppSettings singleton and records the audit event.
pub async fn save_general_settings(st: &AppState, default_zone: &str, fallback_pattern: &str, remove_after_absence_days: i64, poll_interval_secs: i64, actor: &str) -> Result<app_settings::Model, AppError> {
    let active = app_settings::ActiveModel {
        default_zone: Set(default_zone.to_string()),
        fallback_pattern: Set(fallback_pattern.to_string()),
        remove_after_absence_days: Set(remove_after_absence_days),
        poll_interval_secs: Set(poll_interval_secs),
        ..Default::default()
    };
    let row = crate::settings::save_app(&st.conn, active).await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, "updated general settings", true).await;
    Ok(row)
}

pub async fn general(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let app = load_app(&st).await?;
    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · General",
        app_settings => app,
        app_overrides => crate::settings::app_overrides(&st.cfg),
        poll_interval_display => config::format_go_duration_secs(app.poll_interval_secs),
        zone_names => live_zone_names(&st).await,
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_general", ctx)?))
}

#[derive(Debug, Deserialize)]
pub struct GeneralForm {
    #[serde(default)]
    pub default_zone: String,
    #[serde(default)]
    pub fallback_pattern: String,
    #[serde(default)]
    pub remove_after_absence_days: String,
    #[serde(default)]
    pub poll_interval: String,
}

pub async fn save_general(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<GeneralForm>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let remove_days: i64 = form.remove_after_absence_days.parse().unwrap_or(0);
    let poll_interval = config::parse_go_duration(&form.poll_interval)
        .filter(|d| !d.is_zero())
        .unwrap_or(config::Config::default().unifi.poll_interval);
    save_general_settings(&st, &form.default_zone, &form.fallback_pattern, remove_days, poll_interval.as_secs() as i64, &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/", "Settings saved. The poll interval takes effect after a restart.")).into_response())
}

// ---- UniFi controllers ----

async fn controller_by_id(conn: &DatabaseConnection, id: i32) -> Result<unifi_controller::Model, AppError> {
    unifi_controller::Entity::find_by_id(id).one(conn).await?.ok_or_else(|| AppError::NotFound("controller not found".into()))
}

pub async fn controllers(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let rows = crate::settings::controllers_display(&st.conn, &st.cfg).await.map_err(AppError::Internal)?;
    let networks = unifi_network::Entity::find().order_by_asc(unifi_network::Column::Name).all(&st.conn).await?;
    let mut by_controller: std::collections::HashMap<i32, Vec<unifi_network::Model>> = std::collections::HashMap::new();
    for n in networks {
        by_controller.entry(n.controller_id).or_default().push(n);
    }
    let default_overrides = crate::settings::controller_overrides(&st.cfg);
    let views: Vec<ControllerView> = rows
        .into_iter()
        .map(|c| {
            let overrides = if c.name == "default" { default_overrides.clone() } else { Vec::new() };
            ControllerView { networks: by_controller.remove(&c.id).unwrap_or_default(), controller: c, overrides }
        })
        .collect();

    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · UniFi Controllers",
        controller_views => views,
        zone_names => live_zone_names(&st).await,
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_controllers", ctx)?))
}

#[derive(Debug, Deserialize, Default)]
pub struct ControllerForm {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub site: String,
    #[serde(default)]
    pub default_zone: String,
    #[serde(default)]
    pub insecure_skip_verify: Option<String>,
    #[serde(default)]
    pub sync_devices: Option<String>,
    #[serde(default)]
    pub enabled: Option<String>,
}

/// Persists `active` (encrypting the password if non-blank) and records
/// the audit event.
async fn save_controller(st: &AppState, active: unifi_controller::ActiveModel, password: &str, verb: &str, actor: &str) -> Result<unifi_controller::Model, AppError> {
    let plain = if password.is_empty() { None } else { Some(password) };
    let ctrl = crate::settings::save_controller(&st.conn, &st.secret_key, active, plain).await?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("{verb} unifi controller {:?}", ctrl.name), true).await;
    Ok(ctrl)
}

pub async fn add_controller(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<ControllerForm>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let site = if form.site.is_empty() { "default".to_string() } else { form.site };
    let active = unifi_controller::ActiveModel {
        name: Set(form.name),
        base_url: Set(form.base_url),
        username: Set(form.username),
        site: Set(site),
        insecure_skip_verify: Set(form.insecure_skip_verify.is_some()),
        sync_devices: Set(form.sync_devices.is_some()),
        default_zone: Set(form.default_zone),
        enabled: Set(true),
        ..Default::default()
    };
    save_controller(&st, active, &form.password, "added", &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/controllers", "Controller added.")).into_response())
}

pub async fn edit_controller(State(st): State<AppState>, Path(id): Path<i32>, jar: PrivateCookieJar, Form(form): Form<ControllerForm>) -> Result<Response, HtmlError> {
    let ctrl = controller_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let mut active: unifi_controller::ActiveModel = ctrl.into();
    active = active.reset_all();
    active.name = Set(form.name);
    active.base_url = Set(form.base_url);
    active.username = Set(form.username);
    active.site = Set(form.site);
    active.insecure_skip_verify = Set(form.insecure_skip_verify.is_some());
    active.sync_devices = Set(form.sync_devices.is_some());
    active.default_zone = Set(form.default_zone);
    active.enabled = Set(form.enabled.is_some());
    save_controller(&st, active, &form.password, "updated", &actor).await?;
    Ok(Redirect::to(&with_flash("/settings/controllers", "Controller updated.")).into_response())
}

pub async fn delete_controller(State(st): State<AppState>, Path(id): Path<i32>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let ctrl = controller_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let name = ctrl.name.clone();
    unifi_controller::Entity::delete_by_id(ctrl.id).exec(&st.conn).await?;
    st.log_audit("", &actor, SyncEventAction::SettingsChange, format!("deleted unifi controller {name:?}"), true).await;
    Ok(Redirect::to(&with_flash("/settings/controllers", "Controller deleted.")).into_response())
}

async fn controller_client(st: &AppState, ctrl: &unifi_controller::Model) -> Result<crate::unifi::Api, AppError> {
    let password = crate::settings::decrypt(&st.secret_key, &ctrl.password_encrypted).map_err(AppError::Internal)?;
    crate::unifi::Api::new(&config::UnifiConfig {
        base_url: ctrl.base_url.clone(),
        username: ctrl.username.clone(),
        password,
        site: ctrl.site.clone(),
        insecure_skip_verify: ctrl.insecure_skip_verify,
        sync_devices: ctrl.sync_devices,
        poll_interval: Default::default(),
    })
    .map_err(AppError::Internal)
}

pub async fn test_controller(State(st): State<AppState>, Path(id): Path<i32>) -> Result<Response, HtmlError> {
    let ctrl = controller_by_id(&st.conn, id).await?;
    let flash = match controller_client(&st, &ctrl).await {
        Err(e) => format!("Connection failed: {e:?}"),
        Ok(client) => match tokio::time::timeout(Duration::from_secs(15), client.fetch_clients()).await {
            Ok(Ok(_)) => "Connection OK.".to_string(),
            Ok(Err(e)) => format!("Connection failed: {e}"),
            Err(_) => "Connection failed: timed out".to_string(),
        },
    };
    Ok(Redirect::to(&with_flash("/settings/controllers", &flash)).into_response())
}

pub async fn refresh_networks(State(st): State<AppState>, Path(id): Path<i32>, jar: PrivateCookieJar) -> Result<Response, HtmlError> {
    let ctrl = controller_by_id(&st.conn, id).await?;
    let (actor, _) = st.actor(&jar);
    let flash = match do_refresh_networks(&st, &ctrl, &actor).await {
        Ok(n) => format!("Found {} networks.", n.len()),
        Err(e) => format!("Refresh failed: {e:?}"),
    };
    Ok(Redirect::to(&with_flash("/settings/controllers", &flash)).into_response())
}

/// Fetches `ctrl`'s networks from UniFi and upserts them, recording the
/// audit event.
pub async fn do_refresh_networks(st: &AppState, ctrl: &unifi_controller::Model, actor: &str) -> Result<Vec<crate::unifi::Network>, AppError> {
    let client = controller_client(st, ctrl).await?;
    let networks = tokio::time::timeout(Duration::from_secs(30), client.fetch_networks())
        .await
        .map_err(|_| AppError::Internal(anyhow::anyhow!("timed out")))?
        .map_err(AppError::Internal)?;
    crate::settings::upsert_networks(&st.conn, ctrl.id, &networks).await.map_err(AppError::Internal)?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("refreshed networks for {:?} ({} found)", ctrl.name, networks.len()), true).await;
    Ok(networks)
}

// ---- Network -> zone mapping ----

#[derive(Debug, Deserialize, Default)]
pub struct NetworkZoneForm {
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub new_zone: String,
}

pub async fn set_network_zone(State(st): State<AppState>, Path(id): Path<i32>, jar: PrivateCookieJar, Form(form): Form<NetworkZoneForm>) -> Result<Response, HtmlError> {
    let network = unifi_network::Entity::find_by_id(id).one(&st.conn).await?.ok_or_else(|| HtmlError(AppError::NotFound("network not found".into())))?;
    let (actor, _) = st.actor(&jar);
    match crate::web::networks::apply_network_zone(&st, network, &form.zone, &form.new_zone, &actor).await {
        Ok(_) => Ok(Redirect::to(&with_flash("/settings/controllers", "Network zone updated.")).into_response()),
        Err(e) => Ok(Redirect::to(&with_flash("/settings/controllers", &e.to_string())).into_response()),
    }
}

// ---- Technitium connection ----

pub async fn technitium_page(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let row = crate::settings::technitium_display(&st.conn, &st.cfg).await.map_err(AppError::Internal)?;
    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · Technitium",
        tech_settings => row,
        tech_overrides => crate::settings::technitium_overrides(&st.cfg),
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_technitium", ctx)?))
}

#[derive(Debug, Deserialize, Default)]
pub struct TechnitiumForm {
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ttl: String,
    #[serde(default)]
    pub create_ptr: Option<String>,
    #[serde(default)]
    pub verify_dns_server: String,
}

pub async fn save_technitium(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<TechnitiumForm>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let ttl: i32 = form.ttl.parse().unwrap_or(0);
    let active = technitium_settings::ActiveModel {
        base_url: Set(form.base_url),
        username: Set(form.username),
        ttl: Set(ttl),
        create_ptr: Set(form.create_ptr.is_some()),
        verify_dns_server: Set(form.verify_dns_server),
        ..Default::default()
    };
    let plain = if form.password.is_empty() { None } else { Some(form.password.as_str()) };
    crate::settings::save_technitium(&st.conn, &st.secret_key, active, plain).await.map_err(AppError::Internal)?;
    st.log_audit("", &actor, SyncEventAction::SettingsChange, "updated technitium connection", true).await;
    Ok(Redirect::to(&with_flash("/settings/technitium", "Saved.")).into_response())
}

pub async fn test_technitium(State(st): State<AppState>) -> Response {
    let flash = match st.dns_client().await {
        Err(e) => format!("Connection failed: {e:?}"),
        Ok(client) => match tokio::time::timeout(Duration::from_secs(15), client.list_zones()).await {
            Ok(Ok(_)) => "Connection OK.".to_string(),
            Ok(Err(e)) => format!("Connection failed: {e}"),
            Err(_) => "Connection failed: timed out".to_string(),
        },
    };
    Redirect::to(&with_flash("/settings/technitium", &flash)).into_response()
}

// ---- LDAP / FreeIPA ----

pub async fn ldap_page(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let row = crate::settings::ldap_display(&st.conn, &st.cfg).await.map_err(AppError::Internal)?;
    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · LDAP/FreeIPA",
        timeout_display => config::format_go_duration_secs(row.timeout_secs),
        cache_sync_display => config::format_go_duration_secs(row.cache_sync_interval_secs),
        ldap => row,
        ldap_overrides => crate::settings::ldap_overrides(&st.cfg),
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_ldap", ctx)?))
}

#[derive(Debug, Deserialize, Default)]
pub struct LdapForm {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub bind_dn: String,
    #[serde(default)]
    pub bind_password: String,
    #[serde(default)]
    pub base_dn: String,
    #[serde(default)]
    pub start_tls: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: Option<String>,
    #[serde(default)]
    pub user_filter: String,
    #[serde(default)]
    pub username_attr: String,
    #[serde(default)]
    pub display_name_attr: String,
    #[serde(default)]
    pub mail_attr: String,
    #[serde(default)]
    pub timeout: String,
    #[serde(default)]
    pub phone_attr: String,
    #[serde(default)]
    pub mobile_attr: String,
    #[serde(default)]
    pub title_attr: String,
    #[serde(default)]
    pub department_attr: String,
    #[serde(default)]
    pub street_attr: String,
    #[serde(default)]
    pub city_attr: String,
    #[serde(default)]
    pub state_attr: String,
    #[serde(default)]
    pub postal_code_attr: String,
    #[serde(default)]
    pub manager_attr: String,
    #[serde(default)]
    pub memberof_attr: String,
    #[serde(default)]
    pub hosts_base_dn: String,
    #[serde(default)]
    pub host_object_class: String,
    #[serde(default)]
    pub host_fqdn_attr: String,
    #[serde(default)]
    pub host_macaddress_attr: String,
    #[serde(default)]
    pub host_description_attr: String,
    #[serde(default)]
    pub host_memberof_attr: String,
    #[serde(default)]
    pub web_url: String,
    #[serde(default)]
    pub cache_sync_interval: String,
}

pub async fn save_ldap(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<LdapForm>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let default_cfg = config::Config::default();
    let timeout = config::parse_go_duration(&form.timeout)
        .filter(|d| !d.is_zero())
        .unwrap_or(default_cfg.ldap.timeout);
    let cache_sync_interval = config::parse_go_duration(&form.cache_sync_interval)
        .filter(|d| !d.is_zero())
        .unwrap_or(default_cfg.ldap.cache_sync_interval);
    let active = ldap_settings::ActiveModel {
        url: Set(form.url),
        bind_dn: Set(form.bind_dn),
        base_dn: Set(form.base_dn),
        start_tls: Set(form.start_tls.is_some()),
        insecure_skip_verify: Set(form.insecure_skip_verify.is_some()),
        user_filter: Set(form.user_filter),
        username_attr: Set(form.username_attr),
        display_name_attr: Set(form.display_name_attr),
        mail_attr: Set(form.mail_attr),
        timeout_secs: Set(timeout.as_secs() as i64),
        phone_attr: Set(form.phone_attr),
        mobile_attr: Set(form.mobile_attr),
        title_attr: Set(form.title_attr),
        department_attr: Set(form.department_attr),
        street_attr: Set(form.street_attr),
        city_attr: Set(form.city_attr),
        state_attr: Set(form.state_attr),
        postal_code_attr: Set(form.postal_code_attr),
        manager_attr: Set(form.manager_attr),
        memberof_attr: Set(form.memberof_attr),
        hosts_base_dn: Set(form.hosts_base_dn),
        host_object_class: Set(form.host_object_class),
        host_fqdn_attr: Set(form.host_fqdn_attr),
        host_macaddress_attr: Set(form.host_macaddress_attr),
        host_description_attr: Set(form.host_description_attr),
        host_memberof_attr: Set(form.host_memberof_attr),
        web_url: Set(form.web_url),
        cache_sync_interval_secs: Set(cache_sync_interval.as_secs() as i64),
        ..Default::default()
    };
    let plain = if form.bind_password.is_empty() { None } else { Some(form.bind_password.as_str()) };
    crate::settings::save_ldap(&st.conn, &st.secret_key, active, plain).await.map_err(AppError::Internal)?;
    st.log_audit("", &actor, SyncEventAction::SettingsChange, "updated ldap/freeipa settings", true).await;
    Ok(Redirect::to(&with_flash("/settings/ldap", "Saved.")).into_response())
}

// ---- OAuth / OIDC ----

pub async fn oauth_page(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let row = crate::settings::oidc_display(&st.conn, &st.cfg).await.map_err(AppError::Internal)?;
    let (user, is_admin) = st.actor(&jar);
    let frontchannel_logout_url = crate::web::oidc::origin_with_path(&row.redirect_url, "/oidc/frontchannel-logout");
    let backchannel_logout_url = crate::web::oidc::origin_with_path(&row.redirect_url, "/oidc/backchannel-logout");
    let ctx = minijinja::context! {
        title => "Settings · OAuth/OIDC",
        oidc => row,
        oidc_overrides => crate::settings::oidc_overrides(&st.cfg),
        auth_enabled => st.auth_enabled,
        frontchannel_logout_url => frontchannel_logout_url,
        backchannel_logout_url => backchannel_logout_url,
        flash => q.flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_oauth", ctx)?))
}

#[derive(Debug, Deserialize, Default)]
pub struct OauthForm {
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub redirect_url: String,
    #[serde(default)]
    pub scopes: String,
    #[serde(default)]
    pub groups_claim: String,
    #[serde(default)]
    pub admin_group: String,
}

pub async fn save_oauth(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<OauthForm>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let scopes: Vec<String> = form.scopes.split(|c: char| c == ',' || c.is_whitespace()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect();
    let plain_secret = if form.client_secret.is_empty() { None } else { Some(form.client_secret.as_str()) };
    crate::settings::save_oidc(
        &st.conn,
        &st.secret_key,
        &form.issuer_url,
        &form.client_id,
        plain_secret,
        &form.redirect_url,
        &scopes,
        &form.groups_claim,
        &form.admin_group,
    )
    .await
    .map_err(AppError::Internal)?;
    st.log_audit("", &actor, SyncEventAction::SettingsChange, "updated oauth/oidc settings", true).await;
    Ok(Redirect::to(&with_flash("/settings/oauth", "Saved. Connection changes (issuer, client, redirect, scopes) take effect after a restart.")).into_response())
}

// ---- Zones ----

pub async fn zones_page(State(st): State<AppState>, Query(q): Query<FlashQuery>, jar: PrivateCookieJar) -> Result<Html<String>, HtmlError> {
    let mut flash = q.flash;
    let zones = match st.dns_client().await {
        Err(e) => {
            flash = format!("Technitium is not configured yet: {e:?}");
            vec![]
        }
        Ok(client) => match tokio::time::timeout(Duration::from_secs(15), client.list_zones()).await {
            Ok(Ok(z)) => z,
            Ok(Err(e)) => {
                flash = format!("Failed to list zones: {e}");
                vec![]
            }
            Err(_) => {
                flash = "Failed to list zones: timed out".to_string();
                vec![]
            }
        },
    };
    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => "Settings · Zones",
        zones => zones,
        flash => flash,
        user => user, is_admin => is_admin, ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("settings_zones", ctx)?))
}

#[derive(Debug, Deserialize, Default)]
pub struct ZoneForm {
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub r#type: String,
}

pub async fn create_zone(State(st): State<AppState>, jar: PrivateCookieJar, Form(form): Form<ZoneForm>) -> Result<Response, HtmlError> {
    let (actor, _) = st.actor(&jar);
    let flash = match do_create_zone(&st, &form.zone, &form.r#type, &actor).await {
        Ok(()) => format!("Zone {:?} created.", form.zone),
        Err(e) => format!("Failed to create zone: {e:?}"),
    };
    Ok(Redirect::to(&with_flash("/settings/zones", &flash)).into_response())
}

/// Creates `zone` of `zone_type` on the Technitium server and records the
/// audit event.
pub async fn do_create_zone(st: &AppState, zone: &str, zone_type: &str, actor: &str) -> Result<(), AppError> {
    let client = st.dns_client().await?;
    tokio::time::timeout(Duration::from_secs(15), client.create_zone(zone, zone_type))
        .await
        .map_err(|_| AppError::Internal(anyhow::anyhow!("timed out")))?
        .map_err(AppError::Internal)?;
    st.log_audit("", actor, SyncEventAction::SettingsChange, format!("created DNS zone {zone:?}"), true).await;
    Ok(())
}

