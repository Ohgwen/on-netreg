//! The per-user profile page (`/users/:username`): cached FreeIPA details
//! (name, email, phone, address, groups, manager) plus every device
//! currently assigned to that user as owner.

use axum::extract::{Path, Query, State};
use axum::response::Html;
use axum_extra::extract::cookie::PrivateCookieJar;
use sea_orm::entity::prelude::*;
use sea_orm::QueryOrder;

use crate::db::{device, ipa_user};
use crate::web::devices::{identity_names, FlashQuery};
use crate::web::views;
use crate::web::{AppError, AppState, HtmlError};

pub async fn user_detail(
    State(st): State<AppState>,
    Path(username): Path<String>,
    Query(q): Query<FlashQuery>,
    jar: PrivateCookieJar,
) -> Result<Html<String>, HtmlError> {
    let profile = ipa_user::Entity::find().filter(ipa_user::Column::Username.eq(&username)).one(&st.conn).await?;

    let devices = device::Entity::find()
        .filter(device::Column::OwnerUsername.eq(&username))
        .order_by_asc(device::Column::Hostname)
        .all(&st.conn)
        .await?;

    // A device's denormalized owner_name/owner_email (set when it was
    // assigned, see web::register::set_owner) stand in for the full
    // profile when the FreeIPA cache has nothing for this username yet --
    // not configured, not synced yet, or the account no longer exists.
    let (display_name, email) = match &profile {
        Some(p) => (p.display_name.clone(), p.email.clone()),
        None => devices
            .iter()
            .find(|d| !d.owner_name.is_empty() || !d.owner_email.is_empty())
            .map(|d| (d.owner_name.clone(), d.owner_email.clone()))
            .unwrap_or_default(),
    };
    if profile.is_none() && devices.is_empty() {
        return Err(AppError::NotFound("user not found".into()).into());
    }

    let ipa_web_url = st.ipa_web_url().await;
    let names = identity_names(&st.conn, &devices).await?;
    let mut device_views = Vec::with_capacity(devices.len());
    for d in devices {
        let identity_name = d.identity_id.and_then(|id| names.get(&id).cloned()).unwrap_or_default();
        let mut v = views::new_device_view(d, identity_name);
        if let Some(host) = views::lookup_ipa_host(&st.conn, &v.fqdn).await {
            v.ipa_host_fqdn = host.fqdn.clone();
            v.ipa_host_url = views::ipa_host_url(&ipa_web_url, &host.fqdn);
        }
        device_views.push(v);
    }

    let manager = match profile.as_ref().map(|p| p.manager_username.as_str()).unwrap_or("") {
        "" => None,
        m => Some(m.to_string()),
    };
    let groups: Vec<String> = profile
        .as_ref()
        .map(|p| p.groups.split(',').map(|g| g.trim().to_string()).filter(|g| !g.is_empty()).collect())
        .unwrap_or_default();

    let (user, is_admin) = st.actor(&jar);
    let ctx = minijinja::context! {
        title => if display_name.is_empty() { username.clone() } else { display_name.clone() },
        username => username.clone(),
        display_name => display_name,
        email => email,
        profile => profile,
        manager => manager,
        groups => groups,
        ipa_user_url => views::ipa_user_url(&ipa_web_url, &username),
        devices => device_views,
        flash => q.flash,
        user => user,
        is_admin => is_admin,
        ldap_enabled => st.directory().await.is_some(),
    };
    Ok(Html(st.templates.render("user", ctx)?))
}
