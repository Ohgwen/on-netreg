mod apikeys;
mod config;
mod db;
mod directory;
mod freeipa;
mod macaddr;
mod netcheck;
mod oidc_sessions;
mod registry;
mod session;
mod settings;
mod sync;
mod technitium;
mod unifi;
mod web;

use std::sync::Arc;

use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use clap::Parser;
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;

#[derive(Parser, Debug)]
#[command(about = "ON-Netreg: UniFi -> Technitium DNS sync")]
struct Args {
    /// Path to config YAML file.
    #[arg(long, env = "NETREG_CONFIG")]
    config: Option<String>,
    /// Disable OIDC login entirely, serving the dashboard with no
    /// authentication (INSECURE -- local/dev use on a trusted network
    /// only). Overrides server.auth_enabled.
    #[arg(long)]
    disable_auth: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let args = Args::parse();
    if args.disable_auth {
        std::env::set_var("NETREG_SERVER_AUTH_ENABLED", "false");
    }

    if let Err(e) = run(args.config).await {
        tracing::error!(error = ?e, "fatal error");
        std::process::exit(1);
    }
}

async fn run(config_path: Option<String>) -> anyhow::Result<()> {
    let cfg = config::load(config_path.as_deref())?;

    if !cfg.server.auth_enabled {
        tracing::warn!("authentication is DISABLED (server.auth_enabled=false) -- the dashboard is unauthenticated and every visitor has Settings access; do not expose this instance to an untrusted network");
    }

    let conn = db::open(&cfg.database).await?;
    let secret_key = settings::key(&cfg.server.session_secret);
    settings::seed_from_config(&conn, &secret_key, &cfg).await?;

    let authenticator = if cfg.server.auth_enabled {
        // The OIDC connection fields are DB+config-overlaid, like every
        // other connection (see `settings::load_oidc`), but building the
        // actual client still only happens here at startup -- it bakes in
        // an expensive provider-discovery call, so an edit from the
        // Settings UI only takes effect after a restart.
        let oidc_cfg = settings::load_oidc(&conn, &secret_key, &cfg).await?;
        if oidc_cfg.issuer_url.is_empty() || oidc_cfg.client_id.is_empty() {
            anyhow::bail!("server.auth_enabled is true but OIDC isn't configured -- set oidc.issuer_url/client_id in config.yaml or under Settings > OAuth/OIDC, or set server.auth_enabled: false");
        }
        Some(web::Authenticator::new(&oidc_cfg).await?)
    } else {
        None
    };

    let new_unifi_client: sync::NewUnifiClientFn = Box::new(|c: &config::UnifiConfig| -> anyhow::Result<Arc<dyn sync::UnifiClient>> {
        Ok(Arc::new(unifi::Api::new(c)?))
    });
    let new_dns_client: sync::NewDnsClientFn = Box::new(|c: &config::TechnitiumConfig| -> Arc<dyn sync::DnsClient> { Arc::new(technitium::Client::new(c)) });
    let engine = Arc::new(sync::Engine::new(conn.clone(), secret_key, cfg.clone(), new_unifi_client, new_dns_client));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let engine_task = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.run(shutdown_rx).await })
    };

    // Unlike at startup previously, this runs unconditionally: LDAP/FreeIPA
    // can now be turned on purely from the Settings UI with no config.yaml
    // entry at all, and `freeipa::sync_once` already no-ops cleanly when
    // the DB+config-merged settings aren't `.enabled()`.
    let freeipa_task = {
        let conn = conn.clone();
        let cfg = cfg.clone();
        let mut shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            run_freeipa_sync_loop(conn, secret_key, cfg, &mut shutdown_rx).await;
        })
    };

    let state = web::AppState::new(conn, &cfg, engine, authenticator);

    let app = build_router(state);

    // A leading ":" (Go's net.Listen convention for "all interfaces") isn't
    // a valid host for Rust's ToSocketAddrs, which runs it through
    // getaddrinfo; expand it to the explicit wildcard address.
    let bind_addr = match cfg.server.listen_addr.strip_prefix(':') {
        Some(port) => format!("0.0.0.0:{port}"),
        None => cfg.server.listen_addr.clone(),
    };
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(addr = %cfg.server.listen_addr, "starting server");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
        })
        .await?;

    let _ = shutdown_tx.send(true);
    engine_task.await.ok();
    freeipa_task.await.ok();
    Ok(())
}

/// Refreshes the FreeIPA user/host profile cache (`freeipa::sync_once`)
/// once immediately and then on every tick, until `shutdown` fires -- the
/// same run-then-tick shape as `sync::Engine::run`, but much simpler since
/// there's no kick/coalesce requirement (nothing needs to force an
/// immediate refresh). Settings (including whether LDAP is even enabled,
/// and the sync interval itself) are reloaded fresh every tick via
/// `settings::load_ldap`, the same DB+config-overlay path the web layer's
/// `AppState::directory()` uses, so editing them from the Settings UI
/// takes effect without a restart.
async fn run_freeipa_sync_loop(conn: sea_orm::DatabaseConnection, secret_key: [u8; 32], cfg: config::Config, shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    let sync_once = || async {
        match settings::load_ldap(&conn, &secret_key, &cfg).await {
            Ok(ldap_cfg) => {
                if let Err(e) = freeipa::sync_once(&conn, &ldap_cfg).await {
                    tracing::error!(error = ?e, "freeipa cache sync failed");
                }
            }
            Err(e) => tracing::error!(error = ?e, "loading ldap settings for freeipa cache sync failed"),
        }
    };
    sync_once().await;

    // The sync interval itself can change at runtime (it's part of the
    // DB+config-merged LdapConfig), but `tokio::time::interval` is fixed
    // once created -- recreate it after every tick instead of trying to
    // mutate its period, so a changed interval takes effect within one
    // cycle.
    loop {
        let interval = match settings::load_ldap(&conn, &secret_key, &cfg).await {
            Ok(ldap_cfg) if !ldap_cfg.cache_sync_interval.is_zero() => ldap_cfg.cache_sync_interval,
            _ => std::time::Duration::from_secs(3600),
        };
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { return; }
            }
            _ = tokio::time::sleep(interval) => {
                sync_once().await;
            }
        }
    }
}

fn build_router(state: web::AppState) -> Router {
    let mut dashboard = Router::new()
        .route("/", get(web::devices::dashboard))
        .route("/events", get(web::devices::events))
        .route("/devices/export.csv", get(web::devices::export_csv))
        .route("/sync", post(web::devices::trigger_sync))
        .route("/sync/ptr", post(web::devices::repair_ptrs))
        .route("/sync/records", post(web::devices::repair_records))
        .route("/devices/:id", get(web::devices::device_detail))
        .route("/devices/:id/history", get(web::devices::device_history))
        .route("/devices/:id/repair", post(web::devices::repair_device_record))
        .route("/devices/:id/override", post(web::devices::set_override))
        .route("/devices/:id/addressing", post(web::addressing::set_addressing))
        .route("/devices/:id/push-name", post(web::addressing::push_name))
        .route("/devices/:id/exclude", post(web::devices::toggle_exclude))
        .route("/devices/:id/managed", post(web::devices::toggle_managed))
        .route("/devices/:id/forget", post(web::devices::forget_device))
        .route("/devices/bulk", post(web::devices::bulk_action))
        .route("/devices/:id/aliases", post(web::aliases::add_alias))
        .route("/devices/:id/aliases/:alias_id/delete", post(web::aliases::delete_alias))
        .route("/register", get(web::register::register_form).post(web::register::register_submit))
        .route("/users/search", get(web::register::user_search))
        .route("/users/:username", get(web::users::user_detail))
        .route("/devices/:id/owner", post(web::register::set_owner));

    dashboard = dashboard.layer(axum::middleware::from_fn_with_state(state.clone(), require_session));

    let mut settings_router = Router::new()
        .route("/settings/", get(web::settings::general))
        .route("/settings/general", post(web::settings::save_general))
        .route("/settings/controllers", get(web::settings::controllers).post(web::settings::add_controller))
        .route("/settings/controllers/:id", post(web::settings::edit_controller))
        .route("/settings/controllers/:id/delete", post(web::settings::delete_controller))
        .route("/settings/controllers/:id/test", post(web::settings::test_controller))
        .route("/settings/controllers/:id/refresh-networks", post(web::settings::refresh_networks))
        .route("/settings/networks/:id/zone", post(web::settings::set_network_zone))
        .route("/settings/networks", get(web::networks::networks_page).post(web::networks::add_network))
        .route("/settings/networks/:id", get(web::networks::network_detail).post(web::networks::edit_network))
        .route("/settings/networks/:id/delete", post(web::networks::delete_network))
        .route("/settings/networks/:id/records", post(web::networks::add_network_record))
        .route("/settings/networks/:id/records/delete", post(web::networks::delete_network_record))
        .route("/settings/technitium", get(web::settings::technitium_page).post(web::settings::save_technitium))
        .route("/settings/technitium/test", post(web::settings::test_technitium))
        .route("/settings/ldap", get(web::settings::ldap_page).post(web::settings::save_ldap))
        .route("/settings/oauth", get(web::settings::oauth_page).post(web::settings::save_oauth))
        .route("/settings/zones", get(web::settings::zones_page))
        .route("/settings/zones/create", post(web::settings::create_zone))
        .route("/settings/identities", get(web::identities::identities).post(web::identities::add_identity))
        .route("/settings/identities/:id", post(web::identities::edit_identity))
        .route("/settings/identities/:id/delete", post(web::identities::delete_identity))
        .route("/settings/identities/:id/members", post(web::identities::add_identity_member))
        .route("/settings/identities/:id/members/:member_id", post(web::identities::edit_identity_member))
        .route("/settings/identities/:id/members/:member_id/delete", post(web::identities::delete_identity_member))
        .route("/settings/api-keys", get(web::apikeys_admin::api_keys_page).post(web::apikeys_admin::add_api_key))
        .route("/settings/api-keys/:id/delete", post(web::apikeys_admin::delete_api_key));

    settings_router = settings_router
        .layer(axum::middleware::from_fn_with_state(state.clone(), require_admin))
        .layer(axum::middleware::from_fn_with_state(state.clone(), require_session));

    let api_router = Router::new()
        .route("/api/v1/devices", get(web::api::list_devices))
        .route("/api/v1/devices/:id", get(web::api::device_detail))
        .route("/api/v1/devices/:id/override", post(web::api::set_override))
        .route("/api/v1/devices/:id/addressing", post(web::api::set_addressing))
        .route("/api/v1/devices/:id/push-name", post(web::api::push_name))
        .route("/api/v1/devices/:id/exclude", post(web::api::toggle_exclude))
        .route("/api/v1/devices/:id/managed", post(web::api::toggle_managed))
        .route("/api/v1/devices/:id/forget", post(web::api::forget_device))
        .route("/api/v1/devices/:id/repair", post(web::api::repair_device_record))
        .route("/api/v1/devices/:id/owner", post(web::api::set_owner))
        .route("/api/v1/devices/bulk", post(web::api::bulk_action))
        .route("/api/v1/devices/:id/aliases", post(web::api::add_alias))
        .route("/api/v1/devices/:id/aliases/:alias_id/delete", post(web::api::delete_alias))
        .route("/api/v1/register", post(web::api::register))
        .route("/api/v1/users/search", get(web::api::user_search))
        .route("/api/v1/sync", post(web::api::trigger_sync))
        .route("/api/v1/sync/ptr", post(web::api::repair_ptrs))
        .route("/api/v1/sync/records", post(web::api::repair_records))
        .route("/api/v1/events", get(web::api::events))
        .route("/api/v1/settings", get(web::api::general).post(web::api::save_general))
        .route("/api/v1/controllers", get(web::api::list_controllers).post(web::api::add_controller))
        .route("/api/v1/controllers/:id", post(web::api::edit_controller))
        .route("/api/v1/controllers/:id/delete", post(web::api::delete_controller))
        .route("/api/v1/controllers/:id/test", post(web::api::test_controller))
        .route("/api/v1/controllers/:id/refresh-networks", post(web::api::refresh_networks))
        .route("/api/v1/technitium", get(web::api::technitium).post(web::api::save_technitium))
        .route("/api/v1/technitium/test", post(web::api::test_technitium))
        .route("/api/v1/zones", get(web::api::list_zones).post(web::api::create_zone))
        .route("/api/v1/networks", get(web::api::list_networks).post(web::api::add_network))
        .route("/api/v1/networks/:id", get(web::api::network_detail).post(web::api::edit_network))
        .route("/api/v1/networks/:id/delete", post(web::api::delete_network))
        .route("/api/v1/networks/:id/zone", post(web::api::set_network_zone))
        .route("/api/v1/networks/:id/records", post(web::api::add_network_record))
        .route("/api/v1/networks/:id/records/delete", post(web::api::delete_network_record))
        .route("/api/v1/identities", get(web::api::list_identities).post(web::api::add_identity))
        .route("/api/v1/identities/:id", post(web::api::edit_identity))
        .route("/api/v1/identities/:id/delete", post(web::api::delete_identity))
        .route("/api/v1/identities/:id/members", post(web::api::add_identity_member))
        .route("/api/v1/identities/:id/members/:member_id", post(web::api::edit_identity_member))
        .route("/api/v1/identities/:id/members/:member_id/delete", post(web::api::delete_identity_member))
        .route("/api/v1/api-keys", get(web::api::list_api_keys).post(web::api::create_api_key_handler))
        .route("/api/v1/api-keys/:id/delete", post(web::api::delete_api_key_handler))
        .route("/api/v1/*rest", axum::routing::any(web::api::not_found_json))
        .layer(axum::middleware::from_fn_with_state(state.clone(), web::require_api_key));

    let mut router = Router::new()
        .route("/static/*path", get(web::static_assets::serve))
        .merge(dashboard)
        .merge(settings_router)
        .merge(api_router);

    if state.authenticator.is_some() {
        router = router
            .route("/login", get(web::oidc::login))
            .route("/auth/callback", get(web::oidc::callback))
            .route("/logout", get(web::oidc::logout))
            .route("/oidc/frontchannel-logout", get(web::oidc::frontchannel_logout))
            .route("/oidc/backchannel-logout", post(web::oidc::backchannel_logout));
    }

    // Without an explicit fallback here, `.merge()` leaks api_router's
    // require_api_key-layered 404 out as the whole app's fallback -- so
    // any unmatched path anywhere (a typo'd dashboard URL, a misconfigured
    // OIDC redirect_uri, ...) would come back as a confusing
    // "missing bearer token" 401 instead of a plain 404.
    router = router.fallback(not_found);

    router
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn not_found() -> impl IntoResponse {
    (axum::http::StatusCode::NOT_FOUND, "404 page not found")
}

/// Redirects an unauthenticated dashboard request to /login. A no-op when
/// auth is disabled.
async fn require_session(
    axum::extract::State(st): axum::extract::State<web::AppState>,
    jar: axum_extra::extract::cookie::PrivateCookieJar,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !st.auth_enabled {
        return next.run(req).await;
    }
    let session = session::Session::from_jar(&jar);
    if !session.authenticated {
        return axum::response::Redirect::to("/login").into_response();
    }
    // Only sessions the IdP sent a `sid` for are reachable by front-channel/
    // back-channel logout (see `oidc_sessions`); for anything else this is
    // a no-op and behavior stays exactly as before. On a DB error, fail
    // open (log and let the request through) rather than locking out every
    // logged-in user over a transient DB hiccup.
    if let Some(sid) = &session.sid {
        match oidc_sessions::is_active(&st.conn, sid).await {
            Ok(false) => {
                let jar = session::Session::clear(jar);
                return (jar, axum::response::Redirect::to("/login")).into_response();
            }
            Err(e) => tracing::warn!(error = %e, "checking oidc session liveness failed"),
            Ok(true) => {}
        }
    }
    next.run(req).await
}

/// 403s any request from a user who isn't a member of the configured
/// admin group. Wraps only the Settings routes, inside require_session.
async fn require_admin(
    axum::extract::State(st): axum::extract::State<web::AppState>,
    jar: axum_extra::extract::cookie::PrivateCookieJar,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let (_, is_admin) = st.actor(&jar);
    if !is_admin {
        return (axum::http::StatusCode::FORBIDDEN, "forbidden: Settings requires membership in the configured admin group").into_response();
    }
    next.run(req).await
}
