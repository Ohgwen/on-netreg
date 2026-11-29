//! Owns the DB-backed connection settings (UniFi controllers, the
//! Technitium connection, discovered networks, and global sync defaults)
//! that the webapp's Settings pages manage at runtime. It also owns the
//! at-rest encryption of the passwords stored in those tables.

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use sea_orm::ActiveValue::Set;
use sea_orm::TryIntoModel;
use sha2::{Digest, Sha256};

use crate::config::{Config, LdapConfig, OidcConfig, TechnitiumConfig, UnifiConfig};
use crate::db::{app_settings, ldap_settings, oidc_settings, technitium_settings, unifi_controller, unifi_network};
use crate::unifi;

/// Decides, field by field, whether a config.yaml/env value should win
/// over the corresponding DB/UI value: `config` wins when it differs from
/// the library default (meaning it was explicitly set), otherwise `db`
/// (the value an admin may have set via the Settings UI) is used.
///
/// Known limitation: an admin who sets a config.yaml value to exactly the
/// library default -- to deliberately force a DB/UI value back to default
/// -- gets the same result as never setting it at all, so the DB value
/// silently wins instead. Not worth an `Option<T>` rewrite of `Config` to
/// close.
fn overlay<T: PartialEq>(default: &T, config: T, db: T) -> T {
    if config != *default {
        config
    } else {
        db
    }
}

/// Derives the AES-256-GCM key used to encrypt stored connection passwords
/// from the server's session secret.
pub fn key(session_secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(session_secret.as_bytes());
    hasher.finalize().into()
}

/// Returns plaintext encrypted with AES-256-GCM, base64-encoded with the
/// nonce prepended. An empty plaintext encrypts to an empty string, so
/// clearing a stored password round-trips cleanly.
pub fn encrypt(key: &[u8; 32], plaintext: &str) -> Result<String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let mut sealed = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| anyhow!("encrypting: {e}"))?;
    let mut out = nonce.to_vec();
    out.append(&mut sealed);
    Ok(BASE64.encode(out))
}

/// Reverses [`encrypt`].
pub fn decrypt(key: &[u8; 32], ciphertext: &str) -> Result<String> {
    if ciphertext.is_empty() {
        return Ok(String::new());
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let data = BASE64.decode(ciphertext).context("decoding ciphertext")?;
    if data.len() < 12 {
        anyhow::bail!("ciphertext too short");
    }
    let (nonce, sealed) = data.split_at(12);
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), sealed)
        .map_err(|_| anyhow!("decrypting"))?;
    Ok(String::from_utf8(plaintext)?)
}

/// A UnifiController with its password decrypted and shaped into a
/// UnifiConfig ready to build a client from.
#[derive(Debug, Clone)]
pub struct ControllerRuntime {
    pub id: i32,
    pub name: String,
    pub config: UnifiConfig,
    pub default_zone: String,
}

/// Returns every enabled UniFi controller with its password decrypted.
/// `cfg.unifi.*`, when set, overlays onto the single controller named
/// `"default"` -- the one `seed_from_config` creates -- since config.yaml
/// can only ever describe one controller's worth of fields. Any other
/// controller (added by hand via the Settings UI, under any other name)
/// is returned unmodified. If config.yaml describes a controller but no
/// `"default"` row exists yet (e.g. it was deleted, or set after the DB
/// was created some other way), one is inserted so it has a real id to
/// run with.
pub async fn load_controllers(
    conn: &DatabaseConnection,
    key: &[u8; 32],
    cfg: &Config,
) -> Result<Vec<ControllerRuntime>> {
    let default_cfg = Config::default();
    let configures_default = cfg.unifi.base_url != default_cfg.unifi.base_url;

    if configures_default {
        let exists = unifi_controller::Entity::find()
            .filter(unifi_controller::Column::Name.eq("default"))
            .one(conn)
            .await
            .context("looking up the default unifi controller")?
            .is_some();
        if !exists {
            let now = Utc::now();
            let active = unifi_controller::ActiveModel {
                name: Set("default".into()),
                base_url: Set(cfg.unifi.base_url.clone()),
                username: Set(cfg.unifi.username.clone()),
                site: Set(cfg.unifi.site.clone()),
                insecure_skip_verify: Set(cfg.unifi.insecure_skip_verify),
                sync_devices: Set(cfg.unifi.sync_devices),
                default_zone: Set(cfg.technitium.zone.clone()),
                enabled: Set(true),
                created_at: Set(now),
                updated_at: Set(now),
                ..Default::default()
            };
            save_controller(conn, key, active, Some(&cfg.unifi.password))
                .await
                .context("creating default unifi controller from config")?;
        }
    }

    let rows = unifi_controller::Entity::find()
        .filter(unifi_controller::Column::Enabled.eq(true))
        .all(conn)
        .await
        .context("loading unifi controllers")?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let is_default = row.name == "default";
        let password = decrypt(key, &row.password_encrypted)
            .with_context(|| format!("decrypting password for controller {:?}", row.name))?;
        let password = if is_default && !cfg.unifi.password.is_empty() { cfg.unifi.password.clone() } else { password };
        let config = if is_default {
            UnifiConfig {
                base_url: overlay(&default_cfg.unifi.base_url, cfg.unifi.base_url.clone(), row.base_url),
                username: overlay(&default_cfg.unifi.username, cfg.unifi.username.clone(), row.username),
                password,
                site: overlay(&default_cfg.unifi.site, cfg.unifi.site.clone(), row.site),
                insecure_skip_verify: overlay(&default_cfg.unifi.insecure_skip_verify, cfg.unifi.insecure_skip_verify, row.insecure_skip_verify),
                sync_devices: overlay(&default_cfg.unifi.sync_devices, cfg.unifi.sync_devices, row.sync_devices),
                poll_interval: Default::default(),
            }
        } else {
            UnifiConfig {
                base_url: row.base_url,
                username: row.username,
                password,
                site: row.site,
                insecure_skip_verify: row.insecure_skip_verify,
                sync_devices: row.sync_devices,
                poll_interval: Default::default(),
            }
        };
        out.push(ControllerRuntime { id: row.id, name: row.name, config, default_zone: row.default_zone });
    }
    Ok(out)
}

/// Creates or updates a controller row. When `plain_password` is `Some` and
/// non-empty it is encrypted and stored; otherwise the currently stored
/// password is left untouched (so edit forms can omit it to keep the
/// existing credential).
pub async fn save_controller(
    conn: &DatabaseConnection,
    key: &[u8; 32],
    mut active: unifi_controller::ActiveModel,
    plain_password: Option<&str>,
) -> Result<unifi_controller::Model> {
    if let Some(plain) = plain_password {
        if !plain.is_empty() {
            active.password_encrypted =
                Set(encrypt(key, plain).context("encrypting controller password")?);
        }
    }
    let now = Utc::now();
    active.updated_at = Set(now);
    if active.created_at.is_not_set() {
        active.created_at = Set(now);
    }
    let saved = active
        .save(conn)
        .await
        .context("saving unifi controller")?;
    saved.try_into_model().context("saving unifi controller")
}

/// Returns the (singleton) Technitium connection with its password
/// decrypted, with `cfg.technitium.*` overlaid on top field-by-field (see
/// [`overlay`]) -- so a value set in config.yaml wins over whatever's
/// configured via the Settings UI, live on every read. Errors only if the
/// *merged* `base_url` is still empty (no DB row and no config value --
/// nothing configured anywhere).
pub async fn load_technitium(
    conn: &DatabaseConnection,
    key: &[u8; 32],
    cfg: &Config,
) -> Result<TechnitiumConfig> {
    let row = technitium_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("loading technitium settings")?
        .unwrap_or_default();
    let default_cfg = Config::default();

    let password = if !cfg.technitium.password.is_empty() {
        cfg.technitium.password.clone()
    } else {
        decrypt(key, &row.password_encrypted).context("decrypting technitium password")?
    };
    let merged = TechnitiumConfig {
        base_url: overlay(&default_cfg.technitium.base_url, cfg.technitium.base_url.clone(), row.base_url),
        username: overlay(&default_cfg.technitium.username, cfg.technitium.username.clone(), row.username),
        password,
        zone: String::new(),
        ttl: overlay(&default_cfg.technitium.ttl, cfg.technitium.ttl, row.ttl),
        create_ptr: overlay(&default_cfg.technitium.create_ptr, cfg.technitium.create_ptr, row.create_ptr),
        verify_dns_server: overlay(&default_cfg.technitium.verify_dns_server, cfg.technitium.verify_dns_server.clone(), row.verify_dns_server),
    };
    if merged.base_url.is_empty() {
        anyhow::bail!("technitium connection is not configured -- set it up under Settings");
    }
    Ok(merged)
}

/// Creates or updates the singleton Technitium settings row. As with
/// [`save_controller`], an absent/empty password leaves the stored password
/// untouched.
pub async fn save_technitium(
    conn: &DatabaseConnection,
    key: &[u8; 32],
    mut active: technitium_settings::ActiveModel,
    plain_password: Option<&str>,
) -> Result<technitium_settings::Model> {
    active.id = Set(1);
    if let Some(plain) = plain_password {
        if !plain.is_empty() {
            active.password_encrypted =
                Set(encrypt(key, plain).context("encrypting technitium password")?);
        }
    }
    let now = Utc::now();
    active.updated_at = Set(now);
    if active.created_at.is_not_set() {
        active.created_at = Set(now);
    }

    let exists = technitium_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("saving technitium settings")?
        .is_some();
    if exists {
        active.update(conn).await.context("saving technitium settings")
    } else {
        active.insert(conn).await.context("saving technitium settings")
    }
}

/// Returns the singleton AppSettings row, creating it with library defaults
/// if it doesn't exist yet (normally [`seed_from_config`] has already
/// created it from config.yaml on first startup; this is a safety net),
/// with `cfg.dns.*`/`cfg.unifi.poll_interval` overlaid on top field-by-field
/// (see [`overlay`]).
pub async fn load_app(conn: &DatabaseConnection, cfg: &Config) -> Result<app_settings::Model> {
    let row = match app_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("loading app settings")?
    {
        Some(row) => row,
        None => {
            let defaults = Config::default();
            let now = Utc::now();
            let active = app_settings::ActiveModel {
                id: Set(1),
                default_zone: Set(String::new()),
                fallback_pattern: Set(defaults.dns.fallback_pattern.clone()),
                remove_after_absence_days: Set(defaults.dns.remove_after_absence_days),
                poll_interval_secs: Set(defaults.unifi.poll_interval.as_secs() as i64),
                created_at: Set(now),
                updated_at: Set(now),
            };
            active.insert(conn).await.context("creating default app settings")?
        }
    };

    let default_cfg = Config::default();
    Ok(app_settings::Model {
        fallback_pattern: overlay(&default_cfg.dns.fallback_pattern, cfg.dns.fallback_pattern.clone(), row.fallback_pattern),
        remove_after_absence_days: overlay(&default_cfg.dns.remove_after_absence_days, cfg.dns.remove_after_absence_days, row.remove_after_absence_days),
        poll_interval_secs: overlay(&(default_cfg.unifi.poll_interval.as_secs() as i64), cfg.unifi.poll_interval.as_secs() as i64, row.poll_interval_secs),
        ..row
    })
}

/// Creates or updates the singleton AppSettings row.
pub async fn save_app(
    conn: &DatabaseConnection,
    mut active: app_settings::ActiveModel,
) -> Result<app_settings::Model> {
    active.id = Set(1);
    let now = Utc::now();
    active.updated_at = Set(now);
    if active.created_at.is_not_set() {
        active.created_at = Set(now);
    }

    let exists = app_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("saving app settings")?
        .is_some();
    if exists {
        active.update(conn).await.context("saving app settings")
    } else {
        active.insert(conn).await.context("saving app settings")
    }
}

/// Returns the (singleton) LDAP/FreeIPA directory settings, with
/// `cfg.ldap.*` overlaid on top field-by-field (see [`overlay`]) -- so a
/// value set in config.yaml wins over the Settings UI, live on every
/// read. Self-healing: returns library defaults (effectively "disabled")
/// if the row doesn't exist yet, same as [`load_app`]'s safety net.
pub async fn load_ldap(conn: &DatabaseConnection, key: &[u8; 32], cfg: &Config) -> Result<LdapConfig> {
    let row = ldap_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("loading ldap settings")?
        .unwrap_or_default();
    let default_cfg = Config::default();
    let d = &default_cfg.ldap;
    let c = &cfg.ldap;

    let bind_password = if !c.bind_password.is_empty() {
        c.bind_password.clone()
    } else {
        decrypt(key, &row.bind_password_encrypted).context("decrypting ldap bind password")?
    };

    Ok(LdapConfig {
        url: overlay(&d.url, c.url.clone(), row.url),
        bind_dn: overlay(&d.bind_dn, c.bind_dn.clone(), row.bind_dn),
        bind_password,
        base_dn: overlay(&d.base_dn, c.base_dn.clone(), row.base_dn),
        start_tls: overlay(&d.start_tls, c.start_tls, row.start_tls),
        insecure_skip_verify: overlay(&d.insecure_skip_verify, c.insecure_skip_verify, row.insecure_skip_verify),
        user_filter: overlay(&d.user_filter, c.user_filter.clone(), row.user_filter),
        username_attr: overlay(&d.username_attr, c.username_attr.clone(), row.username_attr),
        display_name_attr: overlay(&d.display_name_attr, c.display_name_attr.clone(), row.display_name_attr),
        mail_attr: overlay(&d.mail_attr, c.mail_attr.clone(), row.mail_attr),
        timeout: overlay(&d.timeout, c.timeout, std::time::Duration::from_secs(row.timeout_secs.max(0) as u64)),
        phone_attr: overlay(&d.phone_attr, c.phone_attr.clone(), row.phone_attr),
        mobile_attr: overlay(&d.mobile_attr, c.mobile_attr.clone(), row.mobile_attr),
        title_attr: overlay(&d.title_attr, c.title_attr.clone(), row.title_attr),
        department_attr: overlay(&d.department_attr, c.department_attr.clone(), row.department_attr),
        street_attr: overlay(&d.street_attr, c.street_attr.clone(), row.street_attr),
        city_attr: overlay(&d.city_attr, c.city_attr.clone(), row.city_attr),
        state_attr: overlay(&d.state_attr, c.state_attr.clone(), row.state_attr),
        postal_code_attr: overlay(&d.postal_code_attr, c.postal_code_attr.clone(), row.postal_code_attr),
        manager_attr: overlay(&d.manager_attr, c.manager_attr.clone(), row.manager_attr),
        memberof_attr: overlay(&d.memberof_attr, c.memberof_attr.clone(), row.memberof_attr),
        hosts_base_dn: overlay(&d.hosts_base_dn, c.hosts_base_dn.clone(), row.hosts_base_dn),
        host_object_class: overlay(&d.host_object_class, c.host_object_class.clone(), row.host_object_class),
        host_fqdn_attr: overlay(&d.host_fqdn_attr, c.host_fqdn_attr.clone(), row.host_fqdn_attr),
        host_macaddress_attr: overlay(&d.host_macaddress_attr, c.host_macaddress_attr.clone(), row.host_macaddress_attr),
        host_description_attr: overlay(&d.host_description_attr, c.host_description_attr.clone(), row.host_description_attr),
        host_memberof_attr: overlay(&d.host_memberof_attr, c.host_memberof_attr.clone(), row.host_memberof_attr),
        web_url: overlay(&d.web_url, c.web_url.clone(), row.web_url),
        cache_sync_interval: overlay(&d.cache_sync_interval, c.cache_sync_interval, std::time::Duration::from_secs(row.cache_sync_interval_secs.max(0) as u64)),
    })
}

/// Creates or updates the singleton LDAP settings row. As with
/// [`save_controller`], an absent/empty password leaves the stored
/// password untouched.
pub async fn save_ldap(
    conn: &DatabaseConnection,
    key: &[u8; 32],
    mut active: ldap_settings::ActiveModel,
    plain_bind_password: Option<&str>,
) -> Result<ldap_settings::Model> {
    active.id = Set(1);
    if let Some(plain) = plain_bind_password {
        if !plain.is_empty() {
            active.bind_password_encrypted = Set(encrypt(key, plain).context("encrypting ldap bind password")?);
        }
    }
    let now = Utc::now();
    active.updated_at = Set(now);
    if active.created_at.is_not_set() {
        active.created_at = Set(now);
    }

    let exists = ldap_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("saving ldap settings")?
        .is_some();
    if exists {
        active.update(conn).await.context("saving ldap settings")
    } else {
        active.insert(conn).await.context("saving ldap settings")
    }
}

/// Splits a stored `scopes` column ("openid, profile email") into the
/// list `openidconnect`/`OidcConfig::scopes` expects. Commas and/or
/// whitespace both separate scopes, so either a comma-joined or
/// space-joined form entry round-trips.
fn parse_scopes(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Returns the full OAuth/OIDC connection settings, with `cfg.oidc.*`
/// overlaid on top field-by-field (see [`overlay`]) -- so a value set in
/// config.yaml wins over the Settings UI, live on every read. Unlike
/// LDAP/Technitium, changing any of this still needs a restart to take
/// effect: `web::Authenticator` bakes in a provider-discovery client at
/// startup, and the `/login`/`/auth/callback` routes are only registered
/// if one was built. `groups_claim`/`admin_group` are the exception --
/// read fresh on every login by `web::oidc::callback`, since they're
/// plain strings never baked into the discovery client.
pub async fn load_oidc(conn: &DatabaseConnection, key: &[u8; 32], cfg: &Config) -> Result<OidcConfig> {
    let row = oidc_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("loading oidc settings")?;
    let default_cfg = Config::default();
    let d = &default_cfg.oidc;
    let c = &cfg.oidc;

    let client_secret_encrypted = row.as_ref().map(|r| r.client_secret_encrypted.clone()).unwrap_or_default();
    let client_secret = if !c.client_secret.is_empty() {
        c.client_secret.clone()
    } else {
        decrypt(key, &client_secret_encrypted).context("decrypting oidc client secret")?
    };

    let (db_issuer_url, db_client_id, db_redirect_url, db_scopes, db_groups_claim, db_admin_group) = match row {
        Some(r) => (r.issuer_url, r.client_id, r.redirect_url, r.scopes, r.groups_claim, r.admin_group),
        None => Default::default(),
    };

    Ok(OidcConfig {
        issuer_url: overlay(&d.issuer_url, c.issuer_url.clone(), db_issuer_url),
        client_id: overlay(&d.client_id, c.client_id.clone(), db_client_id),
        client_secret,
        redirect_url: overlay(&d.redirect_url, c.redirect_url.clone(), db_redirect_url),
        scopes: overlay(&d.scopes, c.scopes.clone(), parse_scopes(&db_scopes)),
        groups_claim: overlay(&d.groups_claim, c.groups_claim.clone(), db_groups_claim),
        admin_group: overlay(&d.admin_group, c.admin_group.clone(), db_admin_group),
    })
}

/// Creates or updates the singleton OAuth/OIDC settings row. As with
/// [`save_controller`], an absent/empty `plain_client_secret` leaves the
/// stored secret untouched.
pub async fn save_oidc(
    conn: &DatabaseConnection,
    key: &[u8; 32],
    issuer_url: &str,
    client_id: &str,
    plain_client_secret: Option<&str>,
    redirect_url: &str,
    scopes: &[String],
    groups_claim: &str,
    admin_group: &str,
) -> Result<oidc_settings::Model> {
    let now = Utc::now();
    let existing = oidc_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("saving oidc settings")?;
    let client_secret_encrypted = match plain_client_secret {
        Some(plain) if !plain.is_empty() => encrypt(key, plain).context("encrypting oidc client secret")?,
        _ => existing.as_ref().map(|r| r.client_secret_encrypted.clone()).unwrap_or_default(),
    };
    let scopes = scopes.join(", ");

    if existing.is_some() {
        let active = oidc_settings::ActiveModel {
            id: Set(1),
            issuer_url: Set(issuer_url.to_string()),
            client_id: Set(client_id.to_string()),
            client_secret_encrypted: Set(client_secret_encrypted),
            redirect_url: Set(redirect_url.to_string()),
            scopes: Set(scopes),
            groups_claim: Set(groups_claim.to_string()),
            admin_group: Set(admin_group.to_string()),
            updated_at: Set(now),
            ..Default::default()
        };
        active.update(conn).await.context("saving oidc settings")
    } else {
        let active = oidc_settings::ActiveModel {
            id: Set(1),
            issuer_url: Set(issuer_url.to_string()),
            client_id: Set(client_id.to_string()),
            client_secret_encrypted: Set(client_secret_encrypted),
            redirect_url: Set(redirect_url.to_string()),
            scopes: Set(scopes),
            groups_claim: Set(groups_claim.to_string()),
            admin_group: Set(admin_group.to_string()),
            created_at: Set(now),
            updated_at: Set(now),
        };
        active.insert(conn).await.context("saving oidc settings")
    }
}

/// Same merge as [`load_technitium`], but for display: returns the row
/// with overlay applied to its plain (non-secret) fields even when nothing
/// is configured yet, instead of erroring -- used by the Settings UI to
/// render the form (and the override banner) regardless of connection
/// state. The encrypted password column is passed through unmodified; the
/// page never shows it.
pub async fn technitium_display(conn: &DatabaseConnection, cfg: &Config) -> Result<technitium_settings::Model> {
    let row = technitium_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("loading technitium settings")?
        .unwrap_or_default();
    let d = &Config::default().technitium;
    Ok(technitium_settings::Model {
        base_url: overlay(&d.base_url, cfg.technitium.base_url.clone(), row.base_url),
        username: overlay(&d.username, cfg.technitium.username.clone(), row.username),
        ttl: overlay(&d.ttl, cfg.technitium.ttl, row.ttl),
        create_ptr: overlay(&d.create_ptr, cfg.technitium.create_ptr, row.create_ptr),
        verify_dns_server: overlay(&d.verify_dns_server, cfg.technitium.verify_dns_server.clone(), row.verify_dns_server),
        ..row
    })
}

/// The Technitium settings-page field labels currently overridden by
/// config.yaml/env (see [`load_technitium`]), for that page's override
/// banner.
pub fn technitium_overrides(cfg: &Config) -> Vec<&'static str> {
    let d = &Config::default().technitium;
    let c = &cfg.technitium;
    let mut out = Vec::new();
    if c.base_url != d.base_url {
        out.push("Base URL");
    }
    if c.username != d.username {
        out.push("Username");
    }
    if !c.password.is_empty() {
        out.push("Password");
    }
    if c.ttl != d.ttl {
        out.push("Default record TTL");
    }
    if c.create_ptr != d.create_ptr {
        out.push("Create PTR records");
    }
    if c.verify_dns_server != d.verify_dns_server {
        out.push("Verification DNS server");
    }
    out
}

/// The General settings-page field labels currently overridden by
/// config.yaml/env (see [`load_app`]), for that page's override banner.
pub fn app_overrides(cfg: &Config) -> Vec<&'static str> {
    let d = Config::default();
    let mut out = Vec::new();
    if cfg.dns.fallback_pattern != d.dns.fallback_pattern {
        out.push("Fallback hostname pattern");
    }
    if cfg.dns.remove_after_absence_days != d.dns.remove_after_absence_days {
        out.push("Remove DNS record after absence");
    }
    if cfg.unifi.poll_interval != d.unifi.poll_interval {
        out.push("Poll interval");
    }
    out
}

/// The OAuth/OIDC settings-page field labels currently overridden by
/// config.yaml/env (see [`load_oidc`]), for that page's override banner.
pub fn oidc_overrides(cfg: &Config) -> Vec<&'static str> {
    let d = &Config::default().oidc;
    let c = &cfg.oidc;
    let mut out = Vec::new();
    if c.issuer_url != d.issuer_url {
        out.push("Issuer URL");
    }
    if c.client_id != d.client_id {
        out.push("Client ID");
    }
    if !c.client_secret.is_empty() {
        out.push("Client secret");
    }
    if c.redirect_url != d.redirect_url {
        out.push("Redirect URL");
    }
    if c.scopes != d.scopes {
        out.push("Scopes");
    }
    if c.groups_claim != d.groups_claim {
        out.push("Groups claim");
    }
    if c.admin_group != d.admin_group {
        out.push("Admin group");
    }
    out
}

/// The UniFi Controllers settings-page field labels currently overridden
/// by config.yaml/env for the `"default"` controller (see
/// [`load_controllers`]) -- the only controller config.yaml can describe.
pub fn controller_overrides(cfg: &Config) -> Vec<&'static str> {
    let d = &Config::default().unifi;
    let c = &cfg.unifi;
    let mut out = Vec::new();
    if c.base_url != d.base_url {
        out.push("Base URL");
    }
    if c.username != d.username {
        out.push("Username");
    }
    if !c.password.is_empty() {
        out.push("Password");
    }
    if c.site != d.site {
        out.push("Site");
    }
    if c.insecure_skip_verify != d.insecure_skip_verify {
        out.push("Skip TLS verification");
    }
    if c.sync_devices != d.sync_devices {
        out.push("Sync UniFi devices");
    }
    out
}

/// Same merge as [`load_ldap`], but for display: returns the row with
/// overlay applied to its plain (non-secret) fields even when nothing is
/// configured yet, instead of returning library defaults silently -- used
/// by the Settings UI to render the LDAP/FreeIPA form. The encrypted bind
/// password column is passed through unmodified; the page never shows it.
pub async fn ldap_display(conn: &DatabaseConnection, cfg: &Config) -> Result<ldap_settings::Model> {
    let row = ldap_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("loading ldap settings")?
        .unwrap_or_default();
    let d = &Config::default().ldap;
    let c = &cfg.ldap;
    Ok(ldap_settings::Model {
        url: overlay(&d.url, c.url.clone(), row.url),
        bind_dn: overlay(&d.bind_dn, c.bind_dn.clone(), row.bind_dn),
        base_dn: overlay(&d.base_dn, c.base_dn.clone(), row.base_dn),
        start_tls: overlay(&d.start_tls, c.start_tls, row.start_tls),
        insecure_skip_verify: overlay(&d.insecure_skip_verify, c.insecure_skip_verify, row.insecure_skip_verify),
        user_filter: overlay(&d.user_filter, c.user_filter.clone(), row.user_filter),
        username_attr: overlay(&d.username_attr, c.username_attr.clone(), row.username_attr),
        display_name_attr: overlay(&d.display_name_attr, c.display_name_attr.clone(), row.display_name_attr),
        mail_attr: overlay(&d.mail_attr, c.mail_attr.clone(), row.mail_attr),
        timeout_secs: overlay(&(d.timeout.as_secs() as i64), c.timeout.as_secs() as i64, row.timeout_secs),
        phone_attr: overlay(&d.phone_attr, c.phone_attr.clone(), row.phone_attr),
        mobile_attr: overlay(&d.mobile_attr, c.mobile_attr.clone(), row.mobile_attr),
        title_attr: overlay(&d.title_attr, c.title_attr.clone(), row.title_attr),
        department_attr: overlay(&d.department_attr, c.department_attr.clone(), row.department_attr),
        street_attr: overlay(&d.street_attr, c.street_attr.clone(), row.street_attr),
        city_attr: overlay(&d.city_attr, c.city_attr.clone(), row.city_attr),
        state_attr: overlay(&d.state_attr, c.state_attr.clone(), row.state_attr),
        postal_code_attr: overlay(&d.postal_code_attr, c.postal_code_attr.clone(), row.postal_code_attr),
        manager_attr: overlay(&d.manager_attr, c.manager_attr.clone(), row.manager_attr),
        memberof_attr: overlay(&d.memberof_attr, c.memberof_attr.clone(), row.memberof_attr),
        hosts_base_dn: overlay(&d.hosts_base_dn, c.hosts_base_dn.clone(), row.hosts_base_dn),
        host_object_class: overlay(&d.host_object_class, c.host_object_class.clone(), row.host_object_class),
        host_fqdn_attr: overlay(&d.host_fqdn_attr, c.host_fqdn_attr.clone(), row.host_fqdn_attr),
        host_macaddress_attr: overlay(&d.host_macaddress_attr, c.host_macaddress_attr.clone(), row.host_macaddress_attr),
        host_description_attr: overlay(&d.host_description_attr, c.host_description_attr.clone(), row.host_description_attr),
        host_memberof_attr: overlay(&d.host_memberof_attr, c.host_memberof_attr.clone(), row.host_memberof_attr),
        web_url: overlay(&d.web_url, c.web_url.clone(), row.web_url),
        cache_sync_interval_secs: overlay(&(d.cache_sync_interval.as_secs() as i64), c.cache_sync_interval.as_secs() as i64, row.cache_sync_interval_secs),
        ..row
    })
}

/// The LDAP/FreeIPA settings-page section labels (see
/// `settings_ldap.html`) currently overridden by config.yaml/env, one
/// entry per section rather than per field since the page covers ~30
/// fields grouped into sections.
pub fn ldap_overrides(cfg: &Config) -> Vec<&'static str> {
    let d = &Config::default().ldap;
    let c = &cfg.ldap;
    let mut out = Vec::new();
    if c.url != d.url
        || c.bind_dn != d.bind_dn
        || !c.bind_password.is_empty()
        || c.base_dn != d.base_dn
        || c.start_tls != d.start_tls
        || c.insecure_skip_verify != d.insecure_skip_verify
        || c.timeout != d.timeout
    {
        out.push("Connection");
    }
    if c.user_filter != d.user_filter
        || c.username_attr != d.username_attr
        || c.display_name_attr != d.display_name_attr
        || c.mail_attr != d.mail_attr
        || c.phone_attr != d.phone_attr
        || c.mobile_attr != d.mobile_attr
        || c.title_attr != d.title_attr
        || c.department_attr != d.department_attr
        || c.street_attr != d.street_attr
        || c.city_attr != d.city_attr
        || c.state_attr != d.state_attr
        || c.postal_code_attr != d.postal_code_attr
        || c.manager_attr != d.manager_attr
        || c.memberof_attr != d.memberof_attr
    {
        out.push("User attributes");
    }
    if c.hosts_base_dn != d.hosts_base_dn
        || c.host_object_class != d.host_object_class
        || c.host_fqdn_attr != d.host_fqdn_attr
        || c.host_macaddress_attr != d.host_macaddress_attr
        || c.host_description_attr != d.host_description_attr
        || c.host_memberof_attr != d.host_memberof_attr
    {
        out.push("Host linking");
    }
    if c.web_url != d.web_url || c.cache_sync_interval != d.cache_sync_interval {
        out.push("FreeIPA links/sync");
    }
    out
}

/// Same merge as [`load_oidc`], but for display: returns the row with
/// overlay applied to its plain (non-secret) fields -- used by the
/// Settings UI to render the OAuth/OIDC form (and the override banner).
/// The encrypted client secret column is passed through unmodified; the
/// page never shows it.
pub async fn oidc_display(conn: &DatabaseConnection, cfg: &Config) -> Result<oidc_settings::Model> {
    let row = oidc_settings::Entity::find_by_id(1i32)
        .one(conn)
        .await
        .context("loading oidc settings")?
        .unwrap_or_default();
    let d = &Config::default().oidc;
    let c = &cfg.oidc;
    Ok(oidc_settings::Model {
        issuer_url: overlay(&d.issuer_url, c.issuer_url.clone(), row.issuer_url),
        client_id: overlay(&d.client_id, c.client_id.clone(), row.client_id),
        redirect_url: overlay(&d.redirect_url, c.redirect_url.clone(), row.redirect_url),
        scopes: overlay(&d.scopes, c.scopes.clone(), parse_scopes(&row.scopes)).join(", "),
        groups_claim: overlay(&d.groups_claim, c.groups_claim.clone(), row.groups_claim),
        admin_group: overlay(&d.admin_group, c.admin_group.clone(), row.admin_group),
        ..row
    })
}

/// Same merge as [`load_controllers`], but for display: every controller
/// row, with `cfg.unifi.*` overlaid onto the `"default"` row's plain
/// (non-secret) fields -- used by the Settings UI to render the
/// controllers list regardless of connection state. Sorted by name, like
/// the page's previous direct query.
pub async fn controllers_display(conn: &DatabaseConnection, cfg: &Config) -> Result<Vec<unifi_controller::Model>> {
    let mut rows = unifi_controller::Entity::find()
        .all(conn)
        .await
        .context("loading unifi controllers")?;
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    let d = &Config::default().unifi;
    Ok(rows
        .into_iter()
        .map(|row| {
            if row.name != "default" {
                return row;
            }
            unifi_controller::Model {
                base_url: overlay(&d.base_url, cfg.unifi.base_url.clone(), row.base_url),
                username: overlay(&d.username, cfg.unifi.username.clone(), row.username),
                site: overlay(&d.site, cfg.unifi.site.clone(), row.site),
                insecure_skip_verify: overlay(&d.insecure_skip_verify, cfg.unifi.insecure_skip_verify, row.insecure_skip_verify),
                sync_devices: overlay(&d.sync_devices, cfg.unifi.sync_devices, row.sync_devices),
                ..row
            }
        })
        .collect())
}

/// Returns every discovered UniFi network across all controllers.
pub async fn load_networks(conn: &DatabaseConnection) -> Result<Vec<unifi_network::Model>> {
    unifi_network::Entity::find()
        .all(conn)
        .await
        .context("loading unifi networks")
}

/// Merges a freshly-fetched network list from a controller into the
/// UnifiNetwork table, keyed by (controller_id, UniFi network id). Existing
/// rows keep their user-assigned zone; only the descriptive fields are
/// refreshed.
pub async fn upsert_networks(
    conn: &DatabaseConnection,
    controller_id: i32,
    fetched: &[unifi::Network],
) -> Result<()> {
    for n in fetched {
        let existing = unifi_network::Entity::find()
            .filter(unifi_network::Column::ControllerId.eq(controller_id))
            .filter(unifi_network::Column::UnifiNetworkId.eq(n.id.clone()))
            .one(conn)
            .await
            .with_context(|| format!("looking up network {:?}", n.name))?;

        match existing {
            None => {
                let now = Utc::now();
                let row = unifi_network::ActiveModel {
                    controller_id: Set(controller_id),
                    unifi_network_id: Set(n.id.clone()),
                    manual: Set(false),
                    name: Set(n.name.clone()),
                    vlan: Set(n.vlan),
                    ip_subnet: Set(n.ip_subnet.clone()),
                    dhcp_lease_time_seconds: Set(n.dhcp_lease_time_seconds),
                    zone: Set(String::new()),
                    created_at: Set(now),
                    updated_at: Set(now),
                    ..Default::default()
                };
                row.insert(conn)
                    .await
                    .with_context(|| format!("creating network {:?}", n.name))?;
            }
            Some(existing) => {
                if existing.name == n.name
                    && existing.vlan == n.vlan
                    && existing.ip_subnet == n.ip_subnet
                    && existing.dhcp_lease_time_seconds == n.dhcp_lease_time_seconds
                {
                    continue;
                }
                let mut active: unifi_network::ActiveModel = existing.into();
                active.name = Set(n.name.clone());
                active.vlan = Set(n.vlan);
                active.ip_subnet = Set(n.ip_subnet.clone());
                active.dhcp_lease_time_seconds = Set(n.dhcp_lease_time_seconds);
                active.updated_at = Set(Utc::now());
                active
                    .update(conn)
                    .await
                    .with_context(|| format!("updating network {:?}", n.name))?;
            }
        }
    }
    Ok(())
}

/// Performs the one-time migration of config.yaml's unifi/technitium/dns
/// sections into the DB-backed settings tables, on first startup only: each
/// table is only seeded when it's still empty, so once a
/// controller/connection/app-settings row exists (whether from a prior seed
/// or created via the webapp), config.yaml has no further effect.
pub async fn seed_from_config(
    conn: &DatabaseConnection,
    key: &[u8; 32],
    cfg: &Config,
) -> Result<()> {
    let controller_count = unifi_controller::Entity::find()
        .count(conn)
        .await
        .context("counting unifi controllers")?;
    if controller_count == 0 && !cfg.unifi.base_url.is_empty() {
        let now = Utc::now();
        let active = unifi_controller::ActiveModel {
            name: Set("default".into()),
            base_url: Set(cfg.unifi.base_url.clone()),
            username: Set(cfg.unifi.username.clone()),
            site: Set(cfg.unifi.site.clone()),
            insecure_skip_verify: Set(cfg.unifi.insecure_skip_verify),
            sync_devices: Set(cfg.unifi.sync_devices),
            default_zone: Set(cfg.technitium.zone.clone()),
            enabled: Set(true),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        };
        save_controller(conn, key, active, Some(&cfg.unifi.password))
            .await
            .context("seeding unifi controller from config")?;
    }

    let technitium_count = technitium_settings::Entity::find()
        .count(conn)
        .await
        .context("counting technitium settings")?;
    if technitium_count == 0 && !cfg.technitium.base_url.is_empty() {
        let now = Utc::now();
        let active = technitium_settings::ActiveModel {
            base_url: Set(cfg.technitium.base_url.clone()),
            username: Set(cfg.technitium.username.clone()),
            ttl: Set(cfg.technitium.ttl),
            create_ptr: Set(cfg.technitium.create_ptr),
            verify_dns_server: Set(cfg.technitium.verify_dns_server.clone()),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        };
        save_technitium(conn, key, active, Some(&cfg.technitium.password))
            .await
            .context("seeding technitium settings from config")?;
    }

    let app_count = app_settings::Entity::find()
        .count(conn)
        .await
        .context("counting app settings")?;
    if app_count == 0 {
        let now = Utc::now();
        let active = app_settings::ActiveModel {
            id: Set(1),
            default_zone: Set(cfg.technitium.zone.clone()),
            fallback_pattern: Set(cfg.dns.fallback_pattern.clone()),
            remove_after_absence_days: Set(cfg.dns.remove_after_absence_days),
            poll_interval_secs: Set(cfg.unifi.poll_interval.as_secs() as i64),
            created_at: Set(now),
            updated_at: Set(now),
        };
        active
            .insert(conn)
            .await
            .context("seeding app settings from config")?;
    }

    let ldap_count = ldap_settings::Entity::find()
        .count(conn)
        .await
        .context("counting ldap settings")?;
    if ldap_count == 0 && cfg.ldap.enabled() {
        let now = Utc::now();
        let active = ldap_settings::ActiveModel {
            url: Set(cfg.ldap.url.clone()),
            bind_dn: Set(cfg.ldap.bind_dn.clone()),
            base_dn: Set(cfg.ldap.base_dn.clone()),
            start_tls: Set(cfg.ldap.start_tls),
            insecure_skip_verify: Set(cfg.ldap.insecure_skip_verify),
            user_filter: Set(cfg.ldap.user_filter.clone()),
            username_attr: Set(cfg.ldap.username_attr.clone()),
            display_name_attr: Set(cfg.ldap.display_name_attr.clone()),
            mail_attr: Set(cfg.ldap.mail_attr.clone()),
            timeout_secs: Set(cfg.ldap.timeout.as_secs() as i64),
            phone_attr: Set(cfg.ldap.phone_attr.clone()),
            mobile_attr: Set(cfg.ldap.mobile_attr.clone()),
            title_attr: Set(cfg.ldap.title_attr.clone()),
            department_attr: Set(cfg.ldap.department_attr.clone()),
            street_attr: Set(cfg.ldap.street_attr.clone()),
            city_attr: Set(cfg.ldap.city_attr.clone()),
            state_attr: Set(cfg.ldap.state_attr.clone()),
            postal_code_attr: Set(cfg.ldap.postal_code_attr.clone()),
            manager_attr: Set(cfg.ldap.manager_attr.clone()),
            memberof_attr: Set(cfg.ldap.memberof_attr.clone()),
            hosts_base_dn: Set(cfg.ldap.hosts_base_dn.clone()),
            host_object_class: Set(cfg.ldap.host_object_class.clone()),
            host_fqdn_attr: Set(cfg.ldap.host_fqdn_attr.clone()),
            host_macaddress_attr: Set(cfg.ldap.host_macaddress_attr.clone()),
            host_description_attr: Set(cfg.ldap.host_description_attr.clone()),
            host_memberof_attr: Set(cfg.ldap.host_memberof_attr.clone()),
            web_url: Set(cfg.ldap.web_url.clone()),
            cache_sync_interval_secs: Set(cfg.ldap.cache_sync_interval.as_secs() as i64),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        };
        save_ldap(conn, key, active, Some(&cfg.ldap.bind_password))
            .await
            .context("seeding ldap settings from config")?;
    }

    let oidc_count = oidc_settings::Entity::find()
        .count(conn)
        .await
        .context("counting oidc settings")?;
    if oidc_count == 0 {
        save_oidc(
            conn,
            key,
            &cfg.oidc.issuer_url,
            &cfg.oidc.client_id,
            Some(&cfg.oidc.client_secret),
            &cfg.oidc.redirect_url,
            &cfg.oidc.scopes,
            &cfg.oidc.groups_claim,
            &cfg.oidc.admin_group,
        )
        .await
        .context("seeding oidc settings from config")?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_prefers_config_when_it_differs_from_default() {
        assert_eq!(overlay(&0, 5, 10), 5);
        assert_eq!(overlay(&false, true, false), true);
        assert_eq!(overlay(&String::new(), "set".to_string(), "db".to_string()), "set");
    }

    #[test]
    fn overlay_prefers_db_when_config_matches_default() {
        assert_eq!(overlay(&0, 0, 10), 10);
        assert_eq!(overlay(&false, false, true), true);
        assert_eq!(overlay(&String::new(), String::new(), "db".to_string()), "db");
    }

    #[test]
    fn technitium_overrides_lists_changed_fields() {
        let mut cfg = Config::default();
        assert!(technitium_overrides(&cfg).is_empty());
        cfg.technitium.base_url = "http://technitium:5380".into();
        cfg.technitium.password = "secret".into();
        let overrides = technitium_overrides(&cfg);
        assert_eq!(overrides, vec!["Base URL", "Password"]);
    }

    #[test]
    fn app_overrides_lists_changed_fields() {
        let mut cfg = Config::default();
        assert!(app_overrides(&cfg).is_empty());
        cfg.dns.remove_after_absence_days = 30;
        assert_eq!(app_overrides(&cfg), vec!["Remove DNS record after absence"]);
    }

    #[test]
    fn oidc_overrides_lists_changed_fields() {
        let mut cfg = Config::default();
        assert!(oidc_overrides(&cfg).is_empty());
        cfg.oidc.admin_group = "netreg-admins".into();
        cfg.oidc.client_secret = "shh".into();
        assert_eq!(oidc_overrides(&cfg), vec!["Client secret", "Admin group"]);
    }

    #[test]
    fn parse_scopes_splits_on_commas_and_whitespace() {
        assert_eq!(parse_scopes("openid, profile, email"), vec!["openid", "profile", "email"]);
        assert_eq!(parse_scopes("openid profile email"), vec!["openid", "profile", "email"]);
        assert_eq!(parse_scopes(" openid ,, profile  "), vec!["openid", "profile"]);
        assert!(parse_scopes("").is_empty());
    }

    #[test]
    fn controller_overrides_lists_changed_fields() {
        let mut cfg = Config::default();
        assert!(controller_overrides(&cfg).is_empty());
        cfg.unifi.site = "home".into();
        assert_eq!(controller_overrides(&cfg), vec!["Site"]);
    }

    #[test]
    fn ldap_overrides_groups_by_section() {
        let mut cfg = Config::default();
        assert!(ldap_overrides(&cfg).is_empty());
        cfg.ldap.url = "ldaps://ipa.example.com".into();
        cfg.ldap.hosts_base_dn = "cn=computers,cn=accounts,dc=example,dc=com".into();
        let overrides = ldap_overrides(&cfg);
        assert_eq!(overrides, vec!["Connection", "Host linking"]);
    }
}
