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

use crate::config::{Config, TechnitiumConfig, UnifiConfig};
use crate::db::{app_settings, technitium_settings, unifi_controller, unifi_network};
use crate::unifi;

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
    pub id: u32,
    pub name: String,
    pub config: UnifiConfig,
    pub default_zone: String,
}

/// Returns every enabled UniFi controller with its password decrypted.
pub async fn load_controllers(
    conn: &DatabaseConnection,
    key: &[u8; 32],
) -> Result<Vec<ControllerRuntime>> {
    let rows = unifi_controller::Entity::find()
        .filter(unifi_controller::Column::Enabled.eq(true))
        .all(conn)
        .await
        .context("loading unifi controllers")?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let password = decrypt(key, &row.password_encrypted)
            .with_context(|| format!("decrypting password for controller {:?}", row.name))?;
        out.push(ControllerRuntime {
            id: row.id,
            name: row.name,
            config: UnifiConfig {
                base_url: row.base_url,
                username: row.username,
                password,
                site: row.site,
                insecure_skip_verify: row.insecure_skip_verify,
                poll_interval: Default::default(),
            },
            default_zone: row.default_zone,
        });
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
/// decrypted.
pub async fn load_technitium(
    conn: &DatabaseConnection,
    key: &[u8; 32],
) -> Result<TechnitiumConfig> {
    let row = technitium_settings::Entity::find_by_id(1u32)
        .one(conn)
        .await
        .context("loading technitium settings")?
        .ok_or_else(|| {
            anyhow!("technitium connection is not configured -- set it up under Settings")
        })?;
    let password =
        decrypt(key, &row.password_encrypted).context("decrypting technitium password")?;
    Ok(TechnitiumConfig {
        base_url: row.base_url,
        username: row.username,
        password,
        zone: String::new(),
        ttl: row.ttl,
        create_ptr: row.create_ptr,
        verify_dns_server: row.verify_dns_server,
    })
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

    let exists = technitium_settings::Entity::find_by_id(1u32)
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
/// created it from config.yaml on first startup; this is a safety net).
pub async fn load_app(conn: &DatabaseConnection) -> Result<app_settings::Model> {
    if let Some(row) = app_settings::Entity::find_by_id(1u32)
        .one(conn)
        .await
        .context("loading app settings")?
    {
        return Ok(row);
    }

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
    active
        .insert(conn)
        .await
        .context("creating default app settings")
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

    let exists = app_settings::Entity::find_by_id(1u32)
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
    controller_id: u32,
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

    Ok(())
}
