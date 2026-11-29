//! Issues and verifies the bearer tokens that authenticate callers of
//! /api/v1/.... Only a SHA-256 hash of each raw key is ever stored; the raw
//! key is returned once, at creation, and can't be recovered afterwards.

use anyhow::{Context, Result};
use chrono::Utc;
use rand::RngCore;
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, QueryOrder};
use sha2::{Digest, Sha256};

use crate::db::api_key::{self, ApiKeyScope};

/// The amount of entropy in a generated key, before hex encoding (32 bytes
/// = 256 bits).
const RAW_KEY_BYTES: usize = 32;
/// How much of the raw key is kept in cleartext for display.
const KEY_PREFIX_LEN: usize = 8;

/// Creates a new API key named `name`, attributed to `created_by` (the
/// current user's display name/email), with the given scope, and returns
/// the raw key alongside the stored record. The raw key is never stored and
/// this is the only chance to see it.
pub async fn generate(
    conn: &DatabaseConnection,
    name: &str,
    created_by: &str,
    scope: ApiKeyScope,
) -> Result<(String, api_key::Model)> {
    let mut buf = vec![0u8; RAW_KEY_BYTES];
    rand::thread_rng().fill_bytes(&mut buf);
    let raw_key = format!("nrk_{}", hex::encode(buf));

    let active = api_key::ActiveModel {
        name: Set(name.to_string()),
        key_prefix: Set(raw_key[..KEY_PREFIX_LEN].to_string()),
        key_hash: Set(hash(&raw_key)),
        scope: Set(scope),
        created_by: Set(created_by.to_string()),
        created_at: Set(Utc::now()),
        ..Default::default()
    };
    let rec = active.insert(conn).await.context("saving key")?;
    Ok((raw_key, rec))
}

/// Looks up `raw` by its hash and, if found, records last_used_at.
pub async fn verify(conn: &DatabaseConnection, raw: &str) -> Result<Option<api_key::Model>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let Some(rec) = api_key::Entity::find()
        .filter(api_key::Column::KeyHash.eq(hash(raw)))
        .one(conn)
        .await?
    else {
        return Ok(None);
    };

    let now = Utc::now();
    let mut active: api_key::ActiveModel = rec.clone().into();
    active.last_used_at = Set(Some(now));
    let updated = active.update(conn).await?;
    Ok(Some(updated))
}

/// Permanently deletes an API key by ID.
pub async fn revoke(conn: &DatabaseConnection, id: i32) -> Result<()> {
    api_key::Entity::delete_by_id(id).exec(conn).await?;
    Ok(())
}

/// Returns every API key, most recently created first. The raw key is never
/// available, only the stored metadata.
pub async fn list(conn: &DatabaseConnection) -> Result<Vec<api_key::Model>> {
    Ok(api_key::Entity::find()
        .order_by_desc(api_key::Column::CreatedAt)
        .all(conn)
        .await?)
}

fn hash(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}
