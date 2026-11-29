//! Owns the sea-orm connection and schema for the registry database. It
//! supports SQLite (default) and Postgres behind the same entities, selected
//! via config::DatabaseConfig::driver.

pub mod api_key;
pub mod app_settings;
pub mod device;
pub mod device_alias;
pub mod identity;
pub mod identity_member;
pub mod ipa_host;
pub mod ipa_user;
pub mod ldap_settings;
pub mod migrator;
pub mod oidc_session;
pub mod oidc_settings;
pub mod sync_event;
pub mod technitium_settings;
pub mod unifi_controller;
pub mod unifi_network;

pub use api_key::{ApiKeyScope, Model as ApiKey};
pub use app_settings::Model as AppSettings;
pub use device::{AddressMode, Model as Device};
pub use identity::Model as Identity;
pub use ipa_host::Model as IpaHost;
pub use ipa_user::Model as IpaUser;
pub use sync_event::{Model as SyncEvent, SyncEventAction};
pub use unifi_network::Model as UnifiNetwork;

/// Identifies sync-engine-driven events, as opposed to a specific logged-in
/// user's display name/email.
pub const SYSTEM_ACTOR: &str = "system";

/// The sentinel "unset" timestamp, equal to Go's zero time.Time
/// (0001-01-01T00:00:00Z): used for Device/Identity fields (e.g. first_seen)
/// that haven't been set yet. Not chrono's MIN_UTC, which postgres can't
/// store (its timestamptz range starts at 4713 BC).
pub fn zero_time() -> sea_orm::prelude::DateTimeUtc {
    chrono::DateTime::from_timestamp(-62_135_596_800, 0).expect("0001-01-01 is in range")
}

/// Reports whether `t` is the [`zero_time`] sentinel. `<=` also matches the
/// MIN_UTC sentinel older sqlite rows were written with.
pub fn is_zero_time(t: sea_orm::prelude::DateTimeUtc) -> bool {
    t <= zero_time()
}

use anyhow::{Context, Result};
use sea_orm::{ConnectOptions, Database, DatabaseConnection, SqlxSqliteConnector};
use sea_orm_migration::MigratorTrait;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteJournalMode, SqliteSynchronous};
use std::str::FromStr;
use std::time::Duration;

use crate::config::DatabaseConfig;

/// Connects to the configured database and runs schema migrations.
pub async fn open(cfg: &DatabaseConfig) -> Result<DatabaseConnection> {
    let conn = match cfg.driver.as_str() {
        "sqlite" => open_sqlite(&cfg.dsn).await?,
        "postgres" => {
            let mut opt = ConnectOptions::new(cfg.dsn.clone());
            opt.connect_timeout(Duration::from_secs(10))
                .sqlx_logging(false);
            Database::connect(opt).await.context("opening database")?
        }
        other => anyhow::bail!("unsupported database driver {other:?}"),
    };

    migrate(&conn).await?;
    Ok(conn)
}

/// Opens a SQLite pool with WAL journaling on every pooled connection: WAL
/// lets page loads read while the sync loop's write transaction is open
/// instead of waiting for it; busy_timeout makes concurrent writers wait for
/// the lock rather than fail; synchronous=NORMAL is the recommended, still
/// crash-safe, setting under WAL.
async fn open_sqlite(dsn: &str) -> Result<DatabaseConnection> {
    let opts = if dsn.starts_with("sqlite:") || dsn.starts_with("file:") {
        SqliteConnectOptions::from_str(dsn).context("parsing sqlite dsn")?
    } else {
        SqliteConnectOptions::new().filename(dsn)
    }
    .create_if_missing(true)
    .journal_mode(SqliteJournalMode::Wal)
    .synchronous(SqliteSynchronous::Normal)
    .busy_timeout(Duration::from_millis(5000));

    let pool = SqlitePoolOptions::new()
        .connect_with(opts)
        .await
        .context("opening database")?;
    Ok(SqlxSqliteConnector::from_sqlx_sqlite_pool(pool))
}

/// Applies schema migrations.
pub async fn migrate(conn: &DatabaseConnection) -> Result<()> {
    migrator::Migrator::up(conn, None)
        .await
        .context("running migrations")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn open_sqlite_file_uses_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netreg.db");
        let conn = open(&DatabaseConfig {
            driver: "sqlite".into(),
            dsn: path.to_string_lossy().to_string(),
        })
        .await
        .unwrap();

        use sea_orm::{ConnectionTrait, Statement};
        let mode: String = conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                "PRAGMA journal_mode",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap();
        let timeout: i32 = conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                "PRAGMA busy_timeout",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index(0)
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        assert_eq!(timeout, 5000);
    }

    #[tokio::test]
    async fn migrate_creates_tables() {
        use sea_orm::{EntityTrait, PaginatorTrait};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netreg.db");
        let conn = open(&DatabaseConfig {
            driver: "sqlite".into(),
            dsn: path.to_string_lossy().to_string(),
        })
        .await
        .unwrap();

        assert_eq!(device::Entity::find().count(&conn).await.unwrap(), 0);
        assert_eq!(unifi_controller::Entity::find().count(&conn).await.unwrap(), 0);
        assert_eq!(identity::Entity::find().count(&conn).await.unwrap(), 0);
        assert_eq!(api_key::Entity::find().count(&conn).await.unwrap(), 0);
    }
}
