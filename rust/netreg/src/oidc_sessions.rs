//! Tracks active OIDC logins server-side, keyed by the IdP's `sid` claim, so
//! front-channel and back-channel logout (OpenID Connect Front/Back-Channel
//! Logout 1.0) have something to revoke -- see `db::oidc_session` and the
//! callers in `web::oidc` for why a purely client-side session cookie can't
//! support either mechanism on its own.

use anyhow::Result;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use sea_orm::ActiveValue::Set;

use crate::db::oidc_session;

/// Records a newly logged-in session. Defensively clears any existing row
/// for the same `sid` first -- an IdP is free to reuse one if the same
/// browser session gets re-authenticated, and `sid` is declared unique.
pub async fn create(conn: &DatabaseConnection, sid: &str, subject: &str, username: &str) -> Result<oidc_session::Model> {
    oidc_session::Entity::delete_many()
        .filter(oidc_session::Column::Sid.eq(sid))
        .exec(conn)
        .await?;

    let active = oidc_session::ActiveModel {
        sid: Set(sid.to_string()),
        subject: Set(subject.to_string()),
        username: Set(username.to_string()),
        created_at: Set(Utc::now()),
        ..Default::default()
    };
    Ok(active.insert(conn).await?)
}

/// Whether `sid` still has an active session record.
pub async fn is_active(conn: &DatabaseConnection, sid: &str) -> Result<bool> {
    Ok(oidc_session::Entity::find()
        .filter(oidc_session::Column::Sid.eq(sid))
        .one(conn)
        .await?
        .is_some())
}

/// Revokes the session with this `sid` (front-channel logout, back-channel
/// logout with a `sid` claim, and local logout all go through this).
pub async fn revoke_by_sid(conn: &DatabaseConnection, sid: &str) -> Result<()> {
    oidc_session::Entity::delete_many()
        .filter(oidc_session::Column::Sid.eq(sid))
        .exec(conn)
        .await?;
    Ok(())
}

/// Revokes every session for `subject` -- for a back-channel Logout Token
/// that carries `sub` but omits `sid`, meaning "end every session this user
/// has here."
pub async fn revoke_all_for_subject(conn: &DatabaseConnection, subject: &str) -> Result<()> {
    oidc_session::Entity::delete_many()
        .filter(oidc_session::Column::Subject.eq(subject))
        .exec(conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Keeping the TempDir alive for the test's duration matters: dropping
    // it deletes the directory, and sqlite's pool reopens the file lazily,
    // so a dropped TempDir surfaces as a flaky "unable to open database
    // file" later in the test rather than immediately.
    async fn test_conn() -> (DatabaseConnection, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netreg.db");
        let conn = crate::db::open(&crate::config::DatabaseConfig { driver: "sqlite".into(), dsn: path.to_string_lossy().to_string() })
            .await
            .unwrap();
        (conn, dir)
    }

    #[tokio::test]
    async fn create_then_is_active() {
        let (conn, _dir) = test_conn().await;
        assert!(!is_active(&conn, "sid-1").await.unwrap());
        create(&conn, "sid-1", "sub-1", "alice").await.unwrap();
        assert!(is_active(&conn, "sid-1").await.unwrap());
    }

    #[tokio::test]
    async fn create_replaces_existing_row_for_same_sid() {
        let (conn, _dir) = test_conn().await;
        create(&conn, "sid-1", "sub-1", "alice").await.unwrap();
        create(&conn, "sid-1", "sub-2", "bob").await.unwrap();
        let rows = oidc_session::Entity::find().all(&conn).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].subject, "sub-2");
    }

    #[tokio::test]
    async fn revoke_by_sid_removes_only_that_session() {
        let (conn, _dir) = test_conn().await;
        create(&conn, "sid-1", "sub-1", "alice").await.unwrap();
        create(&conn, "sid-2", "sub-1", "alice").await.unwrap();
        revoke_by_sid(&conn, "sid-1").await.unwrap();
        assert!(!is_active(&conn, "sid-1").await.unwrap());
        assert!(is_active(&conn, "sid-2").await.unwrap());
    }

    #[tokio::test]
    async fn revoke_all_for_subject_removes_every_session() {
        let (conn, _dir) = test_conn().await;
        create(&conn, "sid-1", "sub-1", "alice").await.unwrap();
        create(&conn, "sid-2", "sub-1", "alice").await.unwrap();
        create(&conn, "sid-3", "sub-2", "bob").await.unwrap();
        revoke_all_for_subject(&conn, "sub-1").await.unwrap();
        assert!(!is_active(&conn, "sid-1").await.unwrap());
        assert!(!is_active(&conn, "sid-2").await.unwrap());
        assert!(is_active(&conn, "sid-3").await.unwrap());
    }
}
