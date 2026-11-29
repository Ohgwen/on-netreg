//! Looks up users in an LDAP directory so devices can be assigned to them.

use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use ldap3::{ldap_escape, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions};
use thiserror::Error;

use crate::config::LdapConfig;

/// Returned by [`LdapDirectory::lookup`] when no user has the given
/// username.
#[derive(Debug, Error)]
#[error("user not found in directory")]
pub struct NotFound;

/// Caps how many entries a search returns; it exists for autocomplete, so a
/// handful is plenty.
const SEARCH_LIMIT: i32 = 15;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct User {
    pub username: String,
    pub name: String,
    pub email: String,
}

/// What the web handlers depend on; tests supply a fake.
#[async_trait]
pub trait Directory: Send + Sync {
    async fn search(&self, query: &str) -> Result<Vec<User>>;
    async fn lookup(&self, username: &str) -> Result<User>;
}

/// A [`Directory`] backed by a real LDAP server. It opens a fresh connection
/// per call: lookups are rare, human-driven requests, so pooling isn't
/// worth the staleness/reconnect handling.
pub struct LdapDirectory {
    cfg: LdapConfig,
}

impl LdapDirectory {
    pub fn new(cfg: LdapConfig) -> Self {
        LdapDirectory { cfg }
    }

    /// Matches users whose username, display name or mail contains `query`
    /// (case-insensitive per the server's matching rules).
    fn search_filter(&self, query: &str) -> String {
        let q = ldap_escape(query);
        format!(
            "(&{}(|({}=*{q}*)({}=*{q}*)({}=*{q}*)))",
            self.cfg.user_filter, self.cfg.username_attr, self.cfg.display_name_attr, self.cfg.mail_attr
        )
    }

    fn lookup_filter(&self, username: &str) -> String {
        format!(
            "(&{}({}={}))",
            self.cfg.user_filter,
            self.cfg.username_attr,
            ldap_escape(username)
        )
    }

    async fn connect(&self) -> Result<ldap3::Ldap> {
        ldap_connect(&self.cfg).await
    }

    async fn run_search(&self, filter: &str, limit: i32) -> Result<Vec<User>> {
        let mut ldap = self.connect().await?;

        ldap.with_search_options(SearchOptions::new().sizelimit(limit).timelimit(self.cfg.timeout.as_secs() as i32));
        let (entries, result) = ldap
            .search(
                &self.cfg.base_dn,
                Scope::Subtree,
                filter,
                [&self.cfg.username_attr, &self.cfg.display_name_attr, &self.cfg.mail_attr],
            )
            .await
            .context("ldap search")?
            .success_or_sizelimit()?;
        let _ = result;

        let mut users = Vec::with_capacity(entries.len());
        for re in entries {
            let entry = SearchEntry::construct(re);
            let attr = |name: &str| entry.attrs.get(name).and_then(|v| v.first()).cloned().unwrap_or_default();
            let u = User {
                username: attr(&self.cfg.username_attr),
                name: attr(&self.cfg.display_name_attr),
                email: attr(&self.cfg.mail_attr),
            };
            if !u.username.is_empty() {
                users.push(u);
            }
        }
        Ok(users)
    }
}

/// Small extension to accept a size-limit-exceeded result the same way a
/// size-limited search in Go still returns the entries found so far.
pub(crate) trait SearchResultExt {
    fn success_or_sizelimit(self) -> Result<(Vec<ldap3::ResultEntry>, ldap3::LdapResult)>;
}
impl SearchResultExt for ldap3::SearchResult {
    fn success_or_sizelimit(self) -> Result<(Vec<ldap3::ResultEntry>, ldap3::LdapResult)> {
        const LDAP_SIZELIMIT_EXCEEDED: u32 = 4;
        let ldap3::SearchResult(entries, result) = self;
        if result.rc == 0 || result.rc == LDAP_SIZELIMIT_EXCEEDED {
            Ok((entries, result))
        } else {
            Err(anyhow::anyhow!("ldap search: {}", result.text))
        }
    }
}

#[async_trait]
impl Directory for LdapDirectory {
    async fn search(&self, query: &str) -> Result<Vec<User>> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(vec![]);
        }
        self.run_search(&self.search_filter(query), SEARCH_LIMIT).await
    }

    async fn lookup(&self, username: &str) -> Result<User> {
        let username = username.trim();
        if username.is_empty() {
            return Err(NotFound.into());
        }
        let users = self.run_search(&self.lookup_filter(username), 2).await?;
        // Attribute matching is case-insensitive, so prefer an exact-case
        // hit but accept a single case-insensitive one; several distinct
        // matches would be ambiguous.
        if let Some(u) = users.iter().find(|u| u.username == username) {
            return Ok(u.clone());
        }
        if users.len() == 1 {
            return Ok(users.into_iter().next().unwrap());
        }
        Err(NotFound.into())
    }
}

/// Opens and binds an LDAP connection per `cfg`, the same way for any
/// caller that needs one -- shared by [`LdapDirectory`] and
/// `crate::freeipa`'s cache sync, which otherwise has no connection of its
/// own to reuse.
pub(crate) async fn ldap_connect(cfg: &LdapConfig) -> Result<ldap3::Ldap> {
    let settings = LdapConnSettings::new()
        .set_conn_timeout(cfg.timeout)
        .set_starttls(cfg.start_tls && cfg.url.starts_with("ldap://"))
        .set_no_tls_verify(cfg.insecure_skip_verify);

    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .context("connecting to ldap")?;
    tokio::spawn(async move {
        if let Err(e) = conn.drive().await {
            tracing::warn!(error = %e, "ldap connection driver failed");
        }
    });

    if !cfg.bind_dn.is_empty() {
        ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
            .await
            .context("ldap bind")?
            .success()
            .context("ldap bind")?;
    }
    Ok(ldap)
}

/// Bounds connection establishment by the configured timeout. Exposed for
/// symmetry with the Go package's `dial.go`; ldap3 takes the timeout
/// directly via [`LdapConnSettings::set_conn_timeout`], so there is no
/// separate dialer to build here.
#[allow(dead_code)]
fn dial_timeout(cfg: &LdapConfig) -> Duration {
    cfg.timeout
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ldap() -> LdapDirectory {
        LdapDirectory::new(LdapConfig {
            user_filter: "(objectClass=person)".into(),
            username_attr: "uid".into(),
            display_name_attr: "cn".into(),
            mail_attr: "mail".into(),
            ..Default::default()
        })
    }

    #[test]
    fn search_filter() {
        let got = test_ldap().search_filter("ali");
        assert_eq!(got, "(&(objectClass=person)(|(uid=*ali*)(cn=*ali*)(mail=*ali*)))");
    }

    #[test]
    fn filters_escape_input() {
        let l = test_ldap();
        assert_eq!(
            l.lookup_filter("a)(uid=*"),
            r"(&(objectClass=person)(uid=a\29\28uid=\2a))"
        );
        assert_eq!(
            l.search_filter("*)("),
            r"(&(objectClass=person)(|(uid=*\2a\29\28*)(cn=*\2a\29\28*)(mail=*\2a\29\28*)))"
        );
    }
}
