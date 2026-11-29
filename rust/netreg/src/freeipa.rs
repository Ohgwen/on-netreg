//! Refreshes the cached FreeIPA/LDAP user and host profile data shown on
//! `/users/:username` and linked from each device page. Runs periodically
//! (see `main.rs`'s background task) rather than on every page view, since
//! the profile fields it fetches (phone, address, groups, host enrollment)
//! change rarely.
//!
//! Host linking matches a device to a FreeIPA host purely by FQDN
//! (hostname.zone); there is no separate per-device "linked host" field.

use anyhow::{Context, Result};
use chrono::Utc;
use ldap3::{Scope, SearchEntry, SearchOptions};
use sea_orm::entity::prelude::*;
use sea_orm::Set;

use crate::config::LdapConfig;
use crate::db::{ipa_host, ipa_user};
use crate::directory::{ldap_connect, SearchResultExt};

/// Caps how many entries one search returns. A full sync, unlike the
/// autocomplete lookups in `crate::directory`, wants everything -- this is
/// a generous ceiling rather than a real page size, since the `ldap3` crate
/// is used here without cursor-based paging. Fine at homelab/small-org
/// scale; a directory with more entries than this would need real paging.
const SYNC_LIMIT: i32 = 5000;

/// Refreshes `ipa_users` (always, while LDAP is configured) and
/// `ipa_hosts` (only when `cfg.hosts_base_dn` is set). A no-op if LDAP
/// isn't configured at all.
pub async fn sync_once(conn: &DatabaseConnection, cfg: &LdapConfig) -> Result<()> {
    if !cfg.enabled() {
        return Ok(());
    }
    sync_users(conn, cfg).await.context("syncing freeipa users")?;
    if cfg.hosts_enabled() {
        sync_hosts(conn, cfg).await.context("syncing freeipa hosts")?;
    }
    Ok(())
}

async fn sync_users(conn: &DatabaseConnection, cfg: &LdapConfig) -> Result<()> {
    let mut ldap = ldap_connect(cfg).await?;

    let attrs: Vec<&str> = [
        cfg.username_attr.as_str(),
        cfg.display_name_attr.as_str(),
        cfg.mail_attr.as_str(),
        cfg.phone_attr.as_str(),
        cfg.mobile_attr.as_str(),
        cfg.title_attr.as_str(),
        cfg.department_attr.as_str(),
        cfg.street_attr.as_str(),
        cfg.city_attr.as_str(),
        cfg.state_attr.as_str(),
        cfg.postal_code_attr.as_str(),
        cfg.manager_attr.as_str(),
        memberof_attr(cfg),
    ]
    .into_iter()
    .filter(|a| !a.is_empty())
    .collect();

    ldap.with_search_options(SearchOptions::new().sizelimit(SYNC_LIMIT).timelimit(cfg.timeout.as_secs() as i32));
    let (entries, _) = ldap
        .search(&cfg.base_dn, Scope::Subtree, &cfg.user_filter, attrs)
        .await
        .context("ldap search for users")?
        .success_or_sizelimit()
        .context("ldap search for users")?;

    let now = Utc::now();
    for re in entries {
        let entry = SearchEntry::construct(re);
        let attr = |name: &str| attr_first(&entry, name);
        let username = attr(&cfg.username_attr);
        if username.is_empty() {
            continue;
        }

        let manager_username = attr(&cfg.manager_attr);
        let manager_username = if manager_username.is_empty() { String::new() } else { rdn_value(&manager_username).unwrap_or_default().to_string() };
        let groups = attr_all(&entry, memberof_attr(cfg))
            .iter()
            .filter_map(|dn| rdn_value(dn))
            .collect::<Vec<_>>()
            .join(", ");

        upsert_user(
            conn,
            &username,
            &attr(&cfg.display_name_attr),
            &attr(&cfg.mail_attr),
            &attr(&cfg.phone_attr),
            &attr(&cfg.mobile_attr),
            &attr(&cfg.title_attr),
            &attr(&cfg.department_attr),
            &attr(&cfg.street_attr),
            &attr(&cfg.city_attr),
            &attr(&cfg.state_attr),
            &attr(&cfg.postal_code_attr),
            &manager_username,
            &groups,
            &entry.dn,
            now,
        )
        .await?;
    }
    Ok(())
}

async fn sync_hosts(conn: &DatabaseConnection, cfg: &LdapConfig) -> Result<()> {
    let mut ldap = ldap_connect(cfg).await?;

    let fqdn_attr = non_empty(&cfg.host_fqdn_attr, "fqdn");
    let mac_attr = non_empty(&cfg.host_macaddress_attr, "macAddress");
    let desc_attr = non_empty(&cfg.host_description_attr, "description");
    let memberof_attr = non_empty(&cfg.host_memberof_attr, "memberOf");
    let filter = non_empty(&cfg.host_object_class, "(objectClass=ipahost)");

    ldap.with_search_options(SearchOptions::new().sizelimit(SYNC_LIMIT).timelimit(cfg.timeout.as_secs() as i32));
    let (entries, _) = ldap
        .search(&cfg.hosts_base_dn, Scope::Subtree, filter, [fqdn_attr, mac_attr, desc_attr, memberof_attr])
        .await
        .context("ldap search for hosts")?
        .success_or_sizelimit()
        .context("ldap search for hosts")?;

    let now = Utc::now();
    for re in entries {
        let entry = SearchEntry::construct(re);
        let fqdn = attr_first(&entry, fqdn_attr);
        if fqdn.is_empty() {
            continue;
        }
        let mac_addresses = attr_all(&entry, mac_attr).join(", ");
        let groups = attr_all(&entry, memberof_attr).iter().filter_map(|dn| rdn_value(dn)).collect::<Vec<_>>().join(", ");
        let description = attr_first(&entry, desc_attr);

        upsert_host(conn, &fqdn, &description, &mac_addresses, &groups, &entry.dn, now).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upsert_user(
    conn: &DatabaseConnection,
    username: &str,
    display_name: &str,
    email: &str,
    phone: &str,
    mobile: &str,
    title: &str,
    department: &str,
    street: &str,
    city: &str,
    state: &str,
    postal_code: &str,
    manager_username: &str,
    groups: &str,
    dn: &str,
    now: chrono::DateTime<Utc>,
) -> Result<()> {
    let existing = ipa_user::Entity::find().filter(ipa_user::Column::Username.eq(username)).one(conn).await?;
    let mut active = ipa_user::ActiveModel {
        username: Set(username.to_string()),
        display_name: Set(display_name.to_string()),
        email: Set(email.to_string()),
        phone: Set(phone.to_string()),
        mobile: Set(mobile.to_string()),
        title: Set(title.to_string()),
        department: Set(department.to_string()),
        street: Set(street.to_string()),
        city: Set(city.to_string()),
        state: Set(state.to_string()),
        postal_code: Set(postal_code.to_string()),
        manager_username: Set(manager_username.to_string()),
        groups: Set(groups.to_string()),
        dn: Set(dn.to_string()),
        synced_at: Set(now),
        ..Default::default()
    };
    match existing {
        Some(e) => {
            active.id = Set(e.id);
            active.update(conn).await?;
        }
        None => {
            active.insert(conn).await?;
        }
    }
    Ok(())
}

async fn upsert_host(conn: &DatabaseConnection, fqdn: &str, description: &str, mac_addresses: &str, groups: &str, dn: &str, now: chrono::DateTime<Utc>) -> Result<()> {
    let existing = ipa_host::Entity::find().filter(ipa_host::Column::Fqdn.eq(fqdn)).one(conn).await?;
    let mut active = ipa_host::ActiveModel {
        fqdn: Set(fqdn.to_string()),
        description: Set(description.to_string()),
        mac_addresses: Set(mac_addresses.to_string()),
        groups: Set(groups.to_string()),
        dn: Set(dn.to_string()),
        synced_at: Set(now),
        ..Default::default()
    };
    match existing {
        Some(e) => {
            active.id = Set(e.id);
            active.update(conn).await?;
        }
        None => {
            active.insert(conn).await?;
        }
    }
    Ok(())
}

fn memberof_attr(cfg: &LdapConfig) -> &str {
    non_empty(&cfg.memberof_attr, "memberOf")
}

fn non_empty<'a>(v: &'a str, default: &'a str) -> &'a str {
    if v.is_empty() { default } else { v }
}

fn attr_first(entry: &SearchEntry, name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    entry.attrs.get(name).and_then(|v| v.first()).cloned().unwrap_or_default()
}

fn attr_all(entry: &SearchEntry, name: &str) -> Vec<String> {
    if name.is_empty() {
        return Vec::new();
    }
    entry.attrs.get(name).cloned().unwrap_or_default()
}

/// Extracts a DN's first RDN value, e.g. "jdoe" from
/// "uid=jdoe,cn=users,cn=accounts,dc=example,dc=com". FreeIPA's own DNs
/// name entries by their username/hostname/group-name RDN, so this doubles
/// as "the short name a DN refers to" without a second LDAP lookup.
/// Deliberately simple (no escaped-character handling) -- adequate for
/// FreeIPA's own generated DNs, not a general RFC 4514 parser.
fn rdn_value(dn: &str) -> Option<&str> {
    let first = dn.split(',').next()?;
    let (_, value) = first.split_once('=')?;
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rdn_value_cases() {
        assert_eq!(rdn_value("uid=jdoe,cn=users,cn=accounts,dc=example,dc=com"), Some("jdoe"));
        assert_eq!(rdn_value("fqdn=host.example.com,cn=computers,cn=accounts,dc=example,dc=com"), Some("host.example.com"));
        assert_eq!(rdn_value(""), None);
        assert_eq!(rdn_value("not-a-dn"), None);
    }
}
