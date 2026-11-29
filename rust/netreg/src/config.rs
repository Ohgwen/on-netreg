//! Loads netreg's configuration from a YAML file with environment variable
//! overrides.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub database: DatabaseConfig,
    // Unifi and Technitium are one-time seed values only: on first startup,
    // if their respective DB tables are empty, these populate the DB-backed
    // settings (see crate::settings). After that the DB is authoritative and
    // editing these sections has no further effect -- manage controllers/DNS
    // connection settings from the webapp instead.
    pub unifi: UnifiConfig,
    pub technitium: TechnitiumConfig,
    // DNS is likewise a one-time seed for the DB-backed AppSettings row.
    pub dns: DnsConfig,
    pub oidc: OidcConfig,
    pub server: ServerConfig,
    // LDAP is optional: when url is empty the "assign device to user"
    // feature is disabled.
    pub ldap: LdapConfig,
}

/// Describes the directory device owners are looked up in.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LdapConfig {
    /// ldap://host:389 or ldaps://host:636. Empty disables LDAP.
    pub url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    /// Upgrades a plain ldap:// connection before binding.
    pub start_tls: bool,
    pub insecure_skip_verify: bool,
    /// Selects which entries count as users, e.g.
    /// "(objectClass=inetOrgPerson)" or, for Active Directory,
    /// "(&(objectCategory=person)(objectClass=user))".
    pub user_filter: String,
    /// The login name attribute: uid (OpenLDAP/FreeIPA) or sAMAccountName
    /// (Active Directory).
    pub username_attr: String,
    pub display_name_attr: String,
    pub mail_attr: String,
    #[serde(with = "duration_secs")]
    pub timeout: Duration,

    // The following are all optional FreeIPA/RFC2307-style attributes used
    // only by the user-profile cache (crate::freeipa); leaving any of them
    // blank just means that piece of info never populates. phone/mobile/
    // title/department/street/city/state/postal_code/manager_attr are user
    // attributes; memberof_attr covers both users' and hosts' group
    // memberships.
    pub phone_attr: String,
    pub mobile_attr: String,
    pub title_attr: String,
    pub department_attr: String,
    pub street_attr: String,
    pub city_attr: String,
    pub state_attr: String,
    pub postal_code_attr: String,
    pub manager_attr: String,
    pub memberof_attr: String,

    // Host linking: a device's FreeIPA host entry is looked up by matching
    // its FQDN. Blank hosts_base_dn disables host linking entirely.
    pub hosts_base_dn: String,
    pub host_object_class: String,
    pub host_fqdn_attr: String,
    pub host_macaddress_attr: String,
    pub host_description_attr: String,
    pub host_memberof_attr: String,

    /// The FreeIPA WebUI's base URL (e.g. https://ipa.example.com), used to
    /// link a user/host's cached profile to its FreeIPA page. Blank just
    /// means no link is shown; the cached data still displays.
    pub web_url: String,
    /// How often the user/host profile cache (crate::freeipa) refreshes.
    #[serde(with = "duration_secs")]
    pub cache_sync_interval: Duration,
}

impl LdapConfig {
    /// Reports whether an LDAP directory is configured.
    pub fn enabled(&self) -> bool {
        !self.url.is_empty()
    }

    /// Reports whether FreeIPA host linking is configured.
    pub fn hosts_enabled(&self) -> bool {
        self.enabled() && !self.hosts_base_dn.is_empty()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    /// "sqlite" or "postgres".
    pub driver: String,
    /// The sqlite file path or the postgres connection string.
    pub dsn: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct UnifiConfig {
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub site: String,
    pub insecure_skip_verify: bool,
    /// Also sync the controller's own infrastructure devices (APs,
    /// switches, gateways) to DNS, not just its clients.
    pub sync_devices: bool,
    #[serde(with = "duration_secs")]
    pub poll_interval: Duration,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TechnitiumConfig {
    pub base_url: String,
    pub username: String,
    pub password: String,
    /// A one-time seed for AppSettings.default_zone (see crate::settings) --
    /// not read again after the DB row exists.
    pub zone: String,
    pub ttl: i32,
    pub create_ptr: bool,
    /// When set, the DNS server queried to confirm a written record
    /// actually resolves, instead of base_url's host.
    pub verify_dns_server: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// Generates a hostname for clients with no usable UniFi name. Supports
    /// {vendor} and {macsuffix} placeholders.
    pub fallback_pattern: String,
    /// When > 0, deletes a device's DNS record once it hasn't been seen for
    /// this many days. 0 disables auto-removal.
    pub remove_after_absence_days: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
    pub scopes: Vec<String>,
    /// The ID token claim holding the user's group memberships, used to
    /// decide access to the admin-only Settings area.
    pub groups_claim: String,
    /// The group name that grants Settings access. When empty, every
    /// authenticated user is treated as admin.
    pub admin_group: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub listen_addr: String,
    /// Gates OIDC login. When false, the dashboard is served with no
    /// authentication at all -- only for local development/testing on a
    /// trusted network, never for anything internet-reachable.
    pub auth_enabled: bool,
    /// Signs OIDC session cookies and, via crate::settings, derives the key
    /// used to encrypt UniFi/Technitium passwords stored in the database.
    /// Required even when auth is disabled.
    pub session_secret: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            database: DatabaseConfig {
                driver: "sqlite".into(),
                dsn: "/data/netreg.db".into(),
            },
            unifi: UnifiConfig {
                base_url: String::new(),
                username: String::new(),
                password: String::new(),
                site: "default".into(),
                insecure_skip_verify: false,
                sync_devices: false,
                poll_interval: Duration::from_secs(60),
            },
            technitium: TechnitiumConfig {
                base_url: String::new(),
                username: String::new(),
                password: String::new(),
                zone: String::new(),
                ttl: 3600,
                create_ptr: false,
                verify_dns_server: String::new(),
            },
            dns: DnsConfig {
                fallback_pattern: "{vendor}-{macsuffix}".into(),
                remove_after_absence_days: 0,
            },
            oidc: OidcConfig {
                issuer_url: String::new(),
                client_id: String::new(),
                client_secret: String::new(),
                redirect_url: String::new(),
                scopes: vec!["openid".into(), "profile".into(), "email".into()],
                groups_claim: "groups".into(),
                admin_group: String::new(),
            },
            server: ServerConfig {
                listen_addr: ":8080".into(),
                auth_enabled: true,
                session_secret: String::new(),
            },
            ldap: LdapConfig {
                url: String::new(),
                bind_dn: String::new(),
                bind_password: String::new(),
                base_dn: String::new(),
                start_tls: false,
                insecure_skip_verify: false,
                user_filter: "(objectClass=person)".into(),
                username_attr: "uid".into(),
                display_name_attr: "cn".into(),
                mail_attr: "mail".into(),
                timeout: Duration::from_secs(10),
                phone_attr: String::new(),
                mobile_attr: String::new(),
                title_attr: String::new(),
                department_attr: String::new(),
                street_attr: String::new(),
                city_attr: String::new(),
                state_attr: String::new(),
                postal_code_attr: String::new(),
                manager_attr: String::new(),
                memberof_attr: "memberOf".into(),
                hosts_base_dn: String::new(),
                host_object_class: "(objectClass=ipahost)".into(),
                host_fqdn_attr: "fqdn".into(),
                host_macaddress_attr: "macAddress".into(),
                host_description_attr: "description".into(),
                host_memberof_attr: "memberOf".into(),
                web_url: String::new(),
                cache_sync_interval: Duration::from_secs(3600),
            },
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Config::default().database
    }
}
impl Default for UnifiConfig {
    fn default() -> Self {
        Config::default().unifi
    }
}
impl Default for TechnitiumConfig {
    fn default() -> Self {
        Config::default().technitium
    }
}
impl Default for DnsConfig {
    fn default() -> Self {
        Config::default().dns
    }
}
impl Default for OidcConfig {
    fn default() -> Self {
        Config::default().oidc
    }
}
impl Default for ServerConfig {
    fn default() -> Self {
        Config::default().server
    }
}
impl Default for LdapConfig {
    fn default() -> Self {
        Config::default().ldap
    }
}

/// Reads the YAML config file at path (if it exists), then applies
/// NETREG_-prefixed environment variable overrides on top.
pub fn load(path: Option<&str>) -> Result<Config> {
    let mut cfg = Config::default();

    if let Some(path) = path {
        if !path.is_empty() {
            match std::fs::read_to_string(path) {
                Ok(data) => {
                    cfg = serde_yaml::from_str(&data).context("parsing config file")?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("reading config file"),
            }
        }
    }

    apply_env_overrides(&mut cfg);
    validate(&cfg)?;
    Ok(cfg)
}

fn validate(c: &Config) -> Result<()> {
    let mut problems = Vec::new();

    match c.database.driver.as_str() {
        "sqlite" | "postgres" => {}
        other => problems.push(format!(
            "database.driver must be 'sqlite' or 'postgres', got {:?}",
            other
        )),
    }
    if c.database.dsn.is_empty() {
        problems.push("database.dsn is required".to_string());
    }
    if c.server.session_secret.is_empty() {
        problems.push(
            "server.session_secret is required (used for OIDC sessions and to encrypt stored connection settings)"
                .to_string(),
        );
    }
    // oidc.issuer_url/client_id are no longer required here even when
    // server.auth_enabled is true: they can now live in the DB instead of
    // config.yaml (see `settings::load_oidc`), which doesn't exist yet at
    // this point in startup. `main::run` checks the DB+config-merged
    // value instead, once the database is open.

    if c.ldap.enabled() {
        if c.ldap.base_dn.is_empty() {
            problems.push("ldap.base_dn is required when ldap.url is set".to_string());
        }
        if !c.ldap.url.starts_with("ldap://") && !c.ldap.url.starts_with("ldaps://") {
            problems.push("ldap.url must start with ldap:// or ldaps://".to_string());
        }
    }

    if !problems.is_empty() {
        bail!("invalid config:\n  - {}", problems.join("\n  - "));
    }
    Ok(())
}

/// Overrides config fields from environment variables of the form
/// NETREG_SECTION_FIELD, e.g. NETREG_UNIFI_BASE_URL.
fn apply_env_overrides(cfg: &mut Config) {
    fn s(env: &str, dst: &mut String) {
        if let Ok(v) = std::env::var(env) {
            *dst = v;
        }
    }
    fn b(env: &str, dst: &mut bool) {
        if let Ok(v) = std::env::var(env) {
            if let Ok(parsed) = v.parse() {
                *dst = parsed;
            }
        }
    }
    fn i(env: &str, dst: &mut i32) {
        if let Ok(v) = std::env::var(env) {
            if let Ok(parsed) = v.parse() {
                *dst = parsed;
            }
        }
    }
    fn i64_(env: &str, dst: &mut i64) {
        if let Ok(v) = std::env::var(env) {
            if let Ok(parsed) = v.parse() {
                *dst = parsed;
            }
        }
    }
    fn dur(env: &str, dst: &mut Duration) {
        if let Ok(v) = std::env::var(env) {
            if let Some(parsed) = parse_go_duration(&v) {
                *dst = parsed;
            }
        }
    }

    s("NETREG_DATABASE_DRIVER", &mut cfg.database.driver);
    s("NETREG_DATABASE_DSN", &mut cfg.database.dsn);

    s("NETREG_UNIFI_BASE_URL", &mut cfg.unifi.base_url);
    s("NETREG_UNIFI_USERNAME", &mut cfg.unifi.username);
    s("NETREG_UNIFI_PASSWORD", &mut cfg.unifi.password);
    s("NETREG_UNIFI_SITE", &mut cfg.unifi.site);
    b(
        "NETREG_UNIFI_INSECURE_SKIP_VERIFY",
        &mut cfg.unifi.insecure_skip_verify,
    );
    b("NETREG_UNIFI_SYNC_DEVICES", &mut cfg.unifi.sync_devices);
    dur("NETREG_UNIFI_POLL_INTERVAL", &mut cfg.unifi.poll_interval);

    s("NETREG_TECHNITIUM_BASE_URL", &mut cfg.technitium.base_url);
    s("NETREG_TECHNITIUM_USERNAME", &mut cfg.technitium.username);
    s("NETREG_TECHNITIUM_PASSWORD", &mut cfg.technitium.password);
    s("NETREG_TECHNITIUM_ZONE", &mut cfg.technitium.zone);
    i("NETREG_TECHNITIUM_TTL", &mut cfg.technitium.ttl);
    b(
        "NETREG_TECHNITIUM_CREATE_PTR",
        &mut cfg.technitium.create_ptr,
    );

    s("NETREG_DNS_FALLBACK_PATTERN", &mut cfg.dns.fallback_pattern);
    i64_(
        "NETREG_DNS_REMOVE_AFTER_ABSENCE_DAYS",
        &mut cfg.dns.remove_after_absence_days,
    );

    s("NETREG_OIDC_ISSUER_URL", &mut cfg.oidc.issuer_url);
    s("NETREG_OIDC_CLIENT_ID", &mut cfg.oidc.client_id);
    s("NETREG_OIDC_CLIENT_SECRET", &mut cfg.oidc.client_secret);
    s("NETREG_OIDC_REDIRECT_URL", &mut cfg.oidc.redirect_url);
    if let Ok(v) = std::env::var("NETREG_OIDC_SCOPES") {
        cfg.oidc.scopes = v.split(',').map(|s| s.to_string()).collect();
    }
    s("NETREG_OIDC_GROUPS_CLAIM", &mut cfg.oidc.groups_claim);
    s("NETREG_OIDC_ADMIN_GROUP", &mut cfg.oidc.admin_group);

    s("NETREG_LDAP_URL", &mut cfg.ldap.url);
    s("NETREG_LDAP_BIND_DN", &mut cfg.ldap.bind_dn);
    s("NETREG_LDAP_BIND_PASSWORD", &mut cfg.ldap.bind_password);
    s("NETREG_LDAP_BASE_DN", &mut cfg.ldap.base_dn);
    b("NETREG_LDAP_START_TLS", &mut cfg.ldap.start_tls);
    b(
        "NETREG_LDAP_INSECURE_SKIP_VERIFY",
        &mut cfg.ldap.insecure_skip_verify,
    );
    s("NETREG_LDAP_USER_FILTER", &mut cfg.ldap.user_filter);
    s("NETREG_LDAP_USERNAME_ATTR", &mut cfg.ldap.username_attr);
    s(
        "NETREG_LDAP_DISPLAY_NAME_ATTR",
        &mut cfg.ldap.display_name_attr,
    );
    s("NETREG_LDAP_MAIL_ATTR", &mut cfg.ldap.mail_attr);
    dur("NETREG_LDAP_TIMEOUT", &mut cfg.ldap.timeout);
    s("NETREG_LDAP_PHONE_ATTR", &mut cfg.ldap.phone_attr);
    s("NETREG_LDAP_MOBILE_ATTR", &mut cfg.ldap.mobile_attr);
    s("NETREG_LDAP_TITLE_ATTR", &mut cfg.ldap.title_attr);
    s("NETREG_LDAP_DEPARTMENT_ATTR", &mut cfg.ldap.department_attr);
    s("NETREG_LDAP_STREET_ATTR", &mut cfg.ldap.street_attr);
    s("NETREG_LDAP_CITY_ATTR", &mut cfg.ldap.city_attr);
    s("NETREG_LDAP_STATE_ATTR", &mut cfg.ldap.state_attr);
    s("NETREG_LDAP_POSTAL_CODE_ATTR", &mut cfg.ldap.postal_code_attr);
    s("NETREG_LDAP_MANAGER_ATTR", &mut cfg.ldap.manager_attr);
    s("NETREG_LDAP_MEMBEROF_ATTR", &mut cfg.ldap.memberof_attr);
    s("NETREG_LDAP_HOSTS_BASE_DN", &mut cfg.ldap.hosts_base_dn);
    s("NETREG_LDAP_HOST_OBJECT_CLASS", &mut cfg.ldap.host_object_class);
    s("NETREG_LDAP_HOST_FQDN_ATTR", &mut cfg.ldap.host_fqdn_attr);
    s("NETREG_LDAP_HOST_MACADDRESS_ATTR", &mut cfg.ldap.host_macaddress_attr);
    s("NETREG_LDAP_HOST_DESCRIPTION_ATTR", &mut cfg.ldap.host_description_attr);
    s("NETREG_LDAP_HOST_MEMBEROF_ATTR", &mut cfg.ldap.host_memberof_attr);
    s("NETREG_LDAP_WEB_URL", &mut cfg.ldap.web_url);
    dur("NETREG_LDAP_CACHE_SYNC_INTERVAL", &mut cfg.ldap.cache_sync_interval);

    s("NETREG_SERVER_LISTEN_ADDR", &mut cfg.server.listen_addr);
    b("NETREG_SERVER_AUTH_ENABLED", &mut cfg.server.auth_enabled);
    s(
        "NETREG_SERVER_SESSION_SECRET",
        &mut cfg.server.session_secret,
    );
}

/// Parses a Go-style duration string ("60s", "5m", "1h30m"). Supports the
/// units netreg's config actually uses.
pub fn parse_go_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut total = std::time::Duration::ZERO;
    let mut num = String::new();
    let mut chars = s.chars().peekable();
    let mut any = false;
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            chars.next();
            continue;
        }
        // unit: ns, us, ms, s, m, h
        let mut unit = String::new();
        unit.push(c);
        chars.next();
        if (c == 'n' || c == 'u' || c == 'm') && chars.peek() == Some(&'s') {
            unit.push(chars.next().unwrap());
        }
        let value: f64 = num.parse().ok()?;
        num.clear();
        let secs = match unit.as_str() {
            "ns" => value / 1e9,
            "us" => value / 1e6,
            "ms" => value / 1e3,
            "s" => value,
            "m" => value * 60.0,
            "h" => value * 3600.0,
            _ => return None,
        };
        total += Duration::from_secs_f64(secs);
        any = true;
    }
    if !any {
        return None;
    }
    Some(total)
}

/// Formats seconds as a Go-style duration string ("1h30m0s", "90s"), the
/// inverse of [`parse_go_duration`] -- for prefilling a form field with the
/// currently configured value.
pub fn format_go_duration_secs(total_secs: i64) -> String {
    if total_secs == 0 {
        return "0s".to_string();
    }
    let mut secs = total_secs;
    let hours = secs / 3600;
    secs %= 3600;
    let mins = secs / 60;
    secs %= 60;
    let mut out = String::new();
    if hours > 0 {
        out.push_str(&format!("{hours}h"));
    }
    if mins > 0 || hours > 0 {
        out.push_str(&format!("{mins}m"));
    }
    out.push_str(&format!("{secs}s"));
    out
}

mod duration_secs {
    use super::parse_go_duration;
    use serde::{Deserialize, Deserializer};
    use std::time::Duration;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawDuration::deserialize(deserializer)?;
        Ok(match raw {
            RawDuration::Seconds(n) => Duration::from_secs_f64(n),
            RawDuration::String(s) => {
                parse_go_duration(&s).unwrap_or(Duration::ZERO)
            }
        })
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawDuration {
        Seconds(f64),
        String(String),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_go() {
        let cfg = Config::default();
        assert_eq!(cfg.database.driver, "sqlite");
        assert_eq!(cfg.unifi.poll_interval, Duration::from_secs(60));
        assert_eq!(cfg.dns.fallback_pattern, "{vendor}-{macsuffix}");
        assert!(cfg.server.auth_enabled);
    }

    #[test]
    fn validate_requires_session_secret() {
        let mut cfg = Config::default();
        cfg.server.auth_enabled = false;
        assert!(validate(&cfg).is_err());
        cfg.server.session_secret = "x".repeat(32);
        assert!(validate(&cfg).is_ok());
    }

    #[test]
    fn go_duration_parses() {
        assert_eq!(parse_go_duration("60s"), Some(Duration::from_secs(60)));
        assert_eq!(parse_go_duration("1m"), Some(Duration::from_secs(60)));
        assert_eq!(
            parse_go_duration("1h30m"),
            Some(Duration::from_secs(5400))
        );
    }
}
