//! Pure hostname-derivation logic that decides what DNS state should exist
//! for a given set of UniFi clients. Has no network or database
//! dependencies so it can be exercised directly in unit tests.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::macaddr;
use crate::unifi::NetworkClient;

use super::oui::vendor_for;

static LABEL_INVALID_CHARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9-]+").unwrap());

/// Converts s into a valid DNS label: lowercase, alphanumeric and hyphen
/// only, no leading/trailing/duplicate hyphens, max 63 chars.
pub fn sanitize_label(s: &str) -> String {
    let mut s = LABEL_INVALID_CHARS
        .replace_all(&s.trim().to_lowercase(), "-")
        .to_string();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = s.trim_matches('-');
    if s.len() > 63 {
        let truncated = &s[..63];
        truncated.trim_matches('-').to_string()
    } else {
        s.to_string()
    }
}

/// Client-reported names that carry no useful identity and should be
/// treated the same as a blank name.
const GENERIC_NAMES: &[&str] = &[
    "unknown",
    "android",
    "android-device",
    "iphone",
    "ipad",
    "device",
    "esp32",
    "esp8266",
    "espressif",
    "localhost",
];

fn is_generic_name(name: &str) -> bool {
    GENERIC_NAMES.contains(&name.trim().to_lowercase().as_str())
}

/// Derives the DNS hostname for a client: an explicit override wins;
/// otherwise, if the client's already-published hostname (`current`) is
/// still one of the names UniFi currently reports for it, that name is kept
/// rather than switching to a higher-priority candidate -- UniFi's "name"
/// and "hostname" fields are sometimes reported inconsistently between
/// polls for the same client (one blank, the other not, swapping which),
/// and without this check that would flip the DNS record between the two
/// names every sync cycle forever. Failing both of those, the sanitized
/// UniFi-reported name/hostname (if present and not generic) is used, then
/// a generated vendor+MAC-suffix fallback.
pub fn resolve(
    client: &NetworkClient,
    r#override: Option<&str>,
    current: &str,
    fallback_pattern: &str,
) -> String {
    if let Some(o) = r#override {
        let s = sanitize_label(o);
        if !s.is_empty() {
            return s;
        }
    }

    let mut candidates = Vec::new();
    for raw in [client.name.as_str(), client.hostname.as_str()] {
        if raw.is_empty() || is_generic_name(raw) {
            continue;
        }
        let s = sanitize_label(raw);
        if !s.is_empty() {
            candidates.push(s);
        }
    }

    if !current.is_empty() && candidates.iter().any(|c| c == current) {
        return current.to_string();
    }
    if let Some(first) = candidates.into_iter().next() {
        return first;
    }
    fallback_name(&client.mac, fallback_pattern)
}

fn fallback_name(mac: &str, pattern: &str) -> String {
    let pattern = if pattern.is_empty() {
        "{vendor}-{macsuffix}"
    } else {
        pattern
    };
    let vendor = vendor_for(mac);
    let suffix = macaddr::suffix(mac, 4);
    let name = pattern
        .replace("{vendor}", &vendor)
        .replace("{macsuffix}", &suffix);
    let s = sanitize_label(&name);
    if !s.is_empty() {
        s
    } else {
        format!("device-{suffix}")
    }
}

/// Builds the key used in a [`disambiguate`] "taken" map: hostnames only
/// need to be unique within the same DNS zone, so the same label can
/// legitimately be reused across zones.
pub fn taken_key(zone: &str, hostname: &str) -> String {
    format!("{zone}\0{hostname}")
}

/// Returns `name` unchanged if it's unclaimed within `zone` or already
/// owned by `mac` in `taken`; otherwise it appends a MAC-derived suffix to
/// make it unique. `taken` is keyed by [`taken_key`]`(zone, hostname)`.
pub fn disambiguate(name: &str, mac: &str, zone: &str, taken: &HashMap<String, String>) -> String {
    match taken.get(&taken_key(zone, name)) {
        None => return name.to_string(),
        Some(owner) if owner == mac => return name.to_string(),
        _ => {}
    }
    let suffixed = format!("{name}-{}", macaddr::suffix(mac, 4));
    match taken.get(&taken_key(zone, &suffixed)) {
        None => suffixed,
        Some(owner) if owner == mac => suffixed,
        _ => format!("{name}-{}", macaddr::suffix(mac, 12)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client(mac: &str, name: &str, hostname: &str) -> NetworkClient {
        NetworkClient {
            mac: mac.to_string(),
            name: name.to_string(),
            hostname: hostname.to_string(),
            ip: "192.168.1.100".to_string(),
            online: true,
            ..Default::default()
        }
    }

    #[test]
    fn sanitize_label_cases() {
        let cases = [
            ("Owen's iPhone", "owen-s-iphone"),
            ("  Living Room TV  ", "living-room-tv"),
            ("already-clean", "already-clean"),
            ("a--b---c", "a-b-c"),
            ("-leading-trailing-", "leading-trailing"),
            ("UPPER_CASE!!", "upper-case"),
            ("", ""),
        ];
        for (input, want) in cases {
            assert_eq!(sanitize_label(input), want, "sanitize_label({input:?})");
        }
    }

    #[test]
    fn sanitize_label_truncates_to_63() {
        let long = "a".repeat(100);
        assert!(sanitize_label(&long).len() <= 63);
    }

    #[test]
    fn resolve_prefers_override() {
        let client = make_client("10:bb:cc:dd:ee:ff", "Some Device", "some-hostname");
        assert_eq!(
            resolve(&client, Some("custom-name"), "", "{vendor}-{macsuffix}"),
            "custom-name"
        );
    }

    #[test]
    fn resolve_prefers_unifi_name_over_hostname() {
        let client = make_client("10:bb:cc:dd:ee:ff", "Kitchen Speaker", "esp32");
        assert_eq!(resolve(&client, None, "", "{vendor}-{macsuffix}"), "kitchen-speaker");
    }

    #[test]
    fn resolve_falls_back_on_generic_name() {
        let client = make_client("f4:f5:d8:11:22:33", "Unknown", "");
        assert_eq!(resolve(&client, None, "", "{vendor}-{macsuffix}"), "google-2233");
    }

    #[test]
    fn resolve_falls_back_when_both_blank() {
        let client = make_client("10:bb:cc:11:22:33", "", "");
        assert_eq!(resolve(&client, None, "", "{vendor}-{macsuffix}"), "device-2233");
    }

    #[test]
    fn resolve_stays_on_current_hostname_when_still_reported() {
        let client = make_client("10:bb:cc:dd:ee:ff", "Home Assistant", "on-haos-03");
        assert_eq!(
            resolve(&client, None, "on-haos-03", "{vendor}-{macsuffix}"),
            "on-haos-03"
        );
    }

    #[test]
    fn resolve_switches_when_current_hostname_no_longer_reported() {
        let client = make_client("10:bb:cc:dd:ee:ff", "Home Assistant", "on-haos-03");
        assert_eq!(
            resolve(&client, None, "some-other-name", "{vendor}-{macsuffix}"),
            "home-assistant"
        );
    }

    #[test]
    fn disambiguate_cases() {
        let mut taken = HashMap::new();
        taken.insert(
            taken_key("lan.example.com", "laptop"),
            "10:bb:cc:dd:ee:01".to_string(),
        );

        assert_eq!(
            disambiguate("laptop", "10:bb:cc:dd:ee:02", "lan.example.com", &taken),
            "laptop-ee02"
        );
        assert_eq!(
            disambiguate("laptop", "10:bb:cc:dd:ee:01", "lan.example.com", &taken),
            "laptop"
        );
        assert_eq!(
            disambiguate("desktop", "10:bb:cc:dd:ee:03", "lan.example.com", &taken),
            "desktop"
        );
        assert_eq!(
            disambiguate("laptop", "10:bb:cc:dd:ee:02", "iot.example.com", &taken),
            "laptop"
        );
    }
}
