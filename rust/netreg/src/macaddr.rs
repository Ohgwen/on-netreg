//! Normalizes MAC address strings to a single canonical form so the same
//! device is recognized regardless of how a source formats it.

/// Validates a user-entered MAC address and returns it in canonical form
/// (see [`normalize`]). Accepts colon, dash, Cisco-dotted (aabb.ccdd.eeff)
/// and bare-hex (aabbccddeeff) notations; only 48-bit addresses are valid.
pub fn parse(s: &str) -> Option<String> {
    let mut s = s.trim().to_string();
    if s.len() == 12 && !s.contains([':', '-', '.']) {
        let mut b = String::with_capacity(17);
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            if i > 0 {
                b.push(':');
            }
            b.push_str(std::str::from_utf8(chunk).ok()?);
        }
        s = b;
    }

    parse_hw_addr(&s)
}

/// Parses MAC notations accepted by Go's net.ParseMAC for 48-bit addresses:
/// colon- or dash-separated (aa:bb:cc:dd:ee:ff / aa-bb-cc-dd-ee-ff), or
/// Cisco triple-dotted (aabb.ccdd.eeff).
fn parse_hw_addr(s: &str) -> Option<String> {
    let bytes = if let Some(b) = parse_sep(s, ':').or_else(|| parse_sep(s, '-')) {
        b
    } else {
        parse_cisco(s)?
    };
    if bytes.len() != 6 {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn parse_sep(s: &str, sep: char) -> Option<Vec<u8>> {
    if !s.contains(sep) {
        return None;
    }
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = Vec::with_capacity(6);
    for p in parts {
        if p.len() != 2 {
            return None;
        }
        out.push(u8::from_str_radix(p, 16).ok()?);
    }
    Some(out)
}

fn parse_cisco(s: &str) -> Option<Vec<u8>> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut out = Vec::with_capacity(6);
    for p in parts {
        if p.len() != 4 {
            return None;
        }
        let v = u16::from_str_radix(p, 16).ok()?;
        out.push((v >> 8) as u8);
        out.push((v & 0xff) as u8);
    }
    Some(out)
}

/// Lowercases mac and converts any '-' separators to ':', so
/// "AA-BB-CC-DD-EE-FF" and "aa:bb:cc:dd:ee:ff" compare equal.
pub fn normalize(mac: &str) -> String {
    mac.trim().to_lowercase().replace('-', ":")
}

/// Returns the last n hex characters of the MAC address (ignoring
/// separators), for use in generated hostnames.
pub fn suffix(mac: &str, n: usize) -> String {
    let stripped: String = mac.chars().filter(|&c| c != ':' && c != '-').collect();
    if stripped.len() <= n {
        stripped
    } else {
        stripped[stripped.len() - n..].to_string()
    }
}

/// Returns the first 6 hex characters (3 bytes) of the MAC address,
/// ignoring separators, which identifies the manufacturer.
pub fn oui(mac: &str) -> String {
    let stripped: String = mac.chars().filter(|&c| c != ':' && c != '-').collect();
    if stripped.len() < 6 {
        stripped
    } else {
        stripped[..6].to_string()
    }
}

/// Reports whether mac is a locally administered address rather than one
/// assigned from a manufacturer's registered OUI. Modern OSes (iOS, Android,
/// Windows) generate a random locally administered MAC per network by
/// default for privacy ("private Wi-Fi address"), identifiable by the U/L
/// bit -- the second-least-significant bit of the first octet -- being set
/// to 1. Such addresses carry no meaningful vendor identity and are
/// typically reassigned on every reconnect.
pub fn is_private(mac: &str) -> bool {
    let o = oui(mac);
    if o.len() < 2 {
        return false;
    }
    match u8::from_str_radix(&o[..2], 16) {
        Ok(first_byte) => first_byte & 0x02 != 0,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_private() {
        let cases = [
            ("10:bb:cc:dd:ee:01", false),
            ("00:1a:2b:33:44:55", false),
            ("02:00:00:00:00:01", true),
            ("8a:3c:1f:00:11:22", true),
            ("8A:3C:1F:00:11:22", true),
            ("02-00-00-00-00-01", true),
            ("a", false),
        ];
        for (mac, want) in cases {
            assert_eq!(is_private(mac), want, "is_private({mac:?})");
        }
    }

    #[test]
    fn test_parse() {
        let cases: &[(&str, Option<&str>)] = &[
            ("aa:bb:cc:dd:ee:ff", Some("aa:bb:cc:dd:ee:ff")),
            ("AA-BB-CC-DD-EE-FF", Some("aa:bb:cc:dd:ee:ff")),
            ("aabb.ccdd.eeff", Some("aa:bb:cc:dd:ee:ff")),
            ("AABBCCDDEEFF", Some("aa:bb:cc:dd:ee:ff")),
            ("  aa:bb:cc:dd:ee:ff  ", Some("aa:bb:cc:dd:ee:ff")),
            ("", None),
            ("aa:bb:cc:dd:ee", None),
            ("aa:bb:cc:dd:ee:gg", None),
            ("aa:bb:cc:dd:ee:ff:00:11", None),
        ];
        for (input, want) in cases {
            assert_eq!(parse(input).as_deref(), *want, "parse({input:?})");
        }
    }
}
