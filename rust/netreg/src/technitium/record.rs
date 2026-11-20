use chrono::{DateTime, NaiveDateTime, Utc};

use super::types::{DeleteRecordRequest, DnsRecord};

impl DnsRecord {
    /// The record's data as one line of text, e.g. the address of an A
    /// record or the target of a CNAME.
    pub fn value(&self) -> String {
        let str = |key: &str| -> String {
            self.rdata
                .get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        match self.r#type.to_uppercase().as_str() {
            "A" | "AAAA" => return str("ipAddress"),
            "CNAME" => return str("cname"),
            "PTR" => return str("ptrName"),
            "TXT" => return str("text"),
            "NS" => return str("nameServer"),
            "MX" => {
                return format!(
                    "{} {}",
                    json_display(self.rdata.get("preference")),
                    str("exchange")
                )
            }
            "SRV" => {
                return format!(
                    "{} {} {} {}",
                    json_display(self.rdata.get("priority")),
                    json_display(self.rdata.get("weight")),
                    json_display(self.rdata.get("port")),
                    str("target")
                )
            }
            "SOA" => {
                return format!(
                    "{} {} serial {}",
                    str("primaryNameServer"),
                    str("responsiblePerson"),
                    json_display(self.rdata.get("serial"))
                )
            }
            _ => {}
        }
        self.rdata
            .iter()
            .map(|(k, v)| format!("{k}={}", json_display(Some(v))))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Reports whether delete_request can identify this record from its
    /// name, type and value alone.
    pub fn deletable(&self) -> bool {
        matches!(self.r#type.to_uppercase().as_str(), "A" | "AAAA" | "CNAME" | "PTR" | "TXT")
    }

    /// Builds the request that removes exactly this record from zone
    /// (blank lets the server pick the closest zone).
    pub fn delete_request(&self, zone: &str) -> DeleteRecordRequest {
        new_delete_request(&self.name, zone, &self.r#type, &self.value())
    }

    /// When the record last changed, or the zero time if the server didn't
    /// report it.
    pub fn modified(&self) -> Option<DateTime<Utc>> {
        parse_timestamp(&self.last_modified)
    }

    /// When the server last answered a query with this record, or `None` if
    /// never (or not reported).
    pub fn last_used(&self) -> Option<DateTime<Utc>> {
        parse_timestamp(&self.last_used_on)
    }
}

/// Builds the request that removes the record of type `rtype` at `domain`
/// holding `value` (as [`DnsRecord::value`] renders it).
pub fn new_delete_request(domain: &str, zone: &str, rtype: &str, value: &str) -> DeleteRecordRequest {
    let rtype = rtype.to_uppercase();
    let mut req = DeleteRecordRequest {
        domain: domain.to_string(),
        zone: zone.to_string(),
        r#type: rtype.clone(),
        ..Default::default()
    };
    match rtype.as_str() {
        "A" | "AAAA" => req.ip_address = value.to_string(),
        "PTR" => req.ptr_name = value.to_string(),
        "TXT" => req.text = value.to_string(),
        _ => {}
    }
    req
}

fn json_display(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    }
}

fn parse_timestamp(s: &str) -> Option<DateTime<Utc>> {
    if s.is_empty() {
        return None;
    }
    let formats = [
        "%Y-%m-%dT%H:%M:%S%.fZ",
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ];
    for fmt in formats {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            let dt = dt.with_timezone(&Utc);
            if dt.year_le_one() {
                return None;
            }
            return Some(dt);
        }
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            let dt = DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc);
            if dt.year_le_one() {
                return None;
            }
            return Some(dt);
        }
    }
    None
}

trait YearLeOne {
    fn year_le_one(&self) -> bool;
}
impl YearLeOne for DateTime<Utc> {
    fn year_le_one(&self) -> bool {
        use chrono::Datelike;
        self.year() <= 1
    }
}
