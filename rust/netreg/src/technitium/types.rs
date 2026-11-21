use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Creates a new DNS record. See
/// https://github.com/TechnitiumSoftware/DnsServer/blob/master/APIDOCS.md
/// (POST /api/zones/records/add).
#[derive(Debug, Clone, Default, Serialize)]
pub struct AddRecordRequest {
    pub domain: String,
    pub zone: String,
    pub r#type: String, // e.g. "A"
    pub ttl: i32,
    pub ip_address: String,
    /// The target FQDN when type is "CNAME".
    pub cname: String,
    pub overwrite: bool,
    pub ptr: bool,
    pub create_ptr_zone: bool,
    /// The target name of a PTR record (type "PTR").
    pub ptr_name: String,
    /// The value of a TXT record.
    pub text: String,
    pub comments: String,
}

/// Updates an existing record, identified by domain/type/ip_address, to the
/// new_* values.
/// NOTE: the exact parameter names for /api/zones/records/update were not
/// fully confirmed from documentation during development -- verify against
/// your Technitium server's API docs before relying on hostname/IP changes
/// being applied correctly.
#[derive(Debug, Clone, Default)]
pub struct UpdateRecordRequest {
    pub domain: String,
    pub zone: String,
    pub r#type: String,
    /// The current value, to identify the record.
    pub ip_address: String,
    pub new_domain: String,
    pub new_ip_address: String,
    pub new_ttl: i32,
    /// Asks Technitium to move the A/AAAA record's reverse PTR record
    /// along with it; without it a rename leaves the old name in reverse
    /// DNS.
    pub ptr: bool,
    pub create_ptr_zone: bool,
    pub comments: String,
}

/// Removes a record. See (POST /api/zones/records/delete).
#[derive(Debug, Clone, Default)]
pub struct DeleteRecordRequest {
    pub domain: String,
    pub zone: String,
    pub r#type: String,
    pub ip_address: String,
    /// Identifies which PTR or TXT record at domain to remove, since a name
    /// can hold several. A CNAME needs no value: a name holds at most one.
    pub ptr_name: String,
    pub text: String,
}

/// A record as returned by /api/zones/records/get.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DnsRecord {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub ttl: i32,
    #[serde(default, rename = "rData")]
    pub rdata: BTreeMap<String, Value>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub comments: String,
    /// Timestamps as Technitium formats them; last_modified is only
    /// reported by newer server versions, and either is
    /// "0001-01-01T00:00:00" when it never happened.
    #[serde(default, rename = "lastUsedOn")]
    pub last_used_on: String,
    #[serde(default, rename = "lastModified")]
    pub last_modified: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LoginResponse {
    #[serde(default)]
    pub status: String,
    #[serde(default, rename = "errorMessage")]
    pub error_message: String,
    #[serde(default)]
    pub token: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApiResult {
    #[serde(default)]
    pub status: String,
    #[serde(default, rename = "errorMessage")]
    pub error_message: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GetRecordsResponse {
    #[serde(flatten)]
    pub result: ApiResult,
    #[serde(default)]
    pub response: GetRecordsInner,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GetRecordsInner {
    #[serde(default)]
    pub records: Vec<DnsRecord>,
}

/// Describes one zone hosted on the Technitium server, as returned by
/// /api/zones/list.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ZoneInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListZonesResponse {
    #[serde(flatten)]
    pub result: ApiResult,
    #[serde(default)]
    pub response: ListZonesInner,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListZonesInner {
    #[serde(default)]
    pub zones: Vec<ZoneInfo>,
}
