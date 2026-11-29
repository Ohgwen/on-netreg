//! A client for the Technitium DNS Server HTTP API, used to keep DNS A
//! records in sync with the device registry.

use std::net::IpAddr;
use std::sync::Mutex;

use anyhow::{Context, Result};
use reqwest::Client as HttpClient;

use crate::config::TechnitiumConfig;

use super::types::{
    AddRecordRequest, ApiResult, DeleteRecordRequest, DnsRecord, GetRecordsResponse,
    ListZonesResponse, LoginResponse, UpdateRecordRequest, ZoneInfo,
};

pub struct Client {
    base_url: String,
    username: String,
    password: String,

    http: HttpClient,
    token: Mutex<String>,
}

impl Client {
    pub fn new(cfg: &TechnitiumConfig) -> Self {
        Client {
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            http: HttpClient::new(),
            token: Mutex::new(String::new()),
        }
    }

    async fn login(&self) -> Result<()> {
        let params = vec![
            ("user".to_string(), self.username.clone()),
            ("pass".to_string(), self.password.clone()),
        ];
        let (body, _status) = self
            .raw_request("/api/user/login", &params)
            .await
            .context("technitium login")?;

        let resp: LoginResponse =
            serde_json::from_slice(&body).context("decoding technitium login response")?;
        if resp.status != "ok" {
            anyhow::bail!("technitium login failed: {}", resp.error_message);
        }
        *self.token.lock().unwrap() = resp.token;
        Ok(())
    }

    /// Performs an authenticated API call, logging in first if needed and
    /// retrying once after a fresh login if the token was rejected.
    async fn request(&self, path: &str, params: &[(String, String)]) -> Result<(ApiResult, Vec<u8>)> {
        let token_empty = self.token.lock().unwrap().is_empty();
        if token_empty {
            self.login().await?;
        }

        let (mut result, mut body) = self.do_authed(path, params).await?;
        let needs_relogin = result.status == "invalid-token"
            || (result.status == "error" && result.error_message.to_lowercase().contains("token"));
        if needs_relogin {
            self.login().await?;
            (result, body) = self.do_authed(path, params).await?;
        }
        if result.status != "ok" {
            anyhow::bail!("technitium API error from {path}: {}", result.error_message);
        }
        Ok((result, body))
    }

    async fn do_authed(&self, path: &str, params: &[(String, String)]) -> Result<(ApiResult, Vec<u8>)> {
        let token = self.token.lock().unwrap().clone();
        let mut q = params.to_vec();
        q.push(("token".to_string(), token));

        let (body, status) = self.raw_request(path, &q).await?;
        if !(200..300).contains(&status) {
            anyhow::bail!(
                "technitium API request to {path} failed: status {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }

        let result: ApiResult =
            serde_json::from_slice(&body).with_context(|| format!("decoding response from {path}"))?;
        Ok((result, body))
    }

    async fn raw_request(&self, path: &str, params: &[(String, String)]) -> Result<(Vec<u8>, u16)> {
        let query: String = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        let url = format!("{}{}?{}", self.base_url, path, query);

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("request")?;
        let status = resp.status().as_u16();
        let body = resp.bytes().await.context("reading response body")?.to_vec();
        Ok((body, status))
    }

    pub async fn add_record(&self, r: &AddRecordRequest) -> Result<()> {
        let mut q = vec![
            ("domain".to_string(), r.domain.clone()),
            ("type".to_string(), r.r#type.clone()),
        ];
        // Blank zone lets Technitium pick the closest authoritative zone,
        // which is how PTR records find their reverse zone.
        if !r.zone.is_empty() {
            q.push(("zone".to_string(), r.zone.clone()));
        }
        if r.ttl > 0 {
            q.push(("ttl".to_string(), r.ttl.to_string()));
        }
        if !r.ip_address.is_empty() {
            q.push(("ipAddress".to_string(), r.ip_address.clone()));
        }
        if !r.cname.is_empty() {
            q.push(("cname".to_string(), r.cname.clone()));
        }
        if !r.ptr_name.is_empty() {
            q.push(("ptrName".to_string(), r.ptr_name.clone()));
        }
        if !r.text.is_empty() {
            q.push(("text".to_string(), r.text.clone()));
        }
        if r.overwrite {
            q.push(("overwrite".to_string(), "true".to_string()));
        }
        if r.ptr {
            q.push(("ptr".to_string(), "true".to_string()));
        }
        if r.create_ptr_zone {
            q.push(("createPtrZone".to_string(), "true".to_string()));
        }
        if !r.comments.is_empty() {
            q.push(("comments".to_string(), r.comments.clone()));
        }

        self.request("/api/zones/records/add", &q).await?;
        Ok(())
    }

    /// Updates an existing record. If `r.ip_address` is empty for an
    /// address record (the registry lost track of the device's last IP),
    /// the record's current value is looked up first, since Technitium
    /// requires it to identify which A/AAAA record to update. If that
    /// lookup doesn't find exactly one record, any records at the old name
    /// are replaced with a fresh one.
    pub async fn update_record(&self, r: &UpdateRecordRequest) -> Result<()> {
        let mut r = r.clone();
        if r.ip_address.is_empty() && is_address_type(&r.r#type) {
            let current = self
                .current_addresses(&r.domain, &r.zone, &r.r#type)
                .await?;
            if current.len() != 1 {
                return self.replace_record(&r, &current).await;
            }
            r.ip_address = current[0].clone();
        }

        let mut q = vec![
            ("domain".to_string(), r.domain.clone()),
            ("zone".to_string(), r.zone.clone()),
            ("type".to_string(), r.r#type.clone()),
        ];
        if !r.ip_address.is_empty() {
            q.push(("ipAddress".to_string(), r.ip_address.clone()));
        }
        if !r.new_domain.is_empty() {
            q.push(("newDomain".to_string(), r.new_domain.clone()));
        }
        if !r.new_ip_address.is_empty() {
            q.push(("newIpAddress".to_string(), r.new_ip_address.clone()));
        }
        if r.new_ttl > 0 {
            q.push(("newTtl".to_string(), r.new_ttl.to_string()));
        }
        if r.ptr {
            q.push(("ptr".to_string(), "true".to_string()));
        }
        if r.create_ptr_zone {
            q.push(("createPtrZone".to_string(), "true".to_string()));
        }
        if !r.comments.is_empty() {
            q.push(("comments".to_string(), r.comments.clone()));
        }

        self.request("/api/zones/records/update", &q).await?;
        Ok(())
    }

    /// Removes a record. If `r.ip_address` is empty for an address record,
    /// every A/AAAA record of that type at `r.domain` is looked up and
    /// deleted, since Technitium requires the value to identify which one
    /// to remove. Finding none is not an error: the record is already gone.
    pub fn delete_record<'a>(
        &'a self,
        r: &'a DeleteRecordRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if r.ip_address.is_empty() && is_address_type(&r.r#type) {
                let current = self
                    .current_addresses(&r.domain, &r.zone, &r.r#type)
                    .await?;
                for ip in current {
                    let mut r2 = r.clone();
                    r2.ip_address = ip;
                    self.delete_record(&r2).await?;
                }
                return Ok(());
            }

            let mut q = vec![
                ("domain".to_string(), r.domain.clone()),
                ("zone".to_string(), r.zone.clone()),
                ("type".to_string(), r.r#type.clone()),
            ];
            if !r.ip_address.is_empty() {
                q.push(("ipAddress".to_string(), r.ip_address.clone()));
            }
            if !r.ptr_name.is_empty() {
                q.push(("ptrName".to_string(), r.ptr_name.clone()));
            }
            if !r.text.is_empty() {
                q.push(("text".to_string(), r.text.clone()));
            }

            self.request("/api/zones/records/delete", &q).await?;
            Ok(())
        })
    }

    pub async fn get_records(&self, domain: &str, zone: &str, list_zone: bool) -> Result<Vec<DnsRecord>> {
        let mut q = vec![("domain".to_string(), domain.to_string())];
        if !zone.is_empty() {
            q.push(("zone".to_string(), zone.to_string()));
        }
        if list_zone {
            q.push(("listZone".to_string(), "true".to_string()));
        }

        let (_, body) = self.request("/api/zones/records/get", &q).await?;
        let resp: GetRecordsResponse =
            serde_json::from_slice(&body).context("decoding get-records response")?;
        Ok(resp.response.records)
    }

    /// Returns every record in `zone`.
    pub async fn zone_records(&self, zone: &str) -> Result<Vec<DnsRecord>> {
        self.get_records(zone, zone, true).await
    }

    /// Returns the values of the `record_type` (A or AAAA) records that
    /// exist at exactly `domain`.
    async fn current_addresses(&self, domain: &str, zone: &str, record_type: &str) -> Result<Vec<String>> {
        let records = self
            .get_records(domain, zone, false)
            .await
            .with_context(|| format!("looking up current {record_type} records for {domain}"))?;
        let want = domain.trim_end_matches('.');
        Ok(records
            .iter()
            .filter(|rec| {
                rec.r#type.eq_ignore_ascii_case(record_type)
                    && rec.name.trim_end_matches('.').eq_ignore_ascii_case(want)
            })
            .filter_map(|rec| rec.rdata.get("ipAddress").and_then(|v| v.as_str()))
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect())
    }

    /// Applies an update whose current value is ambiguous (zero or several
    /// records at the old name) by deleting whatever is there and adding
    /// the desired record.
    async fn replace_record(&self, r: &UpdateRecordRequest, current: &[String]) -> Result<()> {
        let ip = r.new_ip_address.clone();
        if ip.is_empty() {
            anyhow::bail!(
                "cannot replace {} record for {}: no current or new address",
                r.r#type,
                r.domain
            );
        }
        for old in current {
            self.delete_record(&DeleteRecordRequest {
                domain: r.domain.clone(),
                zone: r.zone.clone(),
                r#type: r.r#type.clone(),
                ip_address: old.clone(),
                ..Default::default()
            })
            .await?;
        }
        let domain = if r.new_domain.is_empty() {
            r.domain.clone()
        } else {
            r.new_domain.clone()
        };
        self.add_record(&AddRecordRequest {
            domain,
            zone: r.zone.clone(),
            r#type: r.r#type.clone(),
            ttl: r.new_ttl,
            ip_address: ip,
            overwrite: true,
            ptr: r.ptr,
            create_ptr_zone: r.create_ptr_zone,
            comments: r.comments.clone(),
            ..Default::default()
        })
        .await
    }

    /// Points the reverse record for `ip` at `name` (an FQDN), replacing
    /// whatever the reverse zone has there now. The reverse zone itself
    /// must already exist on the server.
    pub async fn set_ptr(&self, ip: &str, name: &str, ttl: i32) -> Result<()> {
        let reverse = reverse_name(ip)?;
        self.add_record(&AddRecordRequest {
            domain: reverse,
            r#type: "PTR".to_string(),
            ttl,
            ptr_name: name.to_string(),
            overwrite: true,
            ..Default::default()
        })
        .await
    }

    /// Returns every zone hosted on the server.
    /// NOTE: response shape not fully confirmed against a live server
    /// during development -- verify against your Technitium server's API
    /// docs.
    pub async fn list_zones(&self) -> Result<Vec<ZoneInfo>> {
        let (_, body) = self.request("/api/zones/list", &[]).await?;
        let resp: ListZonesResponse =
            serde_json::from_slice(&body).context("decoding list-zones response")?;
        Ok(resp.response.zones)
    }

    /// Creates a new zone. `zone_type` is a Technitium zone type such as
    /// "Primary" -- see /api/zones/create in the Technitium API docs.
    pub async fn create_zone(&self, zone: &str, zone_type: &str) -> Result<()> {
        let zone_type = if zone_type.is_empty() { "Primary" } else { zone_type };
        let q = vec![
            ("zone".to_string(), zone.to_string()),
            ("type".to_string(), zone_type.to_string()),
        ];
        self.request("/api/zones/create", &q).await?;
        Ok(())
    }
}

/// Returns the in-addr.arpa (IPv4) or ip6.arpa (IPv6) name for `ip`, e.g.
/// 10.200.55.0 -> 0.55.200.10.in-addr.arpa.
pub fn reverse_name(ip: &str) -> Result<String> {
    let parsed: IpAddr = ip.parse().with_context(|| format!("no reverse name for {ip:?}: not an IP address"))?;
    Ok(dns_reverse_addr(parsed).trim_end_matches('.').to_string())
}

/// Parses an in-addr.arpa name back into the IPv4 address it stands for;
/// returns `None` for anything else (including partial names that cover a
/// whole range rather than one address).
pub fn reverse_ip(name: &str) -> Option<IpAddr> {
    let name = name.trim_end_matches('.').to_lowercase();
    let rest = name.strip_suffix(".in-addr.arpa")?;
    let octets: Vec<&str> = rest.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    let addr = format!("{}.{}.{}.{}", octets[3], octets[2], octets[1], octets[0]);
    addr.parse().ok()
}

fn dns_reverse_addr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::new();
            for byte in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", byte & 0xf, byte >> 4));
            }
            s.push_str("ip6.arpa.");
            s
        }
    }
}

fn is_address_type(record_type: &str) -> bool {
    record_type.eq_ignore_ascii_case("A") || record_type.eq_ignore_ascii_case("AAAA")
}

/// Reports whether `err`'s message indicates Technitium is saying a name
/// isn't inside any zone it hosts, which for a lookup just means "no
/// records", not a real failure.
pub fn is_no_zone_error(err: &anyhow::Error) -> bool {
    let s = err.to_string().to_lowercase();
    s.contains("no such zone") || s.contains("zone was not found") || s.contains("no authoritative zone")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_name_ipv4() {
        assert_eq!(
            reverse_name("10.200.55.0").unwrap(),
            "0.55.200.10.in-addr.arpa"
        );
    }

    #[test]
    fn reverse_ip_roundtrip() {
        let ip = reverse_ip("0.55.200.10.in-addr.arpa.").unwrap();
        assert_eq!(ip.to_string(), "10.200.55.0");
        assert!(reverse_ip("not-an-arpa-name").is_none());
    }
}
