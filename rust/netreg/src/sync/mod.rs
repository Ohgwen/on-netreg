//! Runs the periodic reconciliation loop: for every configured UniFi
//! controller, fetch its clients, diff against the registry, and apply the
//! resulting DNS changes to Technitium.

mod aliases;
mod engine;
mod identities;
mod ptr;
mod records;
#[cfg(test)]
mod tests;

pub use engine::{DnsClient, Engine, NewDnsClientFn, NewUnifiClientFn, UnifiClient};
pub use ptr::PtrReport;
pub use records::{RecordsReport, ErrNothingToRepair};

use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;

use crate::technitium;

/// Confirms a written DNS record actually resolves as expected. Defaults to
/// [`technitium::verify`]; overridable in tests.
#[async_trait]
pub trait DnsVerifier: Send + Sync {
    async fn verify(&self, dns_host: &str, fqdn: &str, expected_ip: &str, timeout: Duration) -> Result<()>;
}

pub struct RealVerifier;

#[async_trait]
impl DnsVerifier for RealVerifier {
    async fn verify(&self, dns_host: &str, fqdn: &str, expected_ip: &str, timeout: Duration) -> Result<()> {
        technitium::verify(dns_host, fqdn, expected_ip, timeout).await
    }
}

/// Reverse-resolves an address for [`records::RepairPTRs`]. Defaults to
/// [`technitium::lookup_ptr`]; overridable in tests.
#[async_trait]
pub trait PtrLookup: Send + Sync {
    async fn lookup(&self, dns_host: &str, ip: &str, timeout: Duration) -> Result<Vec<String>>;
}

pub struct RealPtrLookup;

#[async_trait]
impl PtrLookup for RealPtrLookup {
    async fn lookup(&self, dns_host: &str, ip: &str, timeout: Duration) -> Result<Vec<String>> {
        technitium::lookup_ptr(dns_host, ip, timeout).await
    }
}

/// Builds the FQDN for hostname.zone, or just zone if hostname is blank.
pub(crate) fn fqdn(hostname: &str, zone: &str) -> String {
    if hostname.is_empty() {
        zone.to_string()
    } else {
        format!("{hostname}.{zone}")
    }
}
