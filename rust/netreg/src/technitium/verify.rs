use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result};
use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
use hickory_resolver::error::ResolveErrorKind;
use hickory_resolver::TokioAsyncResolver;
use url::Url;

/// Resolves `dns_host` (which may be a hostname or an IP) to a single
/// socket address on port 53, the same way Go's dialer-based resolver would
/// via the OS resolver.
async fn resolve_dns_host(dns_host: &str, timeout: Duration) -> Result<SocketAddr> {
    if let Ok(ip) = dns_host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((dns_host, 53)))
        .await
        .with_context(|| format!("resolving {dns_host}"))?
        .with_context(|| format!("resolving {dns_host}"))?;
    lookup
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no address found for {dns_host}"))
}

fn resolver_for(addr: SocketAddr, timeout: Duration) -> TokioAsyncResolver {
    let mut cfg = ResolverConfig::new();
    cfg.add_name_server(NameServerConfig::new(addr, Protocol::Udp));
    let mut opts = ResolverOpts::default();
    opts.timeout = timeout;
    opts.attempts = 1;
    TokioAsyncResolver::tokio(cfg, opts)
}

/// Performs a DNS lookup for `fqdn` directly against `dns_host` (the
/// Technitium server itself, bypassing any OS resolver cache) and confirms
/// `expected_ip` is among the results. It's the "dig" verification step run
/// after writing an Identity's shared DNS record, to confirm the write
/// actually took effect and resolves as expected.
pub async fn verify(dns_host: &str, fqdn: &str, expected_ip: &str, timeout: Duration) -> Result<()> {
    let addr = resolve_dns_host(dns_host, timeout).await?;
    let resolver = resolver_for(addr, timeout);

    let response = tokio::time::timeout(timeout, resolver.lookup_ip(fqdn))
        .await
        .with_context(|| format!("looking up {fqdn} via {dns_host}"))?
        .with_context(|| format!("looking up {fqdn} via {dns_host}"))?;

    let addrs: Vec<IpAddr> = response.iter().collect();
    if addrs.iter().any(|a| a.to_string() == expected_ip) {
        return Ok(());
    }
    anyhow::bail!("{fqdn} resolved to {addrs:?} via {dns_host}, expected {expected_ip}");
}

/// Extracts the hostname portion of a Technitium API base URL (e.g.
/// "https://dns.example.com:8443" -> "dns.example.com"), on the assumption
/// the server's DNS listener is reachable on the same host. If `base_url`
/// doesn't parse as a URL, it's returned unchanged so callers can still
/// attempt a lookup (and get a clear error if it's wrong).
pub fn host_from_base_url(base_url: &str) -> String {
    match Url::parse(base_url) {
        Ok(u) if u.host_str().is_some() => u.host_str().unwrap().to_string(),
        _ => base_url.to_string(),
    }
}

/// Returns the names `ip` reverse-resolves to, asking `dns_host` directly
/// (the same way [`verify`] does). An address with no PTR record returns no
/// names and no error.
pub async fn lookup_ptr(dns_host: &str, ip: &str, timeout: Duration) -> Result<Vec<String>> {
    let addr = resolve_dns_host(dns_host, timeout).await?;
    let resolver = resolver_for(addr, timeout);

    let target: IpAddr = ip.parse().with_context(|| format!("{ip:?} is not an IP address"))?;

    match tokio::time::timeout(timeout, resolver.reverse_lookup(target)).await {
        Ok(Ok(resp)) => Ok(resp
            .iter()
            .map(|n| n.to_string().trim_end_matches('.').to_string())
            .collect()),
        Ok(Err(e)) if matches!(e.kind(), ResolveErrorKind::NoRecordsFound { .. }) => Ok(vec![]),
        Ok(Err(e)) => Err(e).with_context(|| format!("reverse lookup of {ip} via {dns_host}")),
        Err(_) => anyhow::bail!("reverse lookup of {ip} via {dns_host}: timed out"),
    }
}
