//! Fetches a device's live DNS records from Technitium for display next to
//! what netreg expects there.

use std::time::Duration;

use crate::db::device;
use crate::registry;
use crate::technitium;
use crate::web::views::{self, AliasView, DeviceRecordView};
use crate::web::{AppError, AppState};

/// Bounds the live lookups made to render a device page, so an
/// unreachable DNS server only slows the page down a little.
const DEVICE_RECORD_TIMEOUT: Duration = Duration::from_secs(5);

/// Fetches the device's live DNS records from Technitium: the address
/// record at its published name, the PTR for its address, and each
/// alias's CNAME. Lookups that find no zone are not errors -- they just
/// mean there's no record -- but a failure to reach the server is
/// returned.
pub async fn device_records(st: &AppState, dev: &device::Model, aliases: &[AliasView]) -> Result<Vec<DeviceRecordView>, AppError> {
    if dev.zone.is_empty() {
        return Ok(vec![]);
    }
    let dns = st.dns_client().await?;

    let publishes = !dev.excluded && dev.identity_id.is_none();
    let mut out = Vec::new();

    let name = format!("{}.{}", dev.hostname, dev.zone);
    let expected_ip = if publishes && dev.dns_record_synced { dev.ip_address.clone() } else { String::new() };
    lookup(&dns, &name, &dev.zone, "A", "address", &expected_ip, &mut out).await.map_err(|e| AppError::Internal(anyhow::anyhow!("looking up {name}: {e}")))?;

    if registry::has_valid_ip(&dev.ip_address) {
        if let Ok(reverse) = technitium::reverse_name(&dev.ip_address) {
            let expected = if !expected_ip.is_empty() { name.clone() } else { String::new() };
            let before = out.len();
            lookup(&dns, &reverse, "", "PTR", "reverse", "", &mut out)
                .await
                .map_err(|e| AppError::Internal(anyhow::anyhow!("looking up {reverse}: {e}")))?;
            for rec in out.iter_mut().skip(before) {
                rec.expected = expected.clone();
                rec.matches = expected.is_empty() || rec.value.trim_end_matches('.').eq_ignore_ascii_case(expected.trim_end_matches('.'));
            }
        }
    }

    let expected_ipv6 = if publishes && dev.ipv6_dns_record_synced { dev.ipv6_address.clone() } else { String::new() };
    lookup(&dns, &name, &dev.zone, "AAAA", "address", &expected_ipv6, &mut out)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("looking up {name}: {e}")))?;

    if registry::has_valid_ipv6(&dev.ipv6_address) {
        if let Ok(reverse) = technitium::reverse_name(&dev.ipv6_address) {
            let expected = if !expected_ipv6.is_empty() { name.clone() } else { String::new() };
            let before = out.len();
            lookup(&dns, &reverse, "", "PTR", "reverse", "", &mut out)
                .await
                .map_err(|e| AppError::Internal(anyhow::anyhow!("looking up {reverse}: {e}")))?;
            for rec in out.iter_mut().skip(before) {
                rec.expected = expected.clone();
                rec.matches = expected.is_empty() || rec.value.trim_end_matches('.').eq_ignore_ascii_case(expected.trim_end_matches('.'));
            }
        }
    }

    for a in aliases {
        if !a.alias.synced {
            continue;
        }
        lookup(&dns, &a.alias.synced_name, &a.alias.synced_zone, "CNAME", "alias", &a.alias.synced_target, &mut out)
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("looking up {}: {e}", a.alias.synced_name)))?;
    }
    Ok(out)
}

/// Appends the records of type `rtype` at `name`, or a Missing row when
/// there are none and netreg expects `expected` there.
async fn lookup(
    dns: &technitium::Client,
    name: &str,
    zone: &str,
    rtype: &str,
    role: &str,
    expected: &str,
    out: &mut Vec<DeviceRecordView>,
) -> anyhow::Result<()> {
    let records = match tokio::time::timeout(DEVICE_RECORD_TIMEOUT, dns.get_records(name, zone, false)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) if technitium::is_no_zone_error(&e) => vec![],
        Ok(Err(e)) => return Err(e),
        Err(_) => anyhow::bail!("timed out"),
    };

    let mut found = false;
    for rec in records {
        if !rec.r#type.eq_ignore_ascii_case(rtype) || !rec.name.trim_end_matches('.').eq_ignore_ascii_case(name) {
            continue;
        }
        found = true;
        out.push(views::new_device_record_view(rec, role, expected, false));
    }
    if !found && !expected.is_empty() {
        let placeholder = technitium::DnsRecord { name: name.to_string(), r#type: rtype.to_string(), ..Default::default() };
        out.push(views::new_device_record_view(placeholder, role, expected, true));
    }
    Ok(())
}
