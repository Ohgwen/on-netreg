use anyhow::{Context, Result};
use chrono::Utc;
use sea_orm::entity::prelude::*;
use thiserror::Error;

use crate::config::TechnitiumConfig;
use crate::db::{device, identity, sync_event};
use crate::registry;
use crate::settings;
use crate::technitium;

use super::engine::{DnsClient, Engine};
use super::fqdn;

/// Returned by [`Engine::repair_device_record`] when the record already
/// matched -- not a failure, just nothing for the caller to report as
/// fixed.
#[derive(Debug, Error)]
#[error("record already matches, nothing to repair")]
pub struct ErrNothingToRepair;

/// Summarizes a [`Engine::repair_records`] run.
#[derive(Debug, Default)]
pub struct RecordsReport {
    /// How many published address records were compared against
    /// Technitium's live state.
    pub checked: i32,
    /// The "name -> ip" records that were recreated because Technitium
    /// didn't have them (or had the wrong value).
    pub fixed: Vec<String>,
    /// Lookups or writes that failed.
    pub errors: Vec<String>,
}

impl Engine {
    /// Recreates any address (A) record that netreg believes it has
    /// already published but that Technitium's live state doesn't actually
    /// hold -- the gap reconcile itself can't see, since it only compares
    /// against netreg's own last-known state, never the DNS server's. A
    /// record deleted or changed outside netreg (by hand, a zone rebuild,
    /// ...) would otherwise stay "synced" forever with nothing to notice or
    /// fix it. A run over a healthy zone makes no changes.
    pub async fn repair_records(&self) -> Result<RecordsReport> {
        let _guard = self.run_mutex.lock().await;
        let mut report = RecordsReport::default();

        let dns_cfg = settings::load_technitium(&self.conn, &self.secret_key, &self.cfg)
            .await
            .context("loading technitium settings")?;
        let dns = (self.new_dns_client)(&dns_cfg);

        let devices = device::Entity::find()
            .filter(device::Column::DnsRecordSynced.eq(true))
            .filter(device::Column::Excluded.eq(false))
            .filter(device::Column::IdentityId.is_null())
            .all(&self.conn)
            .await
            .context("loading devices")?;
        for d in &devices {
            if registry::has_valid_ip(&d.ip_address) && !d.hostname.is_empty() && !d.zone.is_empty() {
                self.repair_one(dns.as_ref(), &dns_cfg, "A", &d.mac, &d.hostname, &d.zone, &d.ip_address, &mut report)
                    .await;
            }
            if registry::has_valid_ipv6(&d.ipv6_address) && !d.hostname.is_empty() && !d.zone.is_empty() {
                self.repair_one(dns.as_ref(), &dns_cfg, "AAAA", &d.mac, &d.hostname, &d.zone, &d.ipv6_address, &mut report)
                    .await;
            }
        }

        let identities = identity::Entity::find()
            .filter(identity::Column::DnsRecordSynced.eq(true))
            .all(&self.conn)
            .await
            .context("loading identities")?;
        for i in &identities {
            if !registry::has_valid_ip(&i.ip_address) || i.synced_hostname.is_empty() || i.zone.is_empty() {
                continue;
            }
            self.repair_one(dns.as_ref(), &dns_cfg, "A", "", &i.synced_hostname, &i.zone, &i.ip_address, &mut report)
                .await;
        }

        Ok(report)
    }

    /// Checks and, if needed, recreates the single address record for the
    /// device identified by `mac`, the same way [`Engine::repair_records`]
    /// does for every synced device. Used by the per-device "repair" action
    /// so an admin who's noticed one missing record doesn't have to wait
    /// on, or trigger, a full sweep.
    pub async fn repair_device_record(&self, mac: &str) -> Result<()> {
        let _guard = self.run_mutex.lock().await;

        let dev = device::Entity::find()
            .filter(device::Column::Mac.eq(mac))
            .one(&self.conn)
            .await
            .context("loading device")?
            .ok_or_else(|| anyhow::anyhow!("loading device: not found"))?;
        if !dev.dns_record_synced || dev.excluded || dev.identity_id.is_some() {
            anyhow::bail!("device has no published DNS record to repair");
        }
        if !registry::has_valid_ip(&dev.ip_address) || dev.hostname.is_empty() || dev.zone.is_empty() {
            anyhow::bail!("device has no address record to repair");
        }

        let dns_cfg = settings::load_technitium(&self.conn, &self.secret_key, &self.cfg)
            .await
            .context("loading technitium settings")?;
        let dns = (self.new_dns_client)(&dns_cfg);

        let mut report = RecordsReport::default();
        self.repair_one(dns.as_ref(), &dns_cfg, "A", &dev.mac, &dev.hostname, &dev.zone, &dev.ip_address, &mut report)
            .await;
        if registry::has_valid_ipv6(&dev.ipv6_address) {
            self.repair_one(dns.as_ref(), &dns_cfg, "AAAA", &dev.mac, &dev.hostname, &dev.zone, &dev.ipv6_address, &mut report)
                .await;
        }
        if !report.errors.is_empty() {
            anyhow::bail!(report.errors.join("; "));
        }
        if report.fixed.is_empty() {
            return Err(ErrNothingToRepair.into());
        }
        Ok(())
    }

    /// Checks the single address record at hostname.zone against
    /// Technitium's live state, recreating it if missing or pointed at the
    /// wrong address, and appends the outcome to `report`.
    #[allow(clippy::too_many_arguments)]
    async fn repair_one(
        &self,
        dns: &dyn DnsClient,
        dns_cfg: &TechnitiumConfig,
        record_type: &str,
        mac: &str,
        hostname: &str,
        zone: &str,
        ip: &str,
        report: &mut RecordsReport,
    ) {
        report.checked += 1;
        let name = fqdn(hostname, zone);

        let records = match dns.get_records(&name, zone, false).await {
            Ok(r) => r,
            Err(e) if technitium::is_no_zone_error(&e) => vec![],
            Err(e) => {
                report.errors.push(format!("{name}: {e}"));
                return;
            }
        };

        for rec in &records {
            if rec.r#type.eq_ignore_ascii_case(record_type) && rec.name.trim_end_matches('.').eq_ignore_ascii_case(&name) {
                if let Some(ip_val) = rec.rdata.get("ipAddress").and_then(|v| v.as_str()) {
                    if ip_val == ip {
                        return; // already correct, nothing to do
                    }
                }
            }
        }

        let result = dns
            .add_record(&technitium::AddRecordRequest {
                domain: name.clone(),
                zone: zone.to_string(),
                r#type: record_type.to_string(),
                ttl: dns_cfg.ttl,
                ip_address: ip.to_string(),
                overwrite: true,
                ptr: dns_cfg.create_ptr,
                create_ptr_zone: dns_cfg.create_ptr,
                ..Default::default()
            })
            .await;
        self.repair_event(mac, &name, ip, result.as_ref().err()).await;
        match result {
            Err(e) => report.errors.push(format!("{name} -> {ip}: {e}")),
            Ok(()) => report.fixed.push(format!("{name} -> {ip}")),
        }
    }

    async fn repair_event(&self, mac: &str, name: &str, ip: &str, apply_err: Option<&anyhow::Error>) {
        let mut detail = format!("recreated {name} -> {ip}");
        if let Some(e) = apply_err {
            tracing::error!(mac = %mac, name = %name, ip = %ip, error = %e, "failed to repair DNS record");
            detail += &format!(": {e}");
        } else {
            tracing::info!(mac = %mac, name = %name, ip = %ip, "repaired DNS record");
        }
        let event = sync_event::ActiveModel {
            mac: sea_orm::ActiveValue::Set(mac.to_string()),
            action: sea_orm::ActiveValue::Set(sync_event::SyncEventAction::Repair),
            detail: sea_orm::ActiveValue::Set(detail),
            success: sea_orm::ActiveValue::Set(apply_err.is_none()),
            actor: sea_orm::ActiveValue::Set(crate::db::SYSTEM_ACTOR.to_string()),
            created_at: sea_orm::ActiveValue::Set(Utc::now()),
            ..Default::default()
        };
        if let Err(e) = event.insert(&self.conn).await {
            tracing::error!(error = %e, "failed to record sync event");
        }
    }
}
