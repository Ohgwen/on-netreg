use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use sea_orm::entity::prelude::*;

use crate::db::{device, identity, sync_event};
use crate::registry;
use crate::settings;
use crate::technitium;

use super::engine::Engine;
use super::fqdn;

/// Bounds each reverse lookup made while repairing PTRs.
const PTR_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// Summarizes a [`Engine::repair_ptrs`] run.
#[derive(Debug, Default)]
pub struct PtrReport {
    /// How many published addresses had their PTR looked up.
    pub checked: i32,
    /// The "ip -> name" PTRs that were rewritten.
    pub fixed: Vec<String>,
    /// Addresses more than one published name claims; their PTR is left
    /// alone since there's no single right answer.
    pub conflicts: Vec<String>,
    /// Lookups or writes that failed.
    pub errors: Vec<String>,
}

impl Engine {
    /// Points the reverse (PTR) record of every published address at the
    /// name netreg currently publishes for it. PTRs are only written when
    /// they differ, so a run over a healthy zone makes no changes. It
    /// covers records renamed before updates carried the PTR along, and
    /// any reverse entry edited by hand.
    pub async fn repair_ptrs(&self) -> Result<PtrReport> {
        let _guard = self.run_mutex.lock().await;
        let mut report = PtrReport::default();

        let dns_cfg = settings::load_technitium(&self.conn, &self.secret_key, &self.cfg)
            .await
            .context("loading technitium settings")?;
        let dns = (self.new_dns_client)(&dns_cfg);
        let dns_host = if !dns_cfg.verify_dns_server.is_empty() {
            dns_cfg.verify_dns_server.clone()
        } else {
            technitium::host_from_base_url(&dns_cfg.base_url)
        };

        let names = self.published_names().await?;
        let mut ips: Vec<&String> = names.keys().collect();
        ips.sort();

        for ip in ips {
            let claimants = &names[ip];
            if claimants.len() > 1 {
                report.conflicts.push(format!("{ip} ({})", claimants.join(", ")));
                continue;
            }
            let want = &claimants[0];

            report.checked += 1;
            let current = match self.lookup_ptr.lookup(&dns_host, ip, PTR_LOOKUP_TIMEOUT).await {
                Ok(c) => c,
                Err(e) => {
                    report.errors.push(e.to_string());
                    continue;
                }
            };
            if current.len() == 1 && current[0].eq_ignore_ascii_case(want) {
                continue;
            }

            let result = dns.set_ptr(ip, want, dns_cfg.ttl).await;
            self.ptr_event(ip, want, &current, result.as_ref().err()).await;
            match result {
                Err(e) => {
                    report.errors.push(format!("{ip} -> {want}: {e}"));
                    continue;
                }
                Ok(()) => report.fixed.push(format!("{ip} -> {want}")),
            }
        }
        Ok(report)
    }

    /// Maps each address netreg has a confirmed A record for to the FQDN(s)
    /// published at it: device records plus identities' shared ones.
    async fn published_names(&self) -> Result<HashMap<String, Vec<String>>> {
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        let mut add = |ip: &str, label: &str, zone: &str| {
            if !registry::has_valid_ip(ip) || label.is_empty() || zone.is_empty() {
                return;
            }
            out.entry(ip.to_string()).or_default().push(fqdn(label, zone));
        };

        let devices = device::Entity::find()
            .filter(device::Column::DnsRecordSynced.eq(true))
            .filter(device::Column::Excluded.eq(false))
            .filter(device::Column::IdentityId.is_null())
            .all(&self.conn)
            .await
            .context("loading devices")?;
        for d in &devices {
            // Hostname, not effective_hostname: it's the name actually in DNS.
            add(&d.ip_address, &d.hostname, &d.zone);
        }

        let identities = identity::Entity::find()
            .filter(identity::Column::DnsRecordSynced.eq(true))
            .all(&self.conn)
            .await
            .context("loading identities")?;
        for i in &identities {
            add(&i.ip_address, &i.synced_hostname, &i.zone);
        }
        Ok(out)
    }

    async fn ptr_event(&self, ip: &str, name: &str, previous: &[String], apply_err: Option<&anyhow::Error>) {
        let mut detail = format!("PTR {ip} -> {name}");
        if !previous.is_empty() {
            detail += &format!(" (was {})", previous.join(", "));
        }
        if let Some(e) = apply_err {
            tracing::error!(ip = %ip, name = %name, error = %e, "failed to repair PTR");
            detail += &format!(": {e}");
        }
        let event = sync_event::ActiveModel {
            action: sea_orm::ActiveValue::Set(sync_event::SyncEventAction::Ptr),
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
