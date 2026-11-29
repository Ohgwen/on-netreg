use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use chrono::Utc;
use sea_orm::entity::prelude::*;
use sea_orm::{QueryOrder, TransactionTrait};
use tracing::warn;

use crate::config::TechnitiumConfig;
use crate::db::{device, identity, identity_member, AppSettings, Identity};
use crate::registry::{self, MemberState};
use crate::technitium;

use super::engine::{DnsClient, Engine, DNS_VERIFY_TIMEOUT, LIVENESS_TIMEOUT};
use super::fqdn;

impl Engine {
    /// Runs once per cycle, after every controller's per-MAC devices have
    /// been synced. For each Identity it picks whichever member MAC should
    /// currently back the shared DNS record ([`registry::select_active`])
    /// and applies whatever create/update/delete is needed to match,
    /// reusing the same apply_changes/SyncEvent machinery as per-device
    /// sync. A successful create/update is followed by a DNS lookup
    /// against the configured verification DNS server (or the Technitium
    /// server itself, if none is set), confirming the record actually
    /// resolves as expected.
    pub(crate) async fn sync_identities(
        &self,
        dns: &dyn DnsClient,
        dns_cfg: &TechnitiumConfig,
        app_settings: &AppSettings,
    ) -> Result<()> {
        let identities = identity::Entity::find()
            .all(&self.conn)
            .await
            .context("loading identities")?;
        if identities.is_empty() {
            return Ok(());
        }

        let members = identity_member::Entity::find()
            .order_by_asc(identity_member::Column::Priority)
            .all(&self.conn)
            .await
            .context("loading identity members")?;
        let mut members_by_identity: HashMap<i32, Vec<identity_member::Model>> = HashMap::new();
        let mut member_macs = Vec::with_capacity(members.len());
        for m in members {
            member_macs.push(m.mac.clone());
            members_by_identity.entry(m.identity_id).or_default().push(m);
        }

        let device_rows = if member_macs.is_empty() {
            vec![]
        } else {
            device::Entity::find()
                .filter(device::Column::Mac.is_in(member_macs))
                .all(&self.conn)
                .await
                .context("loading identity member devices")?
        };
        let device_by_mac: HashMap<String, device::Model> =
            device_rows.into_iter().map(|d| (d.mac.clone(), d)).collect();

        let fresh_window_secs = 2 * app_settings.poll_interval_secs;
        let fresh_window = if fresh_window_secs > 0 {
            chrono::Duration::seconds(fresh_window_secs)
        } else {
            chrono::Duration::seconds(2 * 60)
        };

        let dns_host = if !dns_cfg.verify_dns_server.is_empty() {
            dns_cfg.verify_dns_server.clone()
        } else {
            technitium::host_from_base_url(&dns_cfg.base_url)
        };
        let now = Utc::now();

        // Precompute liveness for every candidate IP up front so the
        // selection logic itself stays a synchronous, pure function.
        let candidate_ips: HashSet<String> = members_by_identity
            .values()
            .flatten()
            .filter_map(|m| device_by_mac.get(&m.mac))
            .map(|d| d.ip_address.clone())
            .filter(|ip| !ip.is_empty())
            .collect();
        let liveness = self.liveness_map(&candidate_ips).await;
        let is_alive = |ip: &str| *liveness.get(ip).unwrap_or(&false);

        let mut changes = Vec::new();
        struct Pending {
            ident: identity::Model,
            outcome_key: String,
        }
        let mut updates: Vec<Pending> = Vec::with_capacity(identities.len());

        for ident in identities {
            if ident.excluded {
                updates.push(Pending { ident, outcome_key: String::new() });
                continue;
            }

            let mut member_states: Vec<MemberState> = members_by_identity
                .get(&ident.id)
                .into_iter()
                .flatten()
                .filter_map(|m| {
                    device_by_mac.get(&m.mac).map(|dev| MemberState {
                        mac: dev.mac.clone(),
                        ip_address: dev.ip_address.clone(),
                        last_seen: dev.last_seen,
                        priority: m.priority,
                    })
                })
                .collect();
            member_states.sort_by_key(|m| m.priority);

            let (active, fell_back) = registry::select_active(now, &member_states, fresh_window, is_alive);
            if fell_back {
                if let Some(a) = &active {
                    warn!(identity = %ident.name, mac = %a.mac, "identity: no member passed liveness check, using highest-priority fresh candidate anyway");
                }
            }

            let hostname = ident.effective_hostname().to_string();
            let (change, next, outcome_key) = identity_change(&ident, active.as_ref(), &hostname);
            if let Some(change) = change {
                changes.push(change);
            }
            updates.push(Pending { ident: next, outcome_key });
        }

        let outcomes = self.apply_changes(dns, dns_cfg, &changes).await;

        for u in updates.iter_mut() {
            if u.outcome_key.is_empty() {
                continue;
            }
            let Some(outcome) = outcomes.get(&(u.outcome_key.clone(), "A".to_string())) else { continue };
            u.ident.dns_record_synced = outcome.synced;
            u.ident.last_sync_error = outcome.err_msg.clone();

            if outcome.synced && outcome.err_msg.is_empty() {
                let target = fqdn(u.ident.effective_hostname(), &u.ident.zone);
                let verify_result = self
                    .verify_dns
                    .verify(&dns_host, &target, &u.ident.ip_address, DNS_VERIFY_TIMEOUT)
                    .await;
                u.ident.last_verified_at = Some(Utc::now());
                match verify_result {
                    Err(e) => {
                        u.ident.last_verify_error = e.to_string();
                        warn!(identity = %u.ident.name, fqdn = %target, error = %e, "identity DNS verification failed");
                    }
                    Ok(()) => u.ident.last_verify_error = String::new(),
                }
            }
        }

        let txn = self.conn.begin().await?;
        for u in updates {
            // See the comment on the equivalent device persist in
            // engine.rs: `Model::into()` alone would issue a no-op update.
            let active: identity::ActiveModel = u.ident.into();
            active.reset_all().update(&txn).await?;
        }
        txn.commit().await?;
        Ok(())
    }

    async fn liveness_map(&self, ips: &HashSet<String>) -> HashMap<String, bool> {
        if let Some(f) = &self.is_alive_override {
            return ips.iter().map(|ip| (ip.clone(), f(ip))).collect();
        }
        let mut map = HashMap::with_capacity(ips.len());
        for ip in ips {
            map.insert(ip.clone(), crate::netcheck::is_alive(ip, LIVENESS_TIMEOUT).await);
        }
        map
    }
}

/// Decides what DNS change (if any) is needed to bring an Identity's record
/// in line with its currently-selected active member, and returns the
/// updated Identity row plus the MAC key to look up the resulting apply
/// outcome under (empty if no change was emitted).
fn identity_change(
    ident: &Identity,
    active: Option<&MemberState>,
    hostname: &str,
) -> (Option<registry::Change>, Identity, String) {
    let mut next = ident.clone();
    let has_record = ident.dns_record_synced;

    let Some(active) = active else {
        if !has_record {
            return (None, next, String::new());
        }
        let change = registry::Change {
            kind: registry::ChangeKind::Delete,
            mac: ident.active_mac.clone(),
            record_type: "A".to_string(),
            previous_hostname: ident.synced_hostname.clone(),
            previous_ip_address: ident.ip_address.clone(),
            previous_zone: ident.zone.clone(),
            ..Default::default()
        };
        let key = ident.active_mac.clone();
        next.active_mac = String::new();
        next.ip_address = String::new();
        next.synced_hostname = String::new();
        return (Some(change), next, key);
    };

    let mac_changed = ident.active_mac != active.mac;
    let ip_changed = ident.ip_address != active.ip_address;
    let hostname_changed = ident.synced_hostname != hostname;

    let change = if !has_record {
        Some(registry::Change {
            kind: registry::ChangeKind::Create,
            mac: active.mac.clone(),
            record_type: "A".to_string(),
            hostname: hostname.to_string(),
            ip_address: active.ip_address.clone(),
            zone: ident.zone.clone(),
            ..Default::default()
        })
    } else if mac_changed || hostname_changed || ip_changed {
        Some(registry::Change {
            kind: registry::ChangeKind::Update,
            mac: active.mac.clone(),
            record_type: "A".to_string(),
            hostname: hostname.to_string(),
            ip_address: active.ip_address.clone(),
            zone: ident.zone.clone(),
            previous_hostname: ident.synced_hostname.clone(),
            previous_ip_address: ident.ip_address.clone(),
            previous_zone: ident.zone.clone(),
        })
    } else {
        None
    };

    next.active_mac = active.mac.clone();
    next.ip_address = active.ip_address.clone();
    next.synced_hostname = hostname.to_string();

    match change {
        Some(c) => {
            let key = active.mac.clone();
            (Some(c), next, key)
        }
        None => (None, next, String::new()),
    }
}

