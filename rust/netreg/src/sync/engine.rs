use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use sea_orm::{Condition, TransactionTrait};
use tokio::sync::{mpsc, Mutex};
use tracing::{error, info, warn};

use crate::config::{self, TechnitiumConfig, UnifiConfig};
use crate::db::{self, device, identity_member, sync_event, Device};
use crate::registry;
use crate::settings;
use crate::technitium;
use crate::unifi::{self, Network, NetworkClient};

use super::{DnsVerifier, PtrLookup, RealPtrLookup, RealVerifier};

/// The subset of the UniFi API client the engine depends on. Defined here
/// so tests can supply a fake.
#[async_trait]
pub trait UnifiClient: Send + Sync {
    async fn fetch_clients(&self) -> Result<Vec<NetworkClient>>;

    /// Implemented by UniFi clients that can list the networks configured
    /// on their controller. Each cycle the engine imports them first, so a
    /// device's subnet can be matched against an up-to-date network list.
    /// `None` means "this client can't list networks" (not an error).
    async fn fetch_networks(&self) -> Result<Option<Vec<Network>>> {
        Ok(None)
    }
}

#[async_trait]
impl UnifiClient for unifi::Api {
    async fn fetch_clients(&self) -> Result<Vec<NetworkClient>> {
        self.fetch_clients().await
    }
    async fn fetch_networks(&self) -> Result<Option<Vec<Network>>> {
        Ok(Some(self.fetch_networks().await?))
    }
}

/// The subset of the Technitium client the engine depends on.
#[async_trait]
pub trait DnsClient: Send + Sync {
    async fn add_record(&self, r: &technitium::AddRecordRequest) -> Result<()>;
    async fn update_record(&self, r: &technitium::UpdateRecordRequest) -> Result<()>;
    async fn delete_record(&self, r: &technitium::DeleteRecordRequest) -> Result<()>;
    async fn set_ptr(&self, ip: &str, name: &str, ttl: i32) -> Result<()>;
    async fn get_records(&self, domain: &str, zone: &str, list_zone: bool) -> Result<Vec<technitium::DnsRecord>>;
}

#[async_trait]
impl DnsClient for technitium::Client {
    async fn add_record(&self, r: &technitium::AddRecordRequest) -> Result<()> {
        self.add_record(r).await
    }
    async fn update_record(&self, r: &technitium::UpdateRecordRequest) -> Result<()> {
        self.update_record(r).await
    }
    async fn delete_record(&self, r: &technitium::DeleteRecordRequest) -> Result<()> {
        self.delete_record(r).await
    }
    async fn set_ptr(&self, ip: &str, name: &str, ttl: i32) -> Result<()> {
        self.set_ptr(ip, name, ttl).await
    }
    async fn get_records(&self, domain: &str, zone: &str, list_zone: bool) -> Result<Vec<technitium::DnsRecord>> {
        self.get_records(domain, zone, list_zone).await
    }
}

pub type NewUnifiClientFn = Box<dyn Fn(&UnifiConfig) -> Result<Arc<dyn UnifiClient>> + Send + Sync>;
pub type NewDnsClientFn = Box<dyn Fn(&TechnitiumConfig) -> Arc<dyn DnsClient> + Send + Sync>;

/// Bounds each per-member ping/TCP liveness probe run during identity sync.
pub(crate) const LIVENESS_TIMEOUT: Duration = Duration::from_secs(2);
/// Bounds the post-write DNS lookup that confirms an identity's record
/// actually resolves as expected.
pub(crate) const DNS_VERIFY_TIMEOUT: Duration = Duration::from_secs(3);

pub struct Engine {
    pub conn: DatabaseConnection,
    pub secret_key: [u8; 32],
    /// The config.yaml/env-loaded config, kept around so every
    /// `settings::load_*` call can overlay it onto the DB/UI-managed
    /// values it loads fresh each cycle -- see `settings::overlay`. The
    /// file itself is never re-read after startup; only the DB side of
    /// each setting is reloaded live.
    pub cfg: config::Config,

    /// Build clients from settings loaded fresh from the DB each cycle (so
    /// edits made in the webapp's Settings pages take effect on the next
    /// tick, no restart required).
    pub new_unifi_client: NewUnifiClientFn,
    pub new_dns_client: NewDnsClientFn,

    /// Overrides the liveness probe used to pick which Identity member
    /// currently backs a shared DNS record. `None` uses the real
    /// ping/TCP-based prober.
    pub is_alive_override: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    pub verify_dns: Arc<dyn DnsVerifier>,
    pub lookup_ptr: Arc<dyn PtrLookup>,

    /// Serializes sync cycles, so a manual "Sync now" never overlaps the
    /// background loop's cycle.
    pub(crate) run_mutex: Mutex<()>,
    /// Carries Kick requests to Run; buffered by one so requests made while
    /// a cycle is running coalesce into a single follow-up cycle.
    kick_tx: mpsc::Sender<()>,
    kick_rx: Mutex<mpsc::Receiver<()>>,
}

impl Engine {
    pub fn new(
        conn: DatabaseConnection,
        secret_key: [u8; 32],
        cfg: config::Config,
        new_unifi_client: NewUnifiClientFn,
        new_dns_client: NewDnsClientFn,
    ) -> Self {
        let (kick_tx, kick_rx) = mpsc::channel(1);
        Engine {
            conn,
            secret_key,
            cfg,
            new_unifi_client,
            new_dns_client,
            is_alive_override: None,
            verify_dns: Arc::new(RealVerifier),
            lookup_ptr: Arc::new(RealPtrLookup),
            run_mutex: Mutex::new(()),
            kick_tx,
            kick_rx: Mutex::new(kick_rx),
        }
    }

    /// Asks [`Engine::run`] to start a sync cycle now instead of at the
    /// next tick, and returns without waiting for it.
    pub fn kick(&self) {
        let _ = self.kick_tx.try_send(());
    }

    #[cfg(test)]
    pub(crate) async fn kick_queue_len(&self) -> usize {
        self.kick_rx.lock().await.len()
    }

    /// Blocks, running one reconciliation cycle immediately and then on
    /// every tick of the configured poll interval, until `shutdown` fires.
    pub async fn run(&self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        self.run_once_logged().await;

        let interval = match settings::load_app(&self.conn, &self.cfg).await {
            Ok(app) if app.poll_interval_secs > 0 => app.poll_interval(),
            _ => config::Config::default().unifi.poll_interval,
        };
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // first tick fires immediately; skip it

        loop {
            let mut kick_rx = self.kick_rx.lock().await;
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return; }
                }
                _ = ticker.tick() => {
                    drop(kick_rx);
                    self.run_once_logged().await;
                }
                _ = kick_rx.recv() => {
                    drop(kick_rx);
                    self.run_once_logged().await;
                }
            }
        }
    }

    async fn run_once_logged(&self) {
        if let Err(e) = self.run_once().await {
            error!(error = %e, "sync cycle failed");
        }
    }

    /// Performs one fetch-reconcile-apply cycle for every enabled UniFi
    /// controller. One controller failing (e.g. unreachable) does not
    /// prevent the others from syncing; their errors are joined and
    /// returned together.
    pub async fn run_once(&self) -> Result<()> {
        let _guard = self.run_mutex.lock().await;

        let app_settings = settings::load_app(&self.conn, &self.cfg).await.context("loading app settings")?;
        let dns_cfg = settings::load_technitium(&self.conn, &self.secret_key, &self.cfg)
            .await
            .context("loading technitium settings")?;
        let dns = (self.new_dns_client)(&dns_cfg);

        let controllers = settings::load_controllers(&self.conn, &self.secret_key, &self.cfg)
            .await
            .context("loading unifi controllers")?;
        if controllers.is_empty() {
            warn!("no enabled unifi controllers configured; nothing to sync");
            return Ok(());
        }

        let mut errs: Vec<anyhow::Error> = Vec::new();
        let mut clients: Vec<(settings::ControllerRuntime, Arc<dyn UnifiClient>)> = Vec::new();
        for ctrl in controllers {
            match (self.new_unifi_client)(&ctrl.config) {
                Ok(client) => {
                    self.import_networks(&ctrl, client.as_ref()).await;
                    clients.push((ctrl, client));
                }
                Err(e) => {
                    error!(controller = %ctrl.name, error = %e, "sync failed for controller");
                    errs.push(anyhow::anyhow!("controller {:?}: creating unifi client: {e}", ctrl.name));
                }
            }
        }

        // Every known network, from any controller or added by hand, is a
        // candidate: a device is placed by its address alone.
        let networks = settings::load_networks(&self.conn)
            .await
            .context("loading networks")?;
        let matcher = registry::NetworkMatcher::new(networks);

        let members = identity_member::Entity::find()
            .all(&self.conn)
            .await
            .context("loading identity members")?;
        let skip_dns: HashSet<String> = members.into_iter().map(|m| m.mac).collect();

        for (ctrl, client) in &clients {
            if let Err(e) = self
                .sync_controller(ctrl, client.as_ref(), &matcher, dns.as_ref(), &dns_cfg, &app_settings, &skip_dns)
                .await
            {
                error!(controller = %ctrl.name, error = %e, "sync failed for controller");
                errs.push(anyhow::anyhow!("controller {:?}: {e}", ctrl.name));
            }
        }

        if let Err(e) = self.sync_identities(dns.as_ref(), &dns_cfg, &app_settings).await {
            error!(error = %e, "syncing identities failed");
            errs.push(anyhow::anyhow!("syncing identities: {e}"));
        }

        if let Err(e) = self.sync_aliases(dns.as_ref(), &dns_cfg).await {
            error!(error = %e, "syncing aliases failed");
            errs.push(anyhow::anyhow!("syncing aliases: {e}"));
        }

        if errs.is_empty() {
            Ok(())
        } else {
            let joined = errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ");
            Err(anyhow::anyhow!(joined))
        }
    }

    /// Refreshes the networks imported from `ctrl`, if its client can list
    /// them. A failure is logged and otherwise ignored: the networks
    /// imported on an earlier cycle are still good enough to place devices.
    async fn import_networks(&self, ctrl: &settings::ControllerRuntime, client: &dyn UnifiClient) {
        let networks = match client.fetch_networks().await {
            Ok(Some(n)) => n,
            Ok(None) => return,
            Err(e) => {
                warn!(controller = %ctrl.name, error = %e, "importing networks failed");
                return;
            }
        };
        if let Err(e) = settings::upsert_networks(&self.conn, ctrl.id, &networks).await {
            warn!(controller = %ctrl.name, error = %e, "importing networks failed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn sync_controller(
        &self,
        ctrl: &settings::ControllerRuntime,
        unifi_client: &dyn UnifiClient,
        matcher: &registry::NetworkMatcher,
        dns: &dyn DnsClient,
        dns_cfg: &TechnitiumConfig,
        app_settings: &db::AppSettings,
        skip_dns: &HashSet<String>,
    ) -> Result<()> {
        let seen = unifi_client.fetch_clients().await.context("fetching clients")?;
        let seen_macs: Vec<String> = seen.iter().map(|c| c.mac.clone()).collect();

        // devices.mac is globally unique, not unique per controller. A MAC
        // seen here may already be registered under a different controller
        // (it roamed, the client was re-added to another site, etc.) --
        // load those rows too, in addition to this controller's own, so
        // reconcile treats them as an existing device to reassign rather
        // than a new one to insert, which would collide with the global
        // unique index.
        let mut cond = Condition::any().add(device::Column::ControllerId.eq(ctrl.id));
        if !seen_macs.is_empty() {
            cond = cond.add(device::Column::Mac.is_in(seen_macs.clone()));
        }
        let existing = device::Entity::find()
            .filter(cond)
            .all(&self.conn)
            .await
            .context("loading existing devices")?;
        let (seen, existing) = claimable_clients(ctrl.id, seen, existing);

        let default_zone = if !ctrl.default_zone.is_empty() {
            ctrl.default_zone.clone()
        } else {
            app_settings.default_zone.clone()
        };

        // The client's subnet, not the network UniFi says it's on, decides
        // its network: UniFi's network_id can be stale or simply wrong.
        let resolver = |c: &NetworkClient| -> registry::NetworkInfo {
            match matcher.r#match(&c.ip, ctrl.id) {
                None => registry::NetworkInfo { zone: default_zone.clone(), ..Default::default() },
                Some(n) => {
                    let zone = if !n.zone.is_empty() { n.zone.clone() } else { default_zone.clone() };
                    registry::NetworkInfo { network_id: Some(n.id), zone, lease_seconds: n.dhcp_lease_time_seconds }
                }
            }
        };

        let dns_config = config::DnsConfig {
            fallback_pattern: app_settings.fallback_pattern.clone(),
            remove_after_absence_days: app_settings.remove_after_absence_days,
        };

        let now = Utc::now();
        let result = registry::reconcile(now, ctrl.id, &existing, &seen, &dns_config, resolver, skip_dns);

        let outcomes = self.apply_changes(dns, dns_cfg, &result.changes).await;

        let mut devices = result.devices;
        for dev in devices.iter_mut() {
            if let Some(outcome) = outcomes.get(&(dev.mac.clone(), "A".to_string())) {
                dev.dns_record_synced = outcome.synced;
                dev.last_sync_error = outcome.err_msg.clone();
            }
            if let Some(outcome) = outcomes.get(&(dev.mac.clone(), "AAAA".to_string())) {
                dev.ipv6_dns_record_synced = outcome.synced;
                dev.ipv6_last_sync_error = outcome.err_msg.clone();
            }
        }

        self.persist(devices).await
    }

    async fn persist(&self, devices: Vec<Device>) -> Result<()> {
        let txn = self.conn.begin().await?;
        for dev in devices {
            let is_new = dev.id == 0;
            // `Model::into()` marks every field `Unchanged`, so an update
            // issued from it would have an empty SET clause; reset_all
            // forces a full-row write, matching GORM's Save() semantics.
            let mut active: device::ActiveModel = dev.into();
            active = active.reset_all();
            if is_new {
                active.id = sea_orm::ActiveValue::NotSet;
                active.insert(&txn).await?;
            } else {
                active.update(&txn).await?;
            }
        }
        txn.commit().await?;
        Ok(())
    }

    pub(crate) async fn apply_changes(
        &self,
        dns: &dyn DnsClient,
        dns_cfg: &TechnitiumConfig,
        changes: &[registry::Change],
    ) -> HashMap<(String, String), ApplyOutcome> {
        let mut outcomes = HashMap::with_capacity(changes.len());

        for change in changes {
            let apply_err = match change.kind {
                registry::ChangeKind::Create => dns
                    .add_record(&technitium::AddRecordRequest {
                        domain: super::fqdn(&change.hostname, &change.zone),
                        zone: change.zone.clone(),
                        r#type: change.record_type.clone(),
                        ttl: dns_cfg.ttl,
                        ip_address: change.ip_address.clone(),
                        overwrite: true,
                        ptr: dns_cfg.create_ptr,
                        create_ptr_zone: dns_cfg.create_ptr,
                        ..Default::default()
                    })
                    .await
                    .err(),
                registry::ChangeKind::Update => dns
                    .update_record(&technitium::UpdateRecordRequest {
                        domain: super::fqdn(&change.previous_hostname, &change.previous_zone),
                        zone: change.previous_zone.clone(),
                        r#type: change.record_type.clone(),
                        ip_address: change.previous_ip_address.clone(),
                        new_domain: super::fqdn(&change.hostname, &change.zone),
                        new_ip_address: change.ip_address.clone(),
                        new_ttl: dns_cfg.ttl,
                        ptr: dns_cfg.create_ptr,
                        create_ptr_zone: dns_cfg.create_ptr,
                        ..Default::default()
                    })
                    .await
                    .err(),
                registry::ChangeKind::Delete => dns
                    .delete_record(&technitium::DeleteRecordRequest {
                        domain: super::fqdn(&change.previous_hostname, &change.previous_zone),
                        zone: change.previous_zone.clone(),
                        r#type: change.record_type.clone(),
                        ip_address: change.previous_ip_address.clone(),
                        ..Default::default()
                    })
                    .await
                    .err(),
            };

            // synced tracks whether a DNS record now exists for this
            // device: true after a successful create/update, false after a
            // successful delete (or a failed create/update). A failed
            // delete is the one exception -- the old record likely still
            // exists, so it's left marked present.
            let mut synced = apply_err.is_none() && change.kind != registry::ChangeKind::Delete;
            let mut err_msg = String::new();
            if let Some(err) = &apply_err {
                err_msg = err.to_string();
                if change.kind == registry::ChangeKind::Delete {
                    synced = true;
                }
                error!(mac = %change.mac, kind = ?change.kind, record_type = %change.record_type, error = %err, "failed to apply DNS change");
            } else {
                info!(mac = %change.mac, kind = ?change.kind, record_type = %change.record_type, hostname = %change.hostname, zone = %change.zone, "applied DNS change");
            }
            outcomes.insert((change.mac.clone(), change.record_type.clone()), ApplyOutcome { synced, err_msg: err_msg.clone() });

            let event = sync_event::ActiveModel {
                mac: sea_orm::ActiveValue::Set(change.mac.clone()),
                action: sea_orm::ActiveValue::Set(change_kind_to_action(change.kind)),
                success: sea_orm::ActiveValue::Set(apply_err.is_none()),
                actor: sea_orm::ActiveValue::Set(db::SYSTEM_ACTOR.to_string()),
                created_at: sea_orm::ActiveValue::Set(Utc::now()),
                detail: sea_orm::ActiveValue::Set(ip_change_detail(change, &err_msg)),
                ..Default::default()
            };
            if let Err(e) = event.insert(&self.conn).await {
                error!(error = %e, "failed to record sync event");
            }
        }

        outcomes
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApplyOutcome {
    pub synced: bool,
    pub err_msg: String,
}

/// Describes what an address-record change did to a device's IP, for the
/// per-device History table: "assigned 10.0.0.5", "10.0.0.4 → 10.0.0.9", or
/// "removed 10.0.0.5". AAAA changes get an "AAAA: " prefix so IPv4/IPv6
/// history stays distinguishable in the same list. A non-empty `err_msg` is
/// appended in parentheses, so failures still show what was attempted.
pub(super) fn ip_change_detail(change: &registry::Change, err_msg: &str) -> String {
    let mut detail = match change.kind {
        registry::ChangeKind::Create => format!("assigned {}", change.ip_address),
        registry::ChangeKind::Update if change.ip_address != change.previous_ip_address => {
            format!("{} \u{2192} {}", change.previous_ip_address, change.ip_address)
        }
        registry::ChangeKind::Update => format!("renamed to {}", super::fqdn(&change.hostname, &change.zone)),
        registry::ChangeKind::Delete => format!("removed {}", change.previous_ip_address),
    };
    if change.record_type == "AAAA" {
        detail = format!("AAAA: {detail}");
    }
    if !err_msg.is_empty() {
        detail = format!("{detail} ({err_msg})");
    }
    detail
}

fn change_kind_to_action(kind: registry::ChangeKind) -> sync_event::SyncEventAction {
    match kind {
        registry::ChangeKind::Create => sync_event::SyncEventAction::Create,
        registry::ChangeKind::Update => sync_event::SyncEventAction::Update,
        registry::ChangeKind::Delete => sync_event::SyncEventAction::Delete,
    }
}

/// Drops the clients (and their device rows) that belong to another
/// controller and that this controller only knows historically. A
/// controller's known-client list (/stat/alluser) keeps every MAC it has
/// ever seen, usually with no IP, so a device that once visited this site
/// but now lives on another would otherwise be reconciled here as "no
/// address": its record deleted, then re-created by its own controller's
/// pass, every cycle. A device moves to this controller only once it's
/// actually connected here.
fn claimable_clients(
    controller_id: i32,
    seen: Vec<NetworkClient>,
    existing: Vec<Device>,
) -> (Vec<NetworkClient>, Vec<Device>) {
    let foreign: HashSet<String> = existing
        .iter()
        .filter(|d| d.controller_id != 0 && d.controller_id != controller_id)
        .map(|d| d.mac.clone())
        .collect();
    if foreign.is_empty() {
        return (seen, existing);
    }

    let mut dropped: HashSet<String> = HashSet::new();
    let mut kept_seen = Vec::with_capacity(seen.len());
    for c in seen {
        if foreign.contains(&c.mac) && !c.online {
            dropped.insert(c.mac.clone());
            continue;
        }
        kept_seen.push(c);
    }
    let kept_existing: Vec<Device> = existing.into_iter().filter(|d| !dropped.contains(&d.mac)).collect();
    (kept_seen, kept_existing)
}
