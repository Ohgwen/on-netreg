use std::collections::HashMap;

use anyhow::{Context, Result};
use chrono::Utc;
use sea_orm::entity::prelude::*;

use crate::config::TechnitiumConfig;
use crate::db::{device, device_alias, sync_event};
use crate::technitium;

use super::engine::{DnsClient, Engine};
use super::fqdn;

impl Engine {
    /// Runs after devices and identities. Each DeviceAlias should exist in
    /// DNS as a CNAME label.alias_zone -> hostname.device_zone (the alias
    /// zone is the device's own unless the alias pins another) exactly
    /// while its device has a confirmed A record; otherwise it should not
    /// exist. The alias row's synced_* fields say what is in DNS now, so
    /// any difference between that and the desired state is resolved by
    /// removing the old CNAME and then adding the new one.
    pub(crate) async fn sync_aliases(&self, dns: &dyn DnsClient, dns_cfg: &TechnitiumConfig) -> Result<()> {
        let aliases = device_alias::Entity::find()
            .all(&self.conn)
            .await
            .context("loading aliases")?;
        if aliases.is_empty() {
            return Ok(());
        }

        let ids: Vec<u32> = aliases.iter().map(|a| a.device_id).collect();
        let devices = device::Entity::find()
            .filter(device::Column::Id.is_in(ids))
            .all(&self.conn)
            .await
            .context("loading alias devices")?;
        let device_by_id: HashMap<u32, device::Model> = devices.into_iter().map(|d| (d.id, d)).collect();

        for a in aliases {
            let mut a: device_alias::ActiveModel = a.into();
            let device_id: u32 = *a.device_id.as_ref();
            let dev = device_by_id.get(&device_id);

            let present = dev.map(|d| d.dns_record_synced && !d.excluded && !d.zone.is_empty()).unwrap_or(false);
            let (mut name, mut target, mut zone) = (String::new(), String::new(), String::new());
            if present {
                let dev = dev.unwrap();
                let alias_zone: &str = a.zone.as_ref();
                zone = if !alias_zone.is_empty() { alias_zone.to_string() } else { dev.zone.clone() };
                let label: &str = a.label.as_ref();
                name = fqdn(label, &zone);
                target = fqdn(&dev.hostname, &dev.zone);
            }

            let synced: bool = *a.synced.as_ref();
            let synced_name: String = a.synced_name.as_ref().clone();
            let synced_target: String = a.synced_target.as_ref().clone();
            let dev_mac = dev.map(|d| d.mac.clone()).unwrap_or_default();

            if synced && (!present || name != synced_name || target != synced_target) {
                let old_zone: String = a.synced_zone.as_ref().clone();
                let result = dns
                    .delete_record(&technitium::DeleteRecordRequest {
                        domain: synced_name.clone(),
                        zone: old_zone,
                        r#type: "CNAME".to_string(),
                        ..Default::default()
                    })
                    .await;
                if let Err(e) = &result {
                    if !record_already_gone(e) {
                        self.alias_event(&dev_mac, "delete", &synced_name, &synced_target, Some(e)).await;
                        a.last_sync_error = sea_orm::ActiveValue::Set(e.to_string());
                        a.update(&self.conn).await?;
                        continue;
                    }
                }
                self.alias_event(&dev_mac, "delete", &synced_name, &synced_target, None).await;
                a.synced = sea_orm::ActiveValue::Set(false);
                a.synced_name = sea_orm::ActiveValue::Set(String::new());
                a.synced_target = sea_orm::ActiveValue::Set(String::new());
                a.synced_zone = sea_orm::ActiveValue::Set(String::new());
            }

            if dev.is_none() {
                // The device is gone (forgotten); its alias goes with it.
                device_alias::Entity::delete_by_id(*a.id.as_ref()).exec(&self.conn).await?;
                continue;
            }

            a.last_sync_error = sea_orm::ActiveValue::Set(String::new());
            let still_unsynced = !*a.synced.as_ref();
            if present && still_unsynced {
                let result = dns
                    .add_record(&technitium::AddRecordRequest {
                        domain: name.clone(),
                        zone: zone.clone(),
                        r#type: "CNAME".to_string(),
                        ttl: dns_cfg.ttl,
                        cname: target.clone(),
                        overwrite: true,
                        ..Default::default()
                    })
                    .await;
                self.alias_event(&dev_mac, "create", &name, &target, result.as_ref().err()).await;
                match result {
                    Err(e) => a.last_sync_error = sea_orm::ActiveValue::Set(e.to_string()),
                    Ok(()) => {
                        a.synced = sea_orm::ActiveValue::Set(true);
                        a.synced_name = sea_orm::ActiveValue::Set(name);
                        a.synced_target = sea_orm::ActiveValue::Set(target);
                        a.synced_zone = sea_orm::ActiveValue::Set(zone);
                    }
                }
            }
            a.update(&self.conn).await?;
        }
        Ok(())
    }

    async fn alias_event(&self, mac: &str, kind: &str, name: &str, target: &str, apply_err: Option<&anyhow::Error>) {
        let mut detail = format!("CNAME {name} -> {target}");
        if let Some(e) = apply_err {
            tracing::error!(mac = %mac, kind = %kind, name = %name, error = %e, "failed to apply CNAME change");
            detail += &format!(": {e}");
        }
        let action = match kind {
            "create" => sync_event::SyncEventAction::Create,
            "delete" => sync_event::SyncEventAction::Delete,
            _ => sync_event::SyncEventAction::Alias,
        };
        let event = sync_event::ActiveModel {
            mac: sea_orm::ActiveValue::Set(mac.to_string()),
            action: sea_orm::ActiveValue::Set(action),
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

/// Reports whether a delete failed only because the record isn't there
/// (e.g. removed by hand in Technitium), which is the state the delete was
/// after anyway.
fn record_already_gone(err: &anyhow::Error) -> bool {
    let s = err.to_string().to_lowercase();
    s.contains("no such") || s.contains("not exist") || s.contains("not found")
}
