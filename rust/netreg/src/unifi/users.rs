use anyhow::{Context, Result};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::macaddr;

use super::client::Api;
use super::types::Meta;

#[derive(Debug, Default, Deserialize)]
struct UserResponse {
    #[serde(default)]
    meta: Meta,
    #[serde(default)]
    data: Vec<UserEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct UserEntry {
    #[serde(default, rename = "_id")]
    id: String,
}

impl Api {
    /// Reserves `ip` for the client with the given MAC on the UniFi network
    /// `network_id` (the controller's network _id) -- the same fields the
    /// UniFi UI's "Fixed IP Address" toggle writes. The client record is
    /// created if the controller doesn't know the MAC yet, so a device can
    /// be reserved before it first connects.
    pub async fn set_fixed_ip(&self, mac: &str, ip: &str, network_id: &str) -> Result<()> {
        self.write_user(
            mac,
            json!({"use_fixedip": true, "fixed_ip": ip, "network_id": network_id}),
        )
        .await
    }

    /// Removes any DHCP reservation for the client with the given MAC,
    /// returning it to a dynamic lease. A MAC the controller doesn't know
    /// has nothing to clear.
    pub async fn clear_fixed_ip(&self, mac: &str) -> Result<()> {
        let id = self.user_id(mac).await?;
        if id.is_empty() {
            return Ok(());
        }
        self.put_user(&id, json!({"use_fixedip": false})).await
    }

    /// Sets the client's alias (the name shown in the UniFi UI) for the
    /// client with the given MAC, creating the client record if needed.
    pub async fn set_name(&self, mac: &str, name: &str) -> Result<()> {
        self.write_user(mac, json!({"name": name})).await
    }

    /// Applies fields to the known client with the given MAC, or creates a
    /// client record for it if the controller has none.
    async fn write_user(&self, mac: &str, mut fields: Value) -> Result<()> {
        let id = self.user_id(mac).await?;
        if !id.is_empty() {
            return self.put_user(&id, fields).await;
        }

        fields["mac"] = json!(macaddr::normalize(mac));
        let body = serde_json::to_vec(&fields).context("encoding client update")?;
        let resp = self
            .do_request(Method::POST, "/rest/user", Some(body))
            .await
            .with_context(|| format!("creating client {mac}"))?;
        check_meta(&resp, "/rest/user")
    }

    async fn put_user(&self, id: &str, fields: Value) -> Result<()> {
        let body = serde_json::to_vec(&fields).context("encoding client update")?;
        let path = format!("/rest/user/{id}");
        let resp = self
            .do_request(Method::PUT, &path, Some(body))
            .await
            .with_context(|| format!("updating client {id}"))?;
        check_meta(&resp, &path)
    }

    /// Returns the controller's _id for the known client with the given
    /// MAC, or "" if the controller has no record of it.
    /// NOTE: controllers have been seen to answer an unknown MAC with
    /// either an empty data list or an api.err.UnknownUser error; both are
    /// treated as "not found". Not confirmed across firmware versions.
    async fn user_id(&self, mac: &str) -> Result<String> {
        let path = format!("/stat/user/{}", macaddr::normalize(mac));
        let body = match self.do_request(Method::GET, &path, None).await {
            Ok(b) => b,
            Err(e) if e.to_string().contains("UnknownUser") => return Ok(String::new()),
            Err(e) => return Err(e).with_context(|| format!("looking up client {mac}")),
        };
        let parsed: UserResponse =
            serde_json::from_slice(&body).with_context(|| format!("decoding response from {path}"))?;
        Ok(parsed.data.into_iter().next().map(|e| e.id).unwrap_or_default())
    }
}

fn check_meta(body: &[u8], path: &str) -> Result<()> {
    let parsed: UserResponse =
        serde_json::from_slice(body).with_context(|| format!("decoding response from {path}"))?;
    if !parsed.meta.rc.is_empty() && parsed.meta.rc != "ok" {
        anyhow::bail!("unifi API error from {path}: {}", parsed.meta.msg);
    }
    Ok(())
}
