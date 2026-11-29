//! A client for the UniFi OS local Network API (UDM, UDM-Pro, Cloud
//! Gateway) used to fetch the current client list.

use std::sync::Mutex;

use anyhow::{anyhow, Context, Result};
use reqwest::{Client, Method, StatusCode};

use crate::config::UnifiConfig;

use super::types::LoginRequest;

/// A session-authenticated client for one UniFi OS console.
pub struct Api {
    base_url: String,
    pub(super) site: String,
    username: String,
    password: String,
    /// Also pull in the controller's own infrastructure devices (APs,
    /// switches, gateways) alongside its clients -- see
    /// [`Api::fetch_devices`].
    pub(super) sync_devices: bool,

    http: Client,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    csrf_token: String,
    logged_in: bool,
}

impl Api {
    pub fn new(cfg: &UnifiConfig) -> Result<Self> {
        let mut builder = Client::builder().cookie_store(true);
        if cfg.insecure_skip_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder.build().context("creating http client")?;

        Ok(Api {
            base_url: cfg.base_url.trim_end_matches('/').to_string(),
            site: cfg.site.clone(),
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            sync_devices: cfg.sync_devices,
            http,
            state: Mutex::new(State::default()),
        })
    }

    /// Performs the UniFi OS auth flow and stores the CSRF token for
    /// subsequent requests. It does not support 2FA-enabled accounts; use a
    /// dedicated local admin account without 2FA for this integration.
    async fn login(&self) -> Result<()> {
        let body = LoginRequest {
            username: self.username.clone(),
            password: self.password.clone(),
            remember: true,
        };

        let resp = self
            .http
            .post(format!("{}/api/auth/login", self.base_url))
            .json(&body)
            .send()
            .await
            .context("login request")?;

        if resp.status().as_u16() == 499 {
            anyhow::bail!(
                "unifi login requires 2FA, which this client does not support; use an account without 2FA"
            );
        }
        if resp.status() != StatusCode::OK {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("unifi login failed: {status}: {body}");
        }

        let mut csrf = String::new();
        if let Some(v) = resp.headers().get("X-CSRF-Token") {
            csrf = v.to_str().unwrap_or_default().to_string();
        } else if let Some(v) = resp.headers().get("X-Updated-CSRF-Token") {
            csrf = v.to_str().unwrap_or_default().to_string();
        }

        let mut state = self.state.lock().unwrap();
        if !csrf.is_empty() {
            state.csrf_token = csrf;
        }
        state.logged_in = true;
        Ok(())
    }

    /// Executes an authenticated request against the UniFi Network API,
    /// logging in first if necessary and retrying once after a fresh login
    /// on a 401 (expired session).
    pub(super) async fn do_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let needs_login = !self.state.lock().unwrap().logged_in;
        if needs_login {
            self.login().await?;
        }

        let (mut resp_body, mut status) = self.do_once(&method, path, body.clone()).await?;
        if status == StatusCode::UNAUTHORIZED {
            self.login().await?;
            (resp_body, status) = self.do_once(&method, path, body).await?;
        }
        if !status.is_success() {
            anyhow::bail!(
                "unifi API request to {path} failed: status {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&resp_body)
            );
        }
        Ok(resp_body)
    }

    async fn do_once(
        &self,
        method: &Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(Vec<u8>, StatusCode)> {
        let url = format!(
            "{}/proxy/network/api/s/{}{}",
            self.base_url, self.site, path
        );
        let mut req = self.http.request(method.clone(), url);
        if let Some(b) = &body {
            req = req.header("Content-Type", "application/json").body(b.clone());
        }
        let csrf = self.state.lock().unwrap().csrf_token.clone();
        if !csrf.is_empty() {
            req = req.header("X-CSRF-Token", csrf);
        }

        let resp = req.send().await.context("request")?;

        if let Some(v) = resp.headers().get("X-Updated-CSRF-Token") {
            if let Ok(v) = v.to_str() {
                self.state.lock().unwrap().csrf_token = v.to_string();
            }
        }

        let status = resp.status();
        let body = resp.bytes().await.context("reading response body")?.to_vec();
        Ok((body, status))
    }

    pub(super) fn error_contains(err: &anyhow::Error, needle: &str) -> bool {
        err.to_string().contains(needle)
    }
}

/// Builds a new UniFi API client. Returned boxed as `Result` so it matches
/// the async-fallible constructor shape used throughout the sync engine.
pub fn new(cfg: &UnifiConfig) -> Result<Api> {
    Api::new(cfg).map_err(|e| anyhow!(e))
}
