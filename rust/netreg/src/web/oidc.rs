//! Login via a generic OIDC provider (authorization code + PKCE). Any user
//! who successfully authenticates gets access to the dashboard; access to
//! the admin-only Settings area additionally requires membership in a
//! configured group claim (see [`crate::config::OidcConfig::admin_group`]).

use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect};
use axum_extra::extract::cookie::PrivateCookieJar;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::reqwest::async_http_client;
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde::Deserialize;
use serde_json::Value;

use crate::config::OidcConfig;
use crate::session::Session;
use crate::web::AppState;

pub struct Authenticator {
    client: CoreClient,
    scopes: Vec<Scope>,
    groups_claim: String,
    admin_group: String,
}

impl Authenticator {
    pub async fn new(cfg: &OidcConfig) -> Result<Self> {
        let issuer = IssuerUrl::new(cfg.issuer_url.clone()).context("parsing oidc.issuer_url")?;
        let metadata = CoreProviderMetadata::discover_async(issuer, async_http_client)
            .await
            .context("discovering OIDC provider")?;

        let client_secret = if cfg.client_secret.is_empty() {
            None
        } else {
            Some(ClientSecret::new(cfg.client_secret.clone()))
        };
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(cfg.client_id.clone()),
            client_secret,
        )
        .set_redirect_uri(RedirectUrl::new(cfg.redirect_url.clone()).context("parsing oidc.redirect_url")?);

        let groups_claim = if cfg.groups_claim.is_empty() {
            "groups".to_string()
        } else {
            cfg.groups_claim.clone()
        };
        let scopes = if cfg.scopes.is_empty() {
            vec![Scope::new("openid".into()), Scope::new("profile".into()), Scope::new("email".into())]
        } else {
            cfg.scopes.iter().cloned().map(Scope::new).collect()
        };

        Ok(Authenticator { client, scopes, groups_claim, admin_group: cfg.admin_group.clone() })
    }
}

pub async fn login(State(st): State<AppState>, jar: PrivateCookieJar) -> impl IntoResponse {
    let Some(auth) = &st.authenticator else {
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "OIDC is not configured").into_response();
    };

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let mut req = auth.client.authorize_url(
        CoreAuthenticationFlow::AuthorizationCode,
        CsrfToken::new_random,
        Nonce::new_random,
    );
    for scope in &auth.scopes {
        req = req.add_scope(scope.clone());
    }
    let (auth_url, csrf_token, nonce) = req.set_pkce_challenge(pkce_challenge).url();

    let mut session = Session::from_jar(&jar);
    session.oauth_state = Some(format!("{}\u{0}{}", csrf_token.secret(), nonce.secret()));
    session.pkce_verifier = Some(pkce_verifier.secret().clone());
    let jar = session.save(jar);

    (jar, Redirect::to(auth_url.as_str())).into_response()
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: String,
}

pub async fn callback(
    State(st): State<AppState>,
    jar: PrivateCookieJar,
    Query(q): Query<CallbackQuery>,
) -> impl IntoResponse {
    let Some(auth) = &st.authenticator else {
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "OIDC is not configured".to_string()).into_response();
    };

    let mut session = Session::from_jar(&jar);
    let Some(saved) = session.oauth_state.take() else {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid oauth state".to_string()).into_response();
    };
    let Some((want_state, want_nonce)) = saved.split_once('\u{0}') else {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid oauth state".to_string()).into_response();
    };
    if q.state.is_empty() || q.state != want_state {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid oauth state".to_string()).into_response();
    }
    let Some(verifier) = session.pkce_verifier.take() else {
        return (axum::http::StatusCode::BAD_REQUEST, "invalid oauth state".to_string()).into_response();
    };

    let token_response = match auth
        .client
        .exchange_code(AuthorizationCode::new(q.code))
        .set_pkce_verifier(PkceCodeVerifier::new(verifier))
        .request_async(async_http_client)
        .await
    {
        Ok(t) => t,
        Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, format!("token exchange failed: {e}")).into_response(),
    };

    let Some(id_token) = token_response.extra_fields().id_token() else {
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "no id_token in token response".to_string()).into_response();
    };
    let claims = match id_token.claims(&auth.client.id_token_verifier(), &Nonce::new(want_nonce.to_string())) {
        Ok(c) => c,
        Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, format!("id token verification failed: {e}")).into_response(),
    };

    let email = claims.email().map(|e| e.as_str().to_string()).unwrap_or_default();
    let name = claims.name().and_then(|n| n.get(None)).map(|n| n.as_str().to_string()).unwrap_or_default();
    let subject = claims.subject().as_str().to_string();

    let raw_claims = decode_jwt_claims(&id_token_jwt_string(id_token)).unwrap_or_default();
    let groups = extract_groups(&raw_claims, &auth.groups_claim);
    let is_admin = auth.admin_group.is_empty() || groups.iter().any(|g| g == &auth.admin_group);

    let user = if !email.is_empty() {
        email
    } else if !name.is_empty() {
        name
    } else {
        subject
    };

    session.authenticated = true;
    session.user = user;
    session.is_admin = is_admin;
    let jar = session.save(jar);

    (jar, Redirect::to("/")).into_response()
}

pub async fn logout(jar: PrivateCookieJar) -> impl IntoResponse {
    let jar = Session::clear(jar);
    (jar, Redirect::to("/"))
}

/// Re-serializes an ID token back to its original compact JWT string (the
/// `IdToken` type's `Serialize` impl is exactly this), so the raw claims
/// (including non-standard ones like a custom groups claim) can be read
/// without needing to thread a custom `AdditionalClaims` type through the
/// whole client.
fn id_token_jwt_string<T: serde::Serialize>(id_token: &T) -> String {
    match serde_json::to_value(id_token) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

/// Decodes a compact JWT's payload segment into raw JSON, without verifying
/// the signature (already verified by the caller via the typed claims).
fn decode_jwt_claims(jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Looks up `claim_name` in `raw_claims` and normalizes it to a string
/// list: OIDC providers variously report group membership as a JSON array
/// of strings or, for a single group, a bare string.
fn extract_groups(raw_claims: &Value, claim_name: &str) -> Vec<String> {
    let map: &serde_json::Map<String, Value> = match raw_claims.as_object() {
        Some(m) => m,
        None => return vec![],
    };
    match map.get(claim_name) {
        Some(Value::Array(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => vec![],
    }
}

/// Extracts the display name/email of the logged-in user from the session,
/// or "" if unauthenticated. The HashMap-based flatten trick in [`Session`]
/// means this is cheap (no DB lookup).
pub fn current_user(session: &Session) -> String {
    if session.authenticated {
        session.user.clone()
    } else {
        String::new()
    }
}

pub fn current_user_is_admin(session: &Session) -> bool {
    session.authenticated && session.is_admin
}

