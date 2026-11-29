//! Login via a generic OIDC provider (authorization code + PKCE), plus the
//! three OIDC logout mechanisms: RP-initiated logout (local "Log out" also
//! ends the IdP's session), front-channel logout (an IdP-initiated iframe
//! GET when the user logs out elsewhere), and back-channel logout (an
//! IdP-initiated server-to-server POST, no browser involved at all). Any
//! user who successfully authenticates gets access to the dashboard; access
//! to the admin-only Settings area additionally requires membership in a
//! configured group claim (see [`crate::config::OidcConfig::admin_group`]).
//!
//! Front-channel and back-channel logout both need to revoke a session with
//! no reliable access to its browser cookie (a cross-site iframe load won't
//! carry a `SameSite=Lax` cookie, and a back-channel POST has no cookie at
//! all) -- see [`crate::oidc_sessions`] for the server-side session record,
//! keyed by the IdP's `sid` claim, that makes this possible.

use anyhow::{Context, Result};
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use axum_extra::extract::cookie::PrivateCookieJar;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreIdToken, CoreJsonWebKeySet, CoreJwsSigningAlgorithm};
use openidconnect::reqwest::async_http_client;
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndSessionUrl, IssuerUrl, JsonWebKey, LogoutRequest, Nonce,
    PkceCodeChallenge, PkceCodeVerifier, PostLogoutRedirectUrl, ProviderMetadataWithLogout, RedirectUrl, Scope,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::OidcConfig;
use crate::session::Session;
use crate::web::AppState;

pub struct Authenticator {
    client: CoreClient,
    scopes: Vec<Scope>,
    end_session_endpoint: Option<EndSessionUrl>,
    jwks: CoreJsonWebKeySet,
}

impl Authenticator {
    pub async fn new(cfg: &OidcConfig) -> Result<Self> {
        let issuer = IssuerUrl::new(cfg.issuer_url.clone()).context("parsing oidc.issuer_url")?;
        let metadata = ProviderMetadataWithLogout::discover_async(issuer, async_http_client)
            .await
            .context("discovering OIDC provider")?;
        let end_session_endpoint = metadata.additional_metadata().end_session_endpoint.clone();
        let jwks = metadata.jwks().clone();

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

        let scopes = if cfg.scopes.is_empty() {
            vec![Scope::new("openid".into()), Scope::new("profile".into()), Scope::new("email".into())]
        } else {
            cfg.scopes.iter().cloned().map(Scope::new).collect()
        };

        Ok(Authenticator { client, scopes, end_session_endpoint, jwks })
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
        // `{e}` is useless here: oauth2's RequestTokenError::ServerResponse
        // Display impl is the hardcoded literal "Server returned error
        // response", dropping the actual error code/description the IdP
        // sent back. `{e:?}` (Debug) is what actually surfaces those.
        Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, format!("token exchange failed: {e:?}")).into_response(),
    };

    let Some(id_token) = token_response.extra_fields().id_token() else {
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "no id_token in token response".to_string()).into_response();
    };
    let claims = match id_token.claims(&auth.client.id_token_verifier(), &Nonce::new(want_nonce.to_string())) {
        Ok(c) => c,
        Err(e) => return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, format!("id token verification failed: {e}")).into_response(),
    };

    let preferred_username = claims.preferred_username().map(|u| u.as_str().to_string()).unwrap_or_default();
    let email = claims.email().map(|e| e.as_str().to_string()).unwrap_or_default();
    let name = claims.name().and_then(|n| n.get(None)).map(|n| n.as_str().to_string()).unwrap_or_default();
    let subject = claims.subject().as_str().to_string();

    let oidc_cfg = crate::settings::load_oidc(&st.conn, &st.secret_key, &st.cfg).await.unwrap_or_default();
    let groups_claim = if oidc_cfg.groups_claim.is_empty() { "groups".to_string() } else { oidc_cfg.groups_claim };
    let admin_group = oidc_cfg.admin_group;

    let id_token_jwt = id_token_jwt_string(id_token);
    let raw_claims = decode_jwt_claims(&id_token_jwt).unwrap_or_default();
    let groups = extract_groups(&raw_claims, &groups_claim);
    let is_admin = admin_group.is_empty() || groups.iter().any(|g| g == &admin_group);
    let sid = raw_claims.get("sid").and_then(Value::as_str).map(str::to_string);

    // preferred_username comes first: it's the claim meant to carry a
    // stable, LDAP/FreeIPA-aligned username (e.g. when Authentik itself
    // federates from the same directory), so using it as the actor/
    // owner identity is what lets an OAuth login line up with that
    // user's existing LDAP account -- device ownership (`owner_username`,
    // set by directory lookup in `register::assign_owner`), `registered_by`,
    // the audit trail, and the `/users/:username` profile page all key off
    // this same string.
    let user = if !preferred_username.is_empty() {
        preferred_username
    } else if !email.is_empty() {
        email
    } else if !name.is_empty() {
        name
    } else {
        subject.clone()
    };

    // Only create a server-side session record (and thus accept
    // front-channel/back-channel revocation for it) if the IdP actually sent
    // a `sid` -- not every provider/configuration does, and without one
    // there's nothing for either mechanism to target anyway. Session
    // tracking is secondary bookkeeping: a failure here logs but doesn't
    // block login.
    if let Some(sid) = &sid {
        if let Err(e) = crate::oidc_sessions::create(&st.conn, sid, &subject, &user).await {
            tracing::warn!(error = %e, "recording oidc session failed");
        }
    }

    session.authenticated = true;
    session.user = user;
    session.is_admin = is_admin;
    session.sid = sid;
    session.id_token_hint = Some(id_token_jwt);
    let jar = session.save(jar);

    (jar, Redirect::to("/")).into_response()
}

pub async fn logout(State(st): State<AppState>, jar: PrivateCookieJar) -> impl IntoResponse {
    let session = Session::from_jar(&jar);
    let jar = Session::clear(jar);

    let Some(auth) = &st.authenticator else {
        return (jar, Redirect::to("/")).into_response();
    };

    if let Some(sid) = &session.sid {
        if let Err(e) = crate::oidc_sessions::revoke_by_sid(&st.conn, sid).await {
            tracing::warn!(error = %e, "revoking oidc session on logout failed");
        }
    }

    let Some(end_session_endpoint) = &auth.end_session_endpoint else {
        return (jar, Redirect::to("/")).into_response();
    };

    let mut req = LogoutRequest::from(end_session_endpoint.clone());
    if let Some(hint) = session.id_token_hint.as_deref().and_then(|raw| raw.parse::<CoreIdToken>().ok()) {
        req = req.set_id_token_hint(&hint);
    }
    let oidc_cfg = crate::settings::load_oidc(&st.conn, &st.secret_key, &st.cfg).await.unwrap_or_default();
    if let Some(url) = post_logout_redirect_url(&oidc_cfg.redirect_url).and_then(|u| PostLogoutRedirectUrl::new(u).ok()) {
        req = req.set_post_logout_redirect_uri(url);
    }

    (jar, Redirect::to(req.http_get_url().as_str())).into_response()
}

/// `GET /oidc/frontchannel-logout` -- loaded by the IdP in a hidden iframe,
/// in the browser that's logging out, when that happens somewhere other
/// than netreg itself. Deliberately reads no cookie: a cross-site iframe
/// load won't reliably carry a `SameSite=Lax` one anyway, so the `sid` query
/// parameter (per spec) is the only thing this can act on. Must always
/// respond fast with no redirect; a missing/mismatched `iss`/`sid` is just a
/// no-op, never an error.
#[derive(Debug, Deserialize)]
pub struct FrontChannelLogoutQuery {
    #[serde(default)]
    iss: String,
    #[serde(default)]
    sid: String,
}

pub async fn frontchannel_logout(State(st): State<AppState>, Query(q): Query<FrontChannelLogoutQuery>) -> Response {
    if !q.sid.is_empty() {
        let oidc_cfg = crate::settings::load_oidc(&st.conn, &st.secret_key, &st.cfg).await.unwrap_or_default();
        if q.iss.is_empty() || q.iss == oidc_cfg.issuer_url {
            if let Err(e) = crate::oidc_sessions::revoke_by_sid(&st.conn, &q.sid).await {
                tracing::warn!(error = %e, "revoking oidc session via front-channel logout failed");
            }
        }
    }
    no_store_response(StatusCode::OK, Json(json!({})))
}

/// `POST /oidc/backchannel-logout` -- called directly by the IdP's backend,
/// no browser/cookies involved. Body is `logout_token=<jwt>`
/// (form-urlencoded), a signed JWT per OpenID Connect Back-Channel Logout
/// 1.0 -- a different claim set from an ID token (no `nonce`, has `events`/
/// `sid`), so it's verified and parsed by hand rather than through the
/// authorization-code-flow-specific ID token verifier.
#[derive(Debug, Deserialize)]
pub struct BackChannelLogoutForm {
    logout_token: String,
}

pub async fn backchannel_logout(State(st): State<AppState>, Form(body): Form<BackChannelLogoutForm>) -> Response {
    let Some(auth) = &st.authenticator else {
        return logout_token_error(StatusCode::BAD_REQUEST, "invalid_request", "OIDC is not configured");
    };

    if !verify_jwt_signature(&body.logout_token, &auth.jwks) {
        return logout_token_error(StatusCode::BAD_REQUEST, "invalid_request", "logout_token signature verification failed");
    }
    let Some(claims) = decode_jwt_claims(&body.logout_token) else {
        return logout_token_error(StatusCode::BAD_REQUEST, "invalid_request", "logout_token could not be parsed");
    };

    let oidc_cfg = crate::settings::load_oidc(&st.conn, &st.secret_key, &st.cfg).await.unwrap_or_default();
    let target = match validate_logout_token_claims(&claims, &oidc_cfg.issuer_url, &oidc_cfg.client_id, Utc::now()) {
        Ok(t) => t,
        Err(msg) => return logout_token_error(StatusCode::BAD_REQUEST, "invalid_request", msg),
    };

    let result = match &target {
        LogoutTarget::Sid(sid) => crate::oidc_sessions::revoke_by_sid(&st.conn, sid).await,
        LogoutTarget::Subject(subject) => crate::oidc_sessions::revoke_all_for_subject(&st.conn, subject).await,
    };
    if let Err(e) = result {
        tracing::warn!(error = %e, "revoking oidc session via back-channel logout failed");
        return logout_token_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", "failed to revoke session");
    }

    no_store_response(StatusCode::OK, Json(json!({})))
}

fn logout_token_error(status: StatusCode, error: &str, description: &str) -> Response {
    tracing::warn!(error, description, "rejecting backchannel logout_token");
    no_store_response(status, Json(json!({"error": error, "error_description": description})))
}

fn no_store_response(status: StatusCode, body: Json<Value>) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
    resp
}

/// Where a Logout Token's claims say to revoke: a specific session (`sid`)
/// or every session for a user (`sub`-only, meaning "end all of this
/// user's sessions here").
#[derive(Debug, PartialEq, Eq)]
enum LogoutTarget {
    Sid(String),
    Subject(String),
}

/// Validates a Back-Channel Logout Token's claims (not its signature --
/// see [`verify_jwt_signature`] for that). Pure/sync so it's directly
/// unit-testable with hand-built JSON, no real signing required.
fn validate_logout_token_claims(claims: &Value, issuer: &str, client_id: &str, now: chrono::DateTime<Utc>) -> std::result::Result<LogoutTarget, &'static str> {
    let obj = claims.as_object().ok_or("logout_token claims are not an object")?;

    // Forbidden per spec: a Logout Token must not carry a `nonce` -- its
    // presence suggests this is actually an ID token, not a Logout Token.
    if obj.contains_key("nonce") {
        return Err("logout_token must not contain a nonce claim");
    }

    if obj.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err("logout_token iss does not match the configured issuer");
    }

    let aud_matches = match obj.get("aud") {
        Some(Value::String(s)) => s == client_id,
        Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(client_id)),
        _ => false,
    };
    if !aud_matches {
        return Err("logout_token aud does not include this client_id");
    }

    let iat = obj.get("iat").and_then(Value::as_i64).ok_or("logout_token is missing iat")?;
    let age = now.timestamp() - iat;
    // Generous either direction: a little clock skew is normal, but a
    // logout_token isn't meant to be replayed long after it was issued.
    if !(-30..=120).contains(&age) {
        return Err("logout_token iat is not recent");
    }

    let has_backchannel_event = obj
        .get("events")
        .and_then(Value::as_object)
        .map(|events| events.contains_key("http://schemas.openid.net/event/backchannel-logout"))
        .unwrap_or(false);
    if !has_backchannel_event {
        return Err("logout_token is missing the backchannel-logout event");
    }

    let sid = obj.get("sid").and_then(Value::as_str).map(str::to_string);
    let sub = obj.get("sub").and_then(Value::as_str).map(str::to_string);
    match (sid, sub) {
        (Some(sid), _) => Ok(LogoutTarget::Sid(sid)),
        (None, Some(sub)) => Ok(LogoutTarget::Subject(sub)),
        (None, None) => Err("logout_token has neither sid nor sub"),
    }
}

/// Verifies `jwt`'s signature against `jwks`, trying only keys whose `kid`
/// matches when the token's header has one. This sidesteps `openidconnect`'s
/// ID-token-specific verifier (nonce/exp/azp rules tied to the
/// authorization-code flow, and private to the crate besides) by going
/// straight to the one public, decoupled piece of that machinery: a
/// `JsonWebKey`'s own `verify_signature`.
fn verify_jwt_signature(jwt: &str, jwks: &CoreJsonWebKeySet) -> bool {
    let mut parts = jwt.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let Some(header) = decode_jwt_segment(header_b64) else {
        return false;
    };
    let Some(alg) = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(|a| serde_json::from_value::<CoreJwsSigningAlgorithm>(Value::String(a.to_string())).ok())
    else {
        return false;
    };
    let Ok(signature) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return false;
    };
    let kid = header.get("kid").and_then(Value::as_str);
    let signing_input = format!("{header_b64}.{payload_b64}");

    jwks.keys().iter().any(|key| {
        if let Some(kid) = kid {
            if key.key_id().map(|k| k.as_str()) != Some(kid) {
                return false;
            }
        }
        key.verify_signature(&alg, signing_input.as_bytes(), &signature).is_ok()
    })
}

/// The app's own origin (scheme+host[:port]) with `path` substituted, e.g.
/// for pointing the IdP at a logout callback or the post-logout redirect --
/// derived from `redirect_url` rather than stored separately, since it's
/// already the one place this app's own externally-visible base URL is
/// configured.
pub(crate) fn origin_with_path(redirect_url: &str, path: &str) -> Option<String> {
    let mut url = url::Url::parse(redirect_url).ok()?;
    url.set_path(path);
    url.set_query(None);
    Some(url.to_string())
}

fn post_logout_redirect_url(redirect_url: &str) -> Option<String> {
    origin_with_path(redirect_url, "/")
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
/// the signature (already verified by the caller via the typed claims, or,
/// for a Logout Token, via [`verify_jwt_signature`] beforehand).
fn decode_jwt_claims(jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    decode_jwt_segment(payload)
}

fn decode_jwt_segment(segment: &str) -> Option<Value> {
    let bytes = URL_SAFE_NO_PAD.decode(segment).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(json: serde_json::Value) -> Value {
        json
    }

    #[test]
    fn validate_logout_token_claims_accepts_sid() {
        let now = Utc::now();
        let c = claims(json!({
            "iss": "https://idp.example.com",
            "aud": "netreg",
            "iat": now.timestamp(),
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            "sid": "sid-123",
        }));
        assert_eq!(validate_logout_token_claims(&c, "https://idp.example.com", "netreg", now), Ok(LogoutTarget::Sid("sid-123".into())));
    }

    #[test]
    fn validate_logout_token_claims_accepts_sub_only() {
        let now = Utc::now();
        let c = claims(json!({
            "iss": "https://idp.example.com",
            "aud": ["netreg", "other-client"],
            "iat": now.timestamp(),
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            "sub": "user-1",
        }));
        assert_eq!(validate_logout_token_claims(&c, "https://idp.example.com", "netreg", now), Ok(LogoutTarget::Subject("user-1".into())));
    }

    #[test]
    fn validate_logout_token_claims_rejects_nonce() {
        let now = Utc::now();
        let c = claims(json!({
            "iss": "https://idp.example.com", "aud": "netreg", "iat": now.timestamp(),
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            "sid": "sid-123", "nonce": "should-not-be-here",
        }));
        assert!(validate_logout_token_claims(&c, "https://idp.example.com", "netreg", now).is_err());
    }

    #[test]
    fn validate_logout_token_claims_rejects_wrong_audience() {
        let now = Utc::now();
        let c = claims(json!({
            "iss": "https://idp.example.com", "aud": "someone-else", "iat": now.timestamp(),
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            "sid": "sid-123",
        }));
        assert!(validate_logout_token_claims(&c, "https://idp.example.com", "netreg", now).is_err());
    }

    #[test]
    fn validate_logout_token_claims_rejects_stale_iat() {
        let now = Utc::now();
        let c = claims(json!({
            "iss": "https://idp.example.com", "aud": "netreg", "iat": now.timestamp() - 3600,
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            "sid": "sid-123",
        }));
        assert!(validate_logout_token_claims(&c, "https://idp.example.com", "netreg", now).is_err());
    }

    #[test]
    fn validate_logout_token_claims_rejects_missing_event() {
        let now = Utc::now();
        let c = claims(json!({
            "iss": "https://idp.example.com", "aud": "netreg", "iat": now.timestamp(),
            "events": {}, "sid": "sid-123",
        }));
        assert!(validate_logout_token_claims(&c, "https://idp.example.com", "netreg", now).is_err());
    }

    #[test]
    fn validate_logout_token_claims_rejects_missing_sid_and_sub() {
        let now = Utc::now();
        let c = claims(json!({
            "iss": "https://idp.example.com", "aud": "netreg", "iat": now.timestamp(),
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        }));
        assert!(validate_logout_token_claims(&c, "https://idp.example.com", "netreg", now).is_err());
    }

    #[test]
    fn post_logout_redirect_url_swaps_path() {
        assert_eq!(post_logout_redirect_url("https://netreg.example.com/auth/callback").unwrap(), "https://netreg.example.com/");
    }
}
