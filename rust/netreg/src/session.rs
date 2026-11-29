//! A gorilla/sessions-style browser session: all state lives in one signed
//! and encrypted cookie, never on the server.

use axum_extra::extract::cookie::{Cookie, PrivateCookieJar, SameSite};
use serde::{Deserialize, Serialize};

pub const SESSION_COOKIE: &str = "netreg_session";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Session {
    #[serde(default)]
    pub authenticated: bool,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub oauth_state: Option<String>,
    #[serde(default)]
    pub pkce_verifier: Option<String>,
    /// The IdP's `sid` claim, when it sent one -- the key `require_session`
    /// cross-checks against the `oidc_sessions` table on every request, so
    /// front-channel/back-channel logout (which revoke by this same `sid`)
    /// actually ends this browser's session. `None` if the IdP didn't send
    /// one, in which case this session just isn't reachable by either
    /// mechanism and falls back to today's cookie-only trust.
    #[serde(default)]
    pub sid: Option<String>,
    /// The raw ID token from login, kept only so local logout can pass it as
    /// `id_token_hint` to the IdP's end_session_endpoint -- the most widely
    /// honored way to tell it which SSO session to end.
    #[serde(default)]
    pub id_token_hint: Option<String>,
}

impl Session {
    /// Reads the session from `jar`, or an empty (unauthenticated) one if
    /// absent/unreadable.
    pub fn from_jar(jar: &PrivateCookieJar) -> Session {
        jar.get(SESSION_COOKIE)
            .and_then(|c| serde_json::from_str(c.value()).ok())
            .unwrap_or_default()
    }

    /// Writes this session back into `jar`, returning the updated jar to
    /// include in the response.
    pub fn save(&self, jar: PrivateCookieJar) -> PrivateCookieJar {
        let value = serde_json::to_string(self).unwrap_or_default();
        let cookie = Cookie::build((SESSION_COOKIE, value))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(cookie::time::Duration::days(7))
            .build();
        jar.add(cookie)
    }

    /// Clears the session cookie (logout).
    pub fn clear(jar: PrivateCookieJar) -> PrivateCookieJar {
        jar.remove(Cookie::from(SESSION_COOKIE))
    }
}
