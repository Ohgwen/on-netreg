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
