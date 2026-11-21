//! Authenticates /api/v1/... requests by a bearer API key (see
//! [`crate::apikeys`]), instead of the OIDC session [`crate::web::oidc`]
//! uses. A valid key is stashed in the request's extensions for handlers to
//! use as the audit actor (via [`ApiKeyActor`]) and to enforce its scope.

use axum::body::Body;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::db::ApiKey;
use crate::web::AppState;

pub async fn require_api_key(State(st): State<AppState>, mut req: Request<Body>, next: Next) -> Response {
    let Some(auth) = req.headers().get("Authorization").and_then(|v| v.to_str().ok()) else {
        return unauthorized("missing bearer token");
    };
    let Some(raw) = auth.strip_prefix("Bearer ") else {
        return unauthorized("missing bearer token");
    };

    match crate::apikeys::verify(&st.conn, raw).await {
        Ok(Some(key)) => {
            req.extensions_mut().insert(ApiKeyActor(key));
            next.run(req).await
        }
        Ok(None) => unauthorized("invalid API key"),
        Err(e) => {
            tracing::error!(error = %e, "api key verification failed");
            unauthorized("could not verify API key")
        }
    }
}

fn unauthorized(msg: &str) -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"error": msg}))).into_response()
}

/// The API key that authenticated the current request, if any (stashed by
/// [`require_api_key`]). Wraps [`ApiKey`] so it doesn't collide with other
/// extension types.
#[derive(Clone)]
pub struct ApiKeyActor(pub ApiKey);

/// Extractor equivalent of Go's `auth.APIKeyName`/`APIKeyScope`: pulls the
/// authenticated key out of the request, or `None` for a session-based
/// (HTML dashboard) request that never went through [`require_api_key`].
pub struct MaybeApiKey(pub Option<ApiKey>);

#[async_trait::async_trait]
impl<S> FromRequestParts<S> for MaybeApiKey
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(MaybeApiKey(parts.extensions.get::<ApiKeyActor>().map(|a| a.0.clone())))
    }
}
