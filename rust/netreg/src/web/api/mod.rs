//! The JSON equivalent of the HTML dashboard, mounted at `/api/v1/...`
//! behind [`crate::web::require_api_key`] instead of the OIDC session.

mod apikeys;
mod devices;
mod identities;
mod networks;
mod register;
mod settings;
mod sync;

use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::db::ApiKeyScope;
use crate::web::apikey_mw::MaybeApiKey;
use crate::web::JsonError;

pub use apikeys::*;
pub use devices::*;
pub use identities::*;
pub use networks::*;
pub use register::*;
pub use settings::*;
pub use sync::*;

/// Wraps `next` so it only runs for a request whose API key's scope
/// permits at least `min`; otherwise it responds 403 JSON.
pub fn require_scope(key: &MaybeApiKey, min: ApiKeyScope) -> Result<(), JsonError> {
    if key.0.as_ref().map(|k| k.scope.permits(min)).unwrap_or(false) {
        Ok(())
    } else {
        Err(JsonError(crate::web::AppError::Forbidden("this API key's scope does not permit this operation".into())))
    }
}

/// The `/api/v1/...` mux's catch-all handler, so an unknown path 404s as
/// JSON like every other response from this API.
pub async fn not_found_json() -> Response {
    (axum::http::StatusCode::NOT_FOUND, Json(json!({"error": "no such endpoint"}))).into_response()
}
