//! Shared helpers for redirecting back to the page a form was submitted
//! from (keeping its filters/search), with a flash message attached.

use axum::http::HeaderMap;
use axum::response::Redirect;
use url::Url;

/// Sends the browser back to the page the form was submitted from --
/// keeping the dashboard's filters and search -- with `flash` added, or to
/// `fallback` when there's no usable same-site Referer.
pub fn redirect_back(headers: &HeaderMap, fallback: &str, flash: &str) -> Redirect {
    let target = same_site_referer(headers).unwrap_or_else(|| fallback.to_string());
    Redirect::to(&with_flash(&target, flash))
}

/// Appends/replaces the `flash` query parameter on `path` (a path, with or
/// without an existing query string).
pub fn with_flash(path: &str, flash: &str) -> String {
    let (base, query) = path.split_once('?').unwrap_or((path, ""));
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .filter(|(k, _)| k != "flash")
        .collect();
    if !flash.is_empty() {
        pairs.push(("flash".to_string(), flash.to_string()));
    }
    if pairs.is_empty() {
        return base.to_string();
    }
    let qs: String = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(&pairs).finish();
    format!("{base}?{qs}")
}

/// Returns the path+query of the request's Referer when it points at this
/// same host, else `None`. Only a path is ever returned, so a forged
/// Referer can't redirect off-site.
pub fn same_site_referer(headers: &HeaderMap) -> Option<String> {
    let referer = headers.get(axum::http::header::REFERER)?.to_str().ok()?;
    let host = headers.get(axum::http::header::HOST)?.to_str().ok()?;
    let url = Url::parse(referer).ok()?;
    if url.host_str() != Some(host.split(':').next().unwrap_or(host)) {
        return None;
    }
    let path = url.path();
    if !path.starts_with('/') || path.starts_with("//") {
        return None;
    }
    Some(match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    })
}
