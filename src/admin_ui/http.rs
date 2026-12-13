//! HTTP response builders, localhost/CSRF/test-link security guards, and bounded body readers
//! for the local Admin UI control plane.

use crate::policy::PolicyConfig;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::net::SocketAddr;

pub(super) enum AdminResponse {
    Json {
        status: StatusCode,
        body: Value,
    },
    Html(String),
    Svg {
        body: &'static str,
        cache_control: &'static str,
    },
    Text {
        status: StatusCode,
        body: &'static str,
    },
}

impl AdminResponse {
    pub(super) fn json_ok(body: impl serde::Serialize) -> Self {
        Self::json_status(StatusCode::OK, body)
    }

    pub(super) fn json_status(status: StatusCode, body: impl serde::Serialize) -> Self {
        match serde_json::to_value(body) {
            Ok(val) => Self::Json { status, body: val },
            Err(e) => Self::json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("serialization error: {e}"),
            ),
        }
    }

    pub(super) fn json_err(status: StatusCode, msg: impl Into<String>) -> Self {
        Self::Json {
            status,
            body: json!({ "ok": false, "error": msg.into() }),
        }
    }

    pub(super) fn html_ok(html: String) -> Self {
        Self::Html(html)
    }

    pub(super) fn svg_ok(body: &'static str, cache_control: &'static str) -> Self {
        Self::Svg {
            body,
            cache_control,
        }
    }

    pub(super) fn text_err(status: StatusCode, body: &'static str) -> Self {
        Self::Text { status, body }
    }

    #[cfg(test)]
    pub(super) fn status(&self) -> StatusCode {
        match self {
            Self::Json { status, .. } | Self::Text { status, .. } => *status,
            Self::Html(_) | Self::Svg { .. } => StatusCode::OK,
        }
    }

    pub(super) fn into_http_response(self) -> Response {
        match self {
            Self::Json { status, body } => {
                with_admin_security_headers((status, Json(body)).into_response(), false)
            }
            Self::Html(html) => {
                let mut resp = (StatusCode::OK, html).into_response();
                resp.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                with_admin_security_headers(resp, true)
            }
            Self::Svg {
                body,
                cache_control,
            } => {
                let mut resp =
                    with_admin_security_headers((StatusCode::OK, body).into_response(), false);
                resp.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("image/svg+xml; charset=utf-8"),
                );
                resp.headers_mut()
                    .insert("cache-control", HeaderValue::from_static(cache_control));
                resp
            }
            Self::Text { status, body } => {
                with_admin_security_headers((status, body).into_response(), false)
            }
        }
    }
}

pub(super) fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let rest = if let Some(r) = h.strip_prefix("localhost") {
        r
    } else if let Some(r) = h.strip_prefix("127.0.0.1") {
        r
    } else if let Some(r) = h.strip_prefix("[::1]") {
        r
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if let Some(port) = rest.strip_prefix(':') {
        return port.parse::<u16>().is_ok_and(|p| p > 0);
    }
    false
}

pub(super) fn single_host_header(headers: &HeaderMap) -> Option<&str> {
    let mut iter = headers.get_all("host").iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::trim).filter(|s| !s.is_empty())
}

pub fn is_local_admin_request(headers: &HeaderMap) -> bool {
    // Never allow access through Cloudflare Tunnel or reverse proxies
    for forbidden in [
        "cf-connecting-ip",
        "cf-ray",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "true-client-ip",
        "forwarded",
        "via",
    ] {
        if headers.contains_key(forbidden) {
            return false;
        }
    }
    let Some(host) = single_host_header(headers) else {
        return false;
    };
    is_local_host(host)
}

pub(super) fn is_local_admin_peer_and_headers(peer: SocketAddr, headers: &HeaderMap) -> bool {
    peer.ip().is_loopback() && is_local_admin_request(headers)
}

pub(super) fn is_allowed_csrf(headers: &HeaderMap) -> bool {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let Ok(sfs_str) = sfs.to_str() else {
            return false;
        };
        let v = sfs_str.trim();
        if !v.eq_ignore_ascii_case("same-origin") && !v.eq_ignore_ascii_case("none") {
            return false;
        }
    }
    let mut origins = headers.get_all("origin").iter();
    if let Some(origin) = origins.next() {
        if origins.next().is_some() {
            return false;
        }
        let Ok(origin_str) = origin.to_str() else {
            return false;
        };
        let Some(rest) = origin_str.trim().strip_prefix("http://") else {
            return false;
        };
        if !is_local_host(rest) {
            return false;
        }
        // Require Origin host:port to match the request Host header (prevents cross-port localhost CSRF)
        let Some(host) = single_host_header(headers) else {
            return false;
        };
        if !rest.eq_ignore_ascii_case(host) {
            return false;
        }
    }
    true
}

pub(super) fn extract_primary_secret_path<'a>(
    primary_url: &'a str,
    base_url: &str,
) -> Option<&'a str> {
    let primary = primary_url.trim().trim_end_matches('/');
    let base = base_url.trim().trim_end_matches('/');
    if !base.is_empty() {
        if let Some(rest) = primary.strip_prefix(base) {
            if rest.starts_with('/') && rest.len() > 1 {
                return Some(rest);
            }
        }
    }
    let scheme_pos = primary.find("://")?;
    let after_scheme = scheme_pos + 3;
    let rel_slash = primary[after_scheme..].rfind('/')?;
    let slash_idx = after_scheme + rel_slash;
    let path = &primary[slash_idx..];
    if path.len() > 1 {
        Some(path)
    } else {
        None
    }
}

pub(super) fn is_allowed_test_link(
    target: &str,
    primary_url: &str,
    base_url: &str,
    local_port: u16,
    cfg: &PolicyConfig,
) -> bool {
    let target = target.trim();
    if target.is_empty() {
        return false;
    }
    let primary = primary_url.trim();
    let base = base_url.trim().trim_end_matches('/');
    if !primary.is_empty() && target == primary {
        return true;
    }
    if let Some(primary_path) = extract_primary_secret_path(primary, base) {
        if target == format!("http://127.0.0.1:{local_port}{primary_path}")
            || target == format!("http://localhost:{local_port}{primary_path}")
        {
            return true;
        }
    }
    for agent in &cfg.agents {
        if !agent.enabled || agent.secret_path.is_empty() || !agent.secret_path.starts_with('/') {
            continue;
        }
        if !base.is_empty() && target == format!("{base}{}", agent.secret_path) {
            return true;
        }
        if target == format!("http://127.0.0.1:{local_port}{}", agent.secret_path)
            || target == format!("http://localhost:{local_port}{}", agent.secret_path)
        {
            return true;
        }
    }
    false
}

pub(super) fn with_admin_security_headers(mut resp: Response, is_html: bool) -> Response {
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    if is_html {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            ),
        );
    }
    resp
}

pub(super) async fn read_body_with_limit(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<axum::body::Bytes, AdminResponse> {
    if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > limit {
            return Err(AdminResponse::json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large",
            ));
        }
    }
    match axum::body::to_bytes(body, limit).await {
        Ok(bytes) => Ok(bytes),
        Err(e) => {
            let msg = e.to_string().to_ascii_lowercase();
            let status = if msg.contains("length limit") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(AdminResponse::json_err(status, "Invalid or oversized body"))
        }
    }
}

pub(super) async fn read_json_body<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    invalid_msg: &'static str,
) -> Result<T, AdminResponse> {
    let bytes = read_body_with_limit(headers, body, limit).await?;
    serde_json::from_slice::<T>(&bytes)
        .map_err(|_| AdminResponse::json_err(StatusCode::BAD_REQUEST, invalid_msg))
}
