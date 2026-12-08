mod tunnel;

pub use tunnel::{active_tunnel_url, stop_quick_tunnel};

use self::tunnel::start_quick_tunnel;
use crate::mcp::AppState;
use crate::policy::{PolicyConfig, AGENT_COLOR_PALETTE, ALL_TOOLS};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ADMIN_HTML: &str = include_str!("ui.html");

fn is_local_host(host: &str) -> bool {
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

fn single_host_header(headers: &HeaderMap) -> Option<&str> {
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

pub fn is_local_admin_peer_and_headers(peer: SocketAddr, headers: &HeaderMap) -> bool {
    peer.ip().is_loopback() && is_local_admin_request(headers)
}

fn is_allowed_csrf(headers: &HeaderMap) -> bool {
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

fn extract_primary_secret_path<'a>(primary_url: &'a str, base_url: &str) -> Option<&'a str> {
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

fn is_allowed_test_link(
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

fn with_admin_security_headers(mut resp: Response, is_html: bool) -> Response {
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

async fn read_body_with_limit(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<axum::body::Bytes, Response> {
    if let Some(cl) = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > limit {
            return Err(with_admin_security_headers(
                (StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large").into_response(),
                false,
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
            Err(with_admin_security_headers(
                (status, "Invalid or oversized body").into_response(),
                false,
            ))
        }
    }
}

#[derive(Deserialize)]
struct CreateAgentReq {
    name: String,
    #[serde(default = "default_full")]
    preset: String,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    enable_seat: bool,
    #[serde(default)]
    enable_monitor: bool,
    #[serde(default = "default_w")]
    mon_width: u32,
    #[serde(default = "default_h")]
    mon_height: u32,
}

fn default_full() -> String {
    "full".to_string()
}
fn default_w() -> u32 {
    1920
}
fn default_h() -> u32 {
    1080
}

#[derive(Deserialize)]
struct PresetReq {
    preset: String,
}

#[derive(Deserialize)]
struct TestLinkReq {
    url: String,
}

fn render_admin_html() -> String {
    ADMIN_HTML.replace("__MINI_MCP_VERSION__", env!("CARGO_PKG_VERSION"))
}

pub async fn handle_admin_request(
    state: Arc<AppState>,
    peer: SocketAddr,
    req: Request<Body>,
    base_url: String,
    primary_url: String,
) -> Response {
    if !is_local_admin_peer_and_headers(peer, req.headers()) {
        return with_admin_security_headers(
            (
                StatusCode::FORBIDDEN,
                "Admin UI/API is strictly localhost-only",
            )
                .into_response(),
            false,
        );
    }

    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let headers = req.headers().clone();

    if path.starts_with("/api/admin/") && method != Method::GET && !is_allowed_csrf(&headers) {
        return with_admin_security_headers(
            (
                StatusCode::FORBIDDEN,
                "CSRF protection: cross-site request rejected",
            )
                .into_response(),
            false,
        );
    }

    if path == "/ui" || path == "/ui/" {
        let mut resp = (StatusCode::OK, render_admin_html()).into_response();
        resp.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        return with_admin_security_headers(resp, true);
    }

    if path == "/api/admin/state" && method == Method::GET {
        let tunnel_url = active_tunnel_url();
        return with_admin_security_headers(
            (
                StatusCode::OK,
                Json(json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "base_url": base_url,
                    "primary_url": primary_url,
                    "is_public_https": base_url.starts_with("https://"),
                    "tunnel_active": tunnel_url.is_some(),
                    "tunnel_url": tunnel_url,
                    "policy_path": state.policy.path().to_string_lossy(),
                    "tools": ALL_TOOLS,
                    "palette": AGENT_COLOR_PALETTE,
                    "policy": state.policy.snapshot(),
                    "extension": state.ext_bridge.status()
                })),
            )
                .into_response(),
            false,
        );
    }

    if path == "/api/admin/tunnel/start" && method == Method::POST {
        let port: u16 = std::env::var("MINI_MCP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8790);
        let res = tokio::task::spawn_blocking(move || start_quick_tunnel(port)).await;
        return with_admin_security_headers(
            match res {
                Ok(Ok(url)) => {
                    (StatusCode::OK, Json(json!({"active": true, "url": url}))).into_response()
                }
                Ok(Err(err)) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"active": false, "error": err})),
                )
                    .into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"active": false, "error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/tunnel/stop" && method == Method::POST {
        let _ = tokio::task::spawn_blocking(stop_quick_tunnel).await;
        return with_admin_security_headers(
            (StatusCode::OK, Json(json!({"active": false}))).into_response(),
            false,
        );
    }

    if path == "/api/admin/test-link" && method == Method::POST {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 16 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(body) = serde_json::from_slice::<TestLinkReq>(&bytes) else {
            return with_admin_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "Invalid JSON"})),
                )
                    .into_response(),
                false,
            );
        };
        let target = body.url.trim().to_string();
        let local_port: u16 = std::env::var("MINI_MCP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8790);
        let cfg = state.policy.snapshot();
        if !is_allowed_test_link(&target, &primary_url, &base_url, local_port, &cfg) {
            return with_admin_security_headers(
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"ok": false, "error": "Link target does not match this server"})),
                )
                    .into_response(),
                false,
            );
        }
        let t0 = Instant::now();
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "control-center", "version": env!("CARGO_PKG_VERSION")}}
        });
        return with_admin_security_headers(
            match state
                .http_client
                .post(&target)
                .timeout(Duration::from_secs(6))
                .json(&rpc)
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let latency_ms = t0.elapsed().as_millis() as u64;
                    let ok = status == 200
                        && resp
                            .json::<serde_json::Value>()
                            .await
                            .ok()
                            .and_then(|j| j.get("result").cloned())
                            .is_some();
                    (
                        StatusCode::OK,
                        Json(json!({"ok": ok, "status": status, "latency_ms": latency_ms})),
                    )
                        .into_response()
                }
                Err(e) => (
                    StatusCode::OK,
                    Json(json!({"ok": false, "error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/policy" && method == Method::GET {
        return with_admin_security_headers(
            (StatusCode::OK, Json(state.policy.snapshot())).into_response(),
            false,
        );
    }

    if path == "/api/admin/reload" && method == Method::POST {
        return with_admin_security_headers(
            match state.policy.reload() {
                Ok(cfg) => (StatusCode::OK, Json(cfg)).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/preset" && method == Method::POST {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 64 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(body) = serde_json::from_slice::<PresetReq>(&bytes) else {
            return with_admin_security_headers(
                (StatusCode::BAD_REQUEST, "Invalid JSON").into_response(),
                false,
            );
        };
        if !matches!(
            body.preset.as_str(),
            "full" | "coder" | "browser" | "readonly"
        ) {
            return with_admin_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "unknown preset"})),
                )
                    .into_response(),
                false,
            );
        }
        return with_admin_security_headers(
            (
                StatusCode::OK,
                Json(crate::policy::PermissionSet::from_preset(&body.preset)),
            )
                .into_response(),
            false,
        );
    }

    if path == "/api/admin/policy" && method == Method::PUT {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 1024 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(cfg) = serde_json::from_slice::<PolicyConfig>(&bytes) else {
            return with_admin_security_headers(
                (StatusCode::BAD_REQUEST, "Invalid policy JSON").into_response(),
                false,
            );
        };
        return with_admin_security_headers(
            match state.policy.save_config(cfg) {
                Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if path == "/api/admin/agents" && method == Method::POST {
        let bytes = match read_body_with_limit(&headers, req.into_body(), 64 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let Ok(body) = serde_json::from_slice::<CreateAgentReq>(&bytes) else {
            return with_admin_security_headers(
                (StatusCode::BAD_REQUEST, "Invalid JSON").into_response(),
                false,
            );
        };
        return with_admin_security_headers(
            match state.policy.create_agent_with_color(
                body.name,
                body.preset,
                body.enable_seat,
                body.enable_monitor,
                body.mon_width,
                body.mon_height,
                body.color,
            ) {
                Ok(agent) => {
                    let url = format!("{base_url}{}", agent.secret_path);
                    (
                        StatusCode::CREATED,
                        Json(json!({"agent": agent, "url": url})),
                    )
                        .into_response()
                }
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response(),
            },
            false,
        );
    }

    if let Some(raw_agent_id) = path.strip_prefix("/api/admin/agents/") {
        if method == Method::DELETE && !raw_agent_id.is_empty() {
            let agent_id = percent_encoding::percent_decode_str(raw_agent_id)
                .decode_utf8_lossy()
                .into_owned();
            if agent_id.trim().is_empty() {
                return with_admin_security_headers(
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "empty agent id"})),
                    )
                        .into_response(),
                    false,
                );
            }
            return with_admin_security_headers(
                match state.policy.delete_agent(&agent_id) {
                    Ok(true) => (StatusCode::OK, Json(json!({"deleted": true}))).into_response(),
                    Ok(false) => {
                        (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
                    }
                    Err(e) => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": e.to_string()})),
                    )
                        .into_response(),
                },
                false,
            );
        }
    }

    with_admin_security_headers((StatusCode::NOT_FOUND, "Not Found").into_response(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AgentProfile, InputSeatConfig, PermissionSet, VirtualMonitorConfig};
    use axum::http::header::{HeaderName, HOST, ORIGIN};

    fn hdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        m
    }

    #[test]
    fn localhost_enforcement_blocks_remote_hosts_proxies_and_duplicate_host() {
        assert!(is_local_admin_request(&hdrs(&[(
            "host",
            "127.0.0.1:18960"
        )])));
        assert!(is_local_admin_request(&hdrs(&[("host", "localhost:8790")])));
        assert!(is_local_admin_request(&hdrs(&[("host", "[::1]:8790")])));
        assert!(is_local_admin_request(&hdrs(&[("host", "localhost")])));

        // Non-local hosts & invalid ports rejected
        assert!(!is_local_admin_request(&hdrs(&[("host", "evil.com")])));
        assert!(!is_local_admin_request(&hdrs(&[(
            "host",
            "localhost.evil.com"
        )])));
        assert!(!is_local_admin_request(&hdrs(&[("host", "127.0.0.1:0")])));
        assert!(!is_local_admin_request(&hdrs(&[(
            "host",
            "127.0.0.1:99999"
        )])));
        assert!(!is_local_admin_request(&hdrs(&[])));

        // Duplicate Host headers rejected
        let mut dup = HeaderMap::new();
        dup.append(HOST, HeaderValue::from_static("127.0.0.1:18960"));
        dup.append(HOST, HeaderValue::from_static("evil.com"));
        assert!(!is_local_admin_request(&dup));

        // Reverse-proxy & tunnel headers rejected
        for proxy_hdr in [
            "x-forwarded-for",
            "forwarded",
            "cf-connecting-ip",
            "cf-ray",
            "x-real-ip",
            "x-forwarded-host",
            "x-forwarded-proto",
            "true-client-ip",
        ] {
            assert!(
                !is_local_admin_request(&hdrs(&[
                    ("host", "127.0.0.1:18960"),
                    (proxy_hdr, "1.2.3.4"),
                ])),
                "proxy header {proxy_hdr} must be rejected"
            );
        }
    }

    #[test]
    fn peer_and_headers_enforces_tcp_loopback_peer() {
        let local_hdrs = hdrs(&[("host", "127.0.0.1:8790")]);
        let v4_loopback: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let v6_loopback: SocketAddr = "[::1]:54321".parse().unwrap();
        let lan_peer: SocketAddr = "192.168.1.50:54321".parse().unwrap();
        let public_peer: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let v6_remote: SocketAddr = "[2001:db8::1]:54321".parse().unwrap();

        assert!(is_local_admin_peer_and_headers(v4_loopback, &local_hdrs));
        assert!(is_local_admin_peer_and_headers(v6_loopback, &local_hdrs));
        assert!(!is_local_admin_peer_and_headers(lan_peer, &local_hdrs));
        assert!(!is_local_admin_peer_and_headers(public_peer, &local_hdrs));
        assert!(!is_local_admin_peer_and_headers(v6_remote, &local_hdrs));

        // Loopback peer with non-local Host header still rejected
        let bad_host = hdrs(&[("host", "evil.com")]);
        assert!(!is_local_admin_peer_and_headers(v4_loopback, &bad_host));
    }

    #[test]
    fn test_link_allowlist_blocks_ssrf_host_suffix_userinfo_and_foreign_ports() {
        let base = "https://mini.example.com";
        let primary = "https://mini.example.com/mcp-primary123";
        let mut cfg = PolicyConfig::default();
        cfg.agents.push(AgentProfile {
            id: "research".into(),
            name: "Research".into(),
            enabled: true,
            secret_path: "/mcp-agent-active".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            preset: "browser".into(),
            color: "#10b981".into(),
            permissions: PermissionSet::default(),
            input_seat: InputSeatConfig::default(),
            virtual_monitor: VirtualMonitorConfig::default(),
        });
        cfg.agents.push(AgentProfile {
            id: "paused".into(),
            name: "Paused".into(),
            enabled: false,
            secret_path: "/mcp-agent-paused".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            preset: "readonly".into(),
            color: "#f59e0b".into(),
            permissions: PermissionSet::default(),
            input_seat: InputSeatConfig::default(),
            virtual_monitor: VirtualMonitorConfig::default(),
        });

        // Allowed exact targets
        assert!(is_allowed_test_link(primary, primary, base, 8790, &cfg));
        assert!(is_allowed_test_link(
            "https://mini.example.com/mcp-agent-active",
            primary,
            base,
            8790,
            &cfg
        ));
        assert!(is_allowed_test_link(
            "http://127.0.0.1:8790/mcp-primary123",
            primary,
            base,
            8790,
            &cfg
        ));
        assert!(is_allowed_test_link(
            "http://localhost:8790/mcp-primary123",
            primary,
            base,
            8790,
            &cfg
        ));
        assert!(is_allowed_test_link(
            "http://127.0.0.1:8790/mcp-agent-active",
            primary,
            base,
            8790,
            &cfg
        ));
        assert!(is_allowed_test_link(
            "http://localhost:8790/mcp-agent-active",
            primary,
            base,
            8790,
            &cfg
        ));

        // Rejected SSRF & bypass vectors
        for bad in [
            "https://mini.example.com.evil.com/mcp-primary123",
            "https://mini.example.com@169.254.169.254/latest/meta-data",
            "http://127.0.0.1:6379/mcp-primary123",
            "http://localhost:6379/mcp-primary123",
            "http://127.0.0.1:8790/api/admin/state",
            "https://mini.example.com/mcp-agent-paused",
            "http://127.0.0.1:8790/mcp-agent-paused",
            "https://mini.example.com/mcp-primary123?x=1",
            "https://mini.example.com/mcp-primary123/extra",
            "",
        ] {
            assert!(
                !is_allowed_test_link(bad, primary, base, 8790, &cfg),
                "target '{bad}' must be rejected"
            );
        }
    }

    #[test]
    fn csrf_blocks_cross_origin_cross_port_and_bad_sec_fetch_site() {
        // Same-origin valid
        assert!(is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "http://127.0.0.1:18960"),
            ("sec-fetch-site", "same-origin"),
        ])));
        // CLI curl without Origin or Sec-Fetch-Site is allowed
        assert!(is_allowed_csrf(&hdrs(&[("host", "127.0.0.1:18960")])));
        assert!(is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("sec-fetch-site", "none"),
        ])));

        // Cross-site Origin & https Origin & null Origin rejected
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "https://evil.com"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "https://127.0.0.1:18960"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "null"),
        ])));

        // Cross-port localhost CSRF rejected
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "http://127.0.0.1:3000"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("origin", "http://localhost:18960"),
        ])));

        // Duplicate Origin headers rejected
        let mut dup = hdrs(&[("host", "127.0.0.1:18960")]);
        dup.append(ORIGIN, HeaderValue::from_static("http://127.0.0.1:18960"));
        dup.append(ORIGIN, HeaderValue::from_static("https://evil.com"));
        assert!(!is_allowed_csrf(&dup));

        // Sec-Fetch-Site cross-site and same-site rejected
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("sec-fetch-site", "cross-site"),
        ])));
        assert!(!is_allowed_csrf(&hdrs(&[
            ("host", "127.0.0.1:18960"),
            ("sec-fetch-site", "same-site"),
        ])));
    }

    #[tokio::test]
    async fn body_size_limit_returns_413_payload_too_large() {
        let oversized = vec![b'a'; 128];
        let res = read_body_with_limit(&HeaderMap::new(), Body::from(oversized), 64).await;
        let resp = res.expect_err("oversized body must be rejected");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let cl_hdrs = hdrs(&[("content-length", "9999999")]);
        let res2 = read_body_with_limit(&cl_hdrs, Body::empty(), 64).await;
        let resp2 = res2.expect_err("oversized content-length must be rejected");
        assert_eq!(resp2.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn admin_ui_sets_security_headers_and_escapes_html() {
        let resp = with_admin_security_headers((StatusCode::OK, ADMIN_HTML).into_response(), true);
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        assert!(resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'"));

        // Verify XSS helper is present and dynamic agent fields use esc()
        let rendered = render_admin_html();
        assert!(rendered.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
        assert!(!rendered.contains("__MINI_MCP_VERSION__"));
        assert!(ADMIN_HTML.contains("function esc(s)"));
        assert!(ADMIN_HTML.contains("${esc(a.name)}"));
        assert!(ADMIN_HTML.contains("${esc(a.id)}"));
        assert!(ADMIN_HTML.contains("${esc(url)}"));
    }
}
