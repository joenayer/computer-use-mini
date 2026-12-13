mod handlers;
mod tunnel;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_routes;

pub use tunnel::{
    active_tunnel_url, detect_tunnel_providers, normalize_public_base_url, stop_quick_tunnel,
    TunnelProviderStatus,
};

use self::tunnel::start_quick_tunnel;
use crate::guard;
use crate::mcp::AppState;
use crate::policy::{PolicyConfig, AGENT_COLOR_PALETTE, ALL_TOOLS};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ADMIN_HTML: &str = include_str!("ui.html");
const ADMIN_FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none"><rect x="1.5" y="1.5" width="29" height="29" rx="7" fill="#141413" stroke="#2C2C2A" stroke-width="1"/><circle cx="25" cy="7" r="2.2" fill="#E84A27"/><rect x="6.5" y="9.5" width="19" height="14" rx="2.2" stroke="#F5F3EE" stroke-width="1.8"/><line x1="7" y1="13.5" x2="25" y2="13.5" stroke="#F5F3EE" stroke-width="1.5"/><path d="M10.5 16.3L13.6 18.7L10.5 21.1" stroke="#F5F3EE" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

enum AdminResponse {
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
    fn json_ok(body: impl serde::Serialize) -> Self {
        Self::json_status(StatusCode::OK, body)
    }

    fn json_status(status: StatusCode, body: impl serde::Serialize) -> Self {
        match serde_json::to_value(body) {
            Ok(val) => Self::Json { status, body: val },
            Err(e) => Self::json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("serialization error: {e}"),
            ),
        }
    }

    fn json_err(status: StatusCode, msg: impl Into<String>) -> Self {
        Self::Json {
            status,
            body: json!({ "ok": false, "error": msg.into() }),
        }
    }

    fn html_ok(html: String) -> Self {
        Self::Html(html)
    }

    fn svg_ok(body: &'static str, cache_control: &'static str) -> Self {
        Self::Svg {
            body,
            cache_control,
        }
    }

    fn text_err(status: StatusCode, body: &'static str) -> Self {
        Self::Text { status, body }
    }

    #[cfg(test)]
    fn status(&self) -> StatusCode {
        match self {
            Self::Json { status, .. } | Self::Text { status, .. } => *status,
            Self::Html(_) | Self::Svg { .. } => StatusCode::OK,
        }
    }

    fn into_http_response(self) -> Response {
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

struct AdminControl {
    state: Arc<AppState>,
    base_url: String,
    primary_url: String,
}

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

fn is_local_admin_peer_and_headers(peer: SocketAddr, headers: &HeaderMap) -> bool {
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

async fn read_json_body<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    invalid_msg: &'static str,
) -> Result<T, AdminResponse> {
    let bytes = read_body_with_limit(headers, body, limit).await?;
    serde_json::from_slice::<T>(&bytes)
        .map_err(|_| AdminResponse::json_err(StatusCode::BAD_REQUEST, invalid_msg))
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

fn local_port() -> u16 {
    std::env::var("MINI_MCP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8790)
}

fn detect_extension_dir() -> Option<String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("extension"));
            }
            candidates.push(dir.join("extension"));
        }
    }
    candidates.push(
        guard::user_home_dir()
            .join(".local")
            .join("share")
            .join("computer-use-mini")
            .join("extension"),
    );
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("extension"));
    }
    for dir in candidates {
        if dir.join("manifest.json").is_file() {
            return Some(dir.to_string_lossy().into_owned());
        }
    }
    None
}

fn ext_token_configured() -> bool {
    std::env::var("MINI_MCP_EXT_TOKEN")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
}

fn build_tool_defs() -> Vec<Value> {
    crate::mcp::tool_definitions()
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|def| {
            let bytes = serde_json::to_string(&def).map(|s| s.len()).unwrap_or(0);
            let ann = def.get("annotations");
            json!({
                "name": def.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                "description": def.get("description").and_then(|v| v.as_str()).unwrap_or(""),
                "read_only": ann.and_then(|a| a.get("readOnlyHint")).and_then(|v| v.as_bool()).unwrap_or(false),
                "destructive": ann.and_then(|a| a.get("destructiveHint")).and_then(|v| v.as_bool()).unwrap_or(false),
                "idempotent": ann.and_then(|a| a.get("idempotentHint")).and_then(|v| v.as_bool()).unwrap_or(false),
                "bytes": bytes,
            })
        })
        .collect()
}

fn render_admin_html() -> String {
    ADMIN_HTML.replace("__MINI_MCP_VERSION__", env!("CARGO_PKG_VERSION"))
}

impl AdminControl {
    async fn handle(self, peer: SocketAddr, req: Request<Body>) -> AdminResponse {
        let path = req.uri().path().to_string();
        let is_api = path.starts_with("/api/admin/");
        if !is_local_admin_peer_and_headers(peer, req.headers()) {
            let msg = "Admin UI/API is strictly localhost-only";
            return if is_api {
                AdminResponse::json_err(StatusCode::FORBIDDEN, msg)
            } else {
                AdminResponse::text_err(StatusCode::FORBIDDEN, msg)
            };
        }

        let query_str = req.uri().query().map(|s| s.to_string());
        let method = req.method().clone();
        let headers = req.headers().clone();

        if is_api && method != Method::GET && !is_allowed_csrf(&headers) {
            return AdminResponse::json_err(
                StatusCode::FORBIDDEN,
                "CSRF protection: cross-site request rejected",
            );
        }

        match (&method, path.as_str()) {
            (&Method::GET | &Method::HEAD, "/favicon.ico") => {
                let body = if method == Method::HEAD {
                    ""
                } else {
                    ADMIN_FAVICON_SVG
                };
                AdminResponse::svg_ok(body, "public, max-age=86400")
            }
            (&Method::GET | &Method::HEAD, "/ui" | "/ui/") => {
                let html = if method == Method::HEAD {
                    String::new()
                } else {
                    render_admin_html()
                };
                AdminResponse::html_ok(html)
            }
            (&Method::GET, "/api/admin/state") => self.handle_state().await,
            (&Method::GET, "/api/admin/audit") => {
                handlers::handle_audit(query_str.as_deref()).await
            }
            (&Method::POST, "/api/admin/guard-test") => {
                handlers::handle_guard_test(&self.state, &headers, req.into_body()).await
            }
            (&Method::GET, "/api/admin/ptys") => handlers::handle_ptys_list(&self.state),
            (&Method::GET, "/api/admin/rollbacks") => handlers::handle_rollbacks_list(&self.state),
            (&Method::GET, "/api/admin/browser-tabs") => {
                handlers::handle_browser_tabs(&self.state).await
            }
            (&Method::POST, "/api/admin/handoff/resolve") => {
                self.handle_handoff_resolve(&headers, req.into_body()).await
            }
            (&Method::POST, "/api/admin/reload-extension") => {
                handlers::handle_reload_extension(&self.state).await
            }
            (&Method::POST, "/api/admin/open-chrome-extensions") => {
                handlers::handle_open_chrome_extensions()
            }
            (&Method::POST, "/api/admin/open-extension-dir") => {
                handlers::handle_open_extension_dir(&self.state)
            }
            (&Method::POST, "/api/admin/update/check") => {
                handlers::handle_update_check(&self.state).await
            }
            (&Method::POST, "/api/admin/update/apply") => {
                handlers::handle_update_apply(&self.state, &headers, req.into_body()).await
            }
            (&Method::GET, "/api/admin/mcp-config") => handlers::handle_mcp_config(
                &self.state,
                query_str.as_deref(),
                &self.base_url,
                &self.primary_url,
            ),
            (&Method::GET, "/api/admin/doctor") => {
                handlers::handle_doctor(&self.state, &self.base_url)
            }
            (&Method::POST, "/api/admin/tunnel/start") => self.handle_tunnel_start().await,
            (&Method::POST, "/api/admin/tunnel/stop") => self.handle_tunnel_stop().await,
            (&Method::POST, "/api/admin/test-link") => {
                self.handle_test_link(&headers, req.into_body()).await
            }
            (&Method::GET, "/api/admin/policy") => {
                AdminResponse::json_ok(self.state.policy.snapshot())
            }
            (&Method::POST, "/api/admin/reload") => match self.state.policy.reload() {
                Ok(cfg) => AdminResponse::json_ok(cfg),
                Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            },
            (&Method::POST, "/api/admin/preset") => {
                self.handle_preset(&headers, req.into_body()).await
            }
            (&Method::PUT, "/api/admin/policy") => {
                self.handle_policy_put(&headers, req.into_body()).await
            }
            (&Method::POST, "/api/admin/agents") => {
                self.handle_agent_create(&headers, req.into_body()).await
            }
            _ => {
                self.dispatch_dynamic(&method, &path, &headers, req.into_body())
                    .await
            }
        }
    }

    fn decode_path_segment(raw: &str, label: &str) -> Result<String, AdminResponse> {
        let decoded = percent_encoding::percent_decode_str(raw)
            .decode_utf8_lossy()
            .into_owned();
        if decoded.trim().is_empty() {
            return Err(AdminResponse::json_err(
                StatusCode::BAD_REQUEST,
                format!("empty {label}"),
            ));
        }
        Ok(decoded)
    }

    async fn dispatch_dynamic(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: Body,
    ) -> AdminResponse {
        if let Some(raw_pty_id) = path.strip_prefix("/api/admin/ptys/") {
            if *method == Method::DELETE && !raw_pty_id.is_empty() && !raw_pty_id.contains('/') {
                let pty_id = match Self::decode_path_segment(raw_pty_id, "pty id") {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                return handlers::handle_pty_kill(&self.state, &pty_id).await;
            }
        }

        if let Some(rest) = path.strip_prefix("/api/admin/rollbacks/") {
            if let Some(raw_rb_id) = rest.strip_suffix("/restore") {
                if *method == Method::POST && !raw_rb_id.is_empty() && !raw_rb_id.contains('/') {
                    let rb_id = match Self::decode_path_segment(raw_rb_id, "rollback id") {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    return handlers::handle_rollback_restore(&self.state, &rb_id).await;
                }
            }
        }

        if let Some(rest) = path.strip_prefix("/api/admin/agents/") {
            if let Some(raw_agent_id) = rest.strip_suffix("/rotate") {
                if *method == Method::POST
                    && !raw_agent_id.is_empty()
                    && !raw_agent_id.contains('/')
                {
                    let agent_id = match Self::decode_path_segment(raw_agent_id, "agent id") {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    return handlers::handle_agent_rotate(&self.state, &agent_id, &self.base_url);
                }
            }

            if !rest.is_empty() && !rest.contains('/') {
                let agent_id = match Self::decode_path_segment(rest, "agent id") {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                match *method {
                    Method::PATCH => {
                        return handlers::handle_agent_patch(&self.state, headers, body, &agent_id)
                            .await;
                    }
                    Method::DELETE => {
                        return match self.state.policy.delete_agent(&agent_id) {
                            Ok(true) => AdminResponse::json_ok(json!({ "deleted": true })),
                            Ok(false) => {
                                AdminResponse::json_err(StatusCode::NOT_FOUND, "not found")
                            }
                            Err(e) => AdminResponse::json_err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                e.to_string(),
                            ),
                        };
                    }
                    _ => {}
                }
            }
        }

        if path.starts_with("/api/admin/") {
            AdminResponse::json_err(StatusCode::NOT_FOUND, "Not Found")
        } else {
            AdminResponse::text_err(StatusCode::NOT_FOUND, "Not Found")
        }
    }

    async fn handle_state(&self) -> AdminResponse {
        let tunnel_url = active_tunnel_url();
        let active_ptys = self.state.pty.active_count();
        let active_cdp_sessions = self.state.browser.active_session_count().await;
        let metrics_snap = self
            .state
            .metrics
            .snapshot(active_ptys, active_cdp_sessions);
        let sysmon = self.state.sysmon.clone();
        let ((rss_mb, cpu_pct), tunnel_providers, extension_dir) =
            tokio::task::spawn_blocking(move || {
                (
                    sysmon.self_process_stats(),
                    detect_tunnel_providers(),
                    detect_extension_dir(),
                )
            })
            .await
            .unwrap_or((
                (0.0, 0.0),
                tunnel::TunnelProviderStatus {
                    cloudflared: false,
                    tailscale: false,
                    ngrok: false,
                    cloudflared_install_cmd: "",
                },
                None,
            ));
        let (prot_paths, prot_services) = guard::protected_lists();
        AdminResponse::json_ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "base_url": self.base_url,
            "primary_url": self.primary_url,
            "is_public_https": self.base_url.starts_with("https://"),
            "tunnel_active": tunnel_url.is_some(),
            "tunnel_url": tunnel_url,
            "tunnel_providers": tunnel_providers,
            "policy_path": self.state.policy.path().to_string_lossy(),
            "tools": ALL_TOOLS,
            "palette": AGENT_COLOR_PALETTE,
            "policy": self.state.policy.snapshot(),
            "update": self.state.updater.status_json(),
            "extension": self.state.ext_bridge.status(),
            "extension_dir": extension_dir,
            "pending_handoffs": self.state.handoffs.list_pending(),
            "tool_defs": build_tool_defs(),
            "metrics": metrics_snap,
            "host": {
                "rss_mb": rss_mb,
                "cpu_pct": cpu_pct,
                "pid": std::process::id(),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "port": local_port(),
                "oauth_configured": self.state.oauth_upstream.is_some(),
                "ext_token_configured": ext_token_configured(),
            },
            "recent_activity": self.state.metrics.recent_activity(),
            "protected": {
                "paths": prot_paths,
                "services": prot_services,
            }
        }))
    }

    async fn handle_handoff_resolve(&self, headers: &HeaderMap, body: Body) -> AdminResponse {
        let bytes = match read_body_with_limit(headers, body, 16 * 1024).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let val: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                return AdminResponse::json_err(
                    StatusCode::BAD_REQUEST,
                    format!("invalid json: {e}"),
                );
            }
        };
        let Some(id) = val
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            return AdminResponse::json_err(StatusCode::BAD_REQUEST, "missing 'id'");
        };
        let approved = val
            .get("approved")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let reply = val.get("reply").and_then(|v| v.as_str()).map(String::from);
        let resolved = self.state.handoffs.resolve(id, approved, reply);
        AdminResponse::json_ok(json!({
            "ok": true,
            "resolved": resolved,
            "id": id,
            "approved": approved
        }))
    }

    async fn handle_tunnel_start(&self) -> AdminResponse {
        let port = local_port();
        match tokio::task::spawn_blocking(move || start_quick_tunnel(port)).await {
            Ok(Ok(url)) => AdminResponse::json_ok(json!({ "active": true, "url": url })),
            Ok(Err(err)) => AdminResponse::json_status(
                StatusCode::BAD_REQUEST,
                json!({ "ok": false, "active": false, "error": err }),
            ),
            Err(e) => AdminResponse::json_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "ok": false, "active": false, "error": e.to_string() }),
            ),
        }
    }

    async fn handle_tunnel_stop(&self) -> AdminResponse {
        match tokio::task::spawn_blocking(stop_quick_tunnel).await {
            Ok(()) => AdminResponse::json_ok(json!({ "active": false })),
            Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }

    async fn handle_test_link(&self, headers: &HeaderMap, body: Body) -> AdminResponse {
        let body: TestLinkReq = match read_json_body(headers, body, 16 * 1024, "Invalid JSON").await
        {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let target = body.url.trim().to_string();
        let port = local_port();
        let cfg = self.state.policy.snapshot();
        if !is_allowed_test_link(&target, &self.primary_url, &self.base_url, port, &cfg) {
            return AdminResponse::json_err(
                StatusCode::FORBIDDEN,
                "Link target does not match this server",
            );
        }
        let t0 = Instant::now();
        let rpc = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {
                    "name": "control-center",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap_or_else(|_| self.state.http_client.clone());
        match client
            .post(&target)
            .timeout(Duration::from_secs(6))
            .json(&rpc)
            .send()
            .await
        {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let latency_ms = t0.elapsed().as_millis() as u64;
                let ok = if status == 200 {
                    const MAX_TEST_LINK_BODY: usize = 64 * 1024;
                    let mut buf = Vec::new();
                    let mut read_ok = true;
                    loop {
                        match resp.chunk().await {
                            Ok(Some(chunk)) => {
                                if buf.len().saturating_add(chunk.len()) > MAX_TEST_LINK_BODY {
                                    read_ok = false;
                                    break;
                                }
                                buf.extend_from_slice(&chunk);
                            }
                            Ok(None) => break,
                            Err(_) => {
                                read_ok = false;
                                break;
                            }
                        }
                    }
                    read_ok
                        && serde_json::from_slice::<Value>(&buf)
                            .ok()
                            .and_then(|j| j.get("result").cloned())
                            .is_some()
                } else {
                    false
                };
                AdminResponse::json_ok(json!({
                    "ok": ok,
                    "status": status,
                    "latency_ms": latency_ms
                }))
            }
            Err(e) => AdminResponse::json_ok(json!({ "ok": false, "error": e.to_string() })),
        }
    }

    async fn handle_preset(&self, headers: &HeaderMap, body: Body) -> AdminResponse {
        let body: PresetReq = match read_json_body(headers, body, 64 * 1024, "Invalid JSON").await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        if !matches!(
            body.preset.as_str(),
            "full" | "coder" | "browser" | "readonly"
        ) {
            return AdminResponse::json_err(StatusCode::BAD_REQUEST, "unknown preset");
        }
        AdminResponse::json_ok(crate::policy::PermissionSet::from_preset(&body.preset))
    }

    async fn handle_policy_put(&self, headers: &HeaderMap, body: Body) -> AdminResponse {
        let mut cfg: PolicyConfig =
            match read_json_body(headers, body, 1024 * 1024, "Invalid policy JSON").await {
                Ok(c) => c,
                Err(resp) => return resp,
            };
        if let Some(raw_url) = cfg.public_base_url.as_deref() {
            match normalize_public_base_url(raw_url) {
                Ok(norm) => cfg.public_base_url = norm,
                Err(msg) => return AdminResponse::json_err(StatusCode::BAD_REQUEST, msg),
            }
        }
        match self.state.policy.save_config(cfg) {
            Ok(saved) => AdminResponse::json_ok(saved),
            Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }

    async fn handle_agent_create(&self, headers: &HeaderMap, body: Body) -> AdminResponse {
        let body: CreateAgentReq =
            match read_json_body(headers, body, 64 * 1024, "Invalid JSON").await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
        match self.state.policy.create_agent(
            body.name,
            body.preset,
            body.enable_seat,
            body.enable_monitor,
            body.mon_width,
            body.mon_height,
            body.color,
        ) {
            Ok(agent) => {
                let url = format!("{}{}", self.base_url, agent.secret_path);
                AdminResponse::json_status(
                    StatusCode::CREATED,
                    json!({ "agent": agent, "url": url }),
                )
            }
            Err(e) => AdminResponse::json_err(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }
}

pub async fn handle_admin_request(
    state: Arc<AppState>,
    peer: SocketAddr,
    req: Request<Body>,
    base_url: String,
    primary_url: String,
) -> Response {
    let control = AdminControl {
        state,
        base_url,
        primary_url,
    };
    control.handle(peer, req).await.into_http_response()
}
