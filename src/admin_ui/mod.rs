mod handlers;
mod handlers_update;
mod http;
mod install;
mod present;
mod tunnel;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_routes;
#[cfg(test)]
mod tests_routes_parity;
#[cfg(test)]
mod tests_routes_update;

pub use http::is_local_admin_request;
pub use tunnel::{
    active_tunnel_url, detect_tunnel_providers, normalize_public_base_url, stop_quick_tunnel,
    TunnelProviderStatus,
};

use self::http::*;
use self::tunnel::{invalidate_tunnel_provider_cache, start_quick_tunnel};
use crate::guard;
use crate::mcp::AppState;
use crate::policy::{CreateAgentParams, PolicyConfig, AGENT_COLOR_PALETTE, ALL_TOOLS};
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

const ADMIN_HTML: &str = include_str!("ui.html");
const ADMIN_FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none"><rect x="1.5" y="1.5" width="29" height="29" rx="7" fill="#141413" stroke="#2C2C2A" stroke-width="1"/><circle cx="25" cy="7" r="2.2" fill="#E84A27"/><rect x="6.5" y="9.5" width="19" height="14" rx="2.2" stroke="#F5F3EE" stroke-width="1.8"/><line x1="7" y1="13.5" x2="25" y2="13.5" stroke="#F5F3EE" stroke-width="1.5"/><path d="M10.5 16.3L13.6 18.7L10.5 21.1" stroke="#F5F3EE" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

struct AdminControl {
    state: Arc<AppState>,
    base_url: String,
    primary_url: String,
}

#[derive(Deserialize)]
struct CreateAgentReq {
    name: String,
    #[serde(flatten)]
    setup: crate::policy::AgentSetup,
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

fn ext_token_configured() -> bool {
    std::env::var("MINI_MCP_EXT_TOKEN")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
}

pub(crate) fn resolve_cws_url_from_id(raw: Option<&str>) -> Option<String> {
    let id = raw?.trim();
    if id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p')) {
        Some(format!("https://chromewebstore.google.com/detail/{id}"))
    } else {
        None
    }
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

fn cached_tool_defs() -> &'static [Value] {
    static TOOL_DEFS: OnceLock<Vec<Value>> = OnceLock::new();
    TOOL_DEFS.get_or_init(build_tool_defs)
}

pub(super) fn normalize_html_newlines(s: &str) -> std::borrow::Cow<'_, str> {
    if s.contains('\r') {
        std::borrow::Cow::Owned(s.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

fn render_admin_html() -> String {
    // Keep the portal self-contained in the executable, with inspectable source modules.
    // Normalize CRLF/CR to LF so Windows builds emit identical bytes and WHATWG-compliant CSP hashes.
    let html = ADMIN_HTML
        .replace("__MINI_MCP_VERSION__", env!("CARGO_PKG_VERSION"))
        .replace("/* portal.css */", include_str!("portal.css"))
        .replace("/* utilities.css */", include_str!("utilities.css"))
        .replace("/* console.css */", include_str!("console.css"))
        .replace("/* console.js */", include_str!("console.js"))
        .replace("/* illustrations.js */", include_str!("illustrations.js"))
        .replace("/* portal.js */", include_str!("portal.js"))
        .replace("/* access.js */", include_str!("access.js"))
        .replace("/* activity.js */", include_str!("activity.js"))
        .replace("/* guide.js */", include_str!("guide.js"))
        .replace("/* utilities.js */", include_str!("utilities.js"))
        .replace(
            "/* utilities_activity.js */",
            include_str!("utilities_activity.js"),
        )
        .replace(
            "/* utilities_settings.js */",
            include_str!("utilities_settings.js"),
        )
        .replace("/* catalog.js */", include_str!("catalog.js"));
    if html.contains('\r') {
        normalize_html_newlines(&html).into_owned()
    } else {
        html
    }
}

impl AdminControl {
    fn effective_primary_url(&self) -> String {
        let effective_secret = self
            .state
            .policy
            .effective_primary_secret_path(&self.state.secret_path);
        if effective_secret == self.state.secret_path {
            self.primary_url.clone()
        } else {
            format!(
                "{}{}",
                self.base_url.trim_end_matches('/'),
                effective_secret
            )
        }
    }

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
                AdminResponse::ui_bundle(&headers, method == Method::HEAD)
            }
            (&Method::GET, "/api/admin/state") => self.handle_state().await,
            (&Method::GET, "/api/admin/audit") => {
                handlers::handle_audit(query_str.as_deref()).await
            }
            (&Method::GET, "/api/admin/failures") => {
                handlers::handle_failures(query_str.as_deref()).await
            }
            (&Method::POST, "/api/admin/guard-test") => {
                handlers::handle_guard_test(&self.state, &headers, req.into_body()).await
            }
            (&Method::GET, "/api/admin/ptys") => handlers::handle_ptys_list(&self.state),
            (&Method::GET, "/api/admin/rollbacks") => handlers::handle_rollbacks_list(&self.state),
            (&Method::GET, "/api/admin/browser-tabs") => {
                handlers_update::handle_browser_tabs(&self.state).await
            }
            (&Method::POST, "/api/admin/handoff/resolve") => {
                handlers::handle_handoff_resolve(&self.state, &headers, req.into_body()).await
            }
            (&Method::POST, "/api/admin/reload-extension") => {
                handlers_update::handle_reload_extension(&self.state).await
            }
            (&Method::POST, "/api/admin/open-chrome-extensions") => {
                handlers_update::handle_open_chrome_extensions().await
            }
            (&Method::POST, "/api/admin/open-extension-dir") => {
                handlers_update::handle_open_extension_dir(&self.state).await
            }
            (&Method::POST, "/api/admin/update/check") => {
                handlers_update::handle_update_check(&self.state).await
            }
            (&Method::POST, "/api/admin/update/apply") => {
                handlers_update::handle_update_apply(&self.state, &headers, req.into_body()).await
            }
            (&Method::GET, "/api/admin/mcp-config") => {
                let primary_url = self.effective_primary_url();
                handlers::handle_mcp_config(
                    &self.state,
                    query_str.as_deref(),
                    &self.base_url,
                    &primary_url,
                )
            }
            (&Method::GET, "/api/admin/doctor") => {
                handlers_update::handle_doctor(&self.state, &self.base_url).await
            }
            (&Method::POST, "/api/admin/tunnel/install") => {
                // Installing software always requires an explicit request from the portal.
                if headers.get("x-mini-install").and_then(|v| v.to_str().ok())
                    != Some("cloudflared")
                {
                    return AdminResponse::json_err(
                        StatusCode::BAD_REQUEST,
                        "Confirm installation in Settings.",
                    );
                }
                match tokio::task::spawn_blocking(install::install_cloudflared).await {
                    Ok(Ok(())) => {
                        invalidate_tunnel_provider_cache();
                        AdminResponse::json_ok(json!({ "ok": true }))
                    }
                    Ok(Err(err)) => {
                        invalidate_tunnel_provider_cache();
                        AdminResponse::json_err(StatusCode::BAD_GATEWAY, err.to_string())
                    }
                    Err(_) => AdminResponse::json_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Could not finish installation.",
                    ),
                }
            }
            (&Method::POST, "/api/admin/tunnel/start") => self.handle_tunnel_start().await,
            (&Method::POST, "/api/admin/tunnel/stop") => self.handle_tunnel_stop().await,
            (&Method::POST, "/api/admin/service/auto-restart") => {
                handlers_update::handle_service_auto_restart(&headers, req.into_body()).await
            }
            (&Method::POST, "/api/admin/service/shutdown") => {
                handlers_update::handle_service_shutdown(&self.state).await
            }
            (&Method::POST, "/api/admin/test-link") => {
                let primary_url = self.effective_primary_url();
                handlers::handle_test_link(
                    &self.state,
                    &headers,
                    req.into_body(),
                    &self.base_url,
                    &primary_url,
                )
                .await
            }
            (&Method::POST, "/api/admin/reload") => {
                let policy = self.state.policy.clone();
                match tokio::task::spawn_blocking(move || policy.reload()).await {
                    Ok(Ok(cfg)) => AdminResponse::json_ok(cfg),
                    Ok(Err(e)) => {
                        AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                    }
                    Err(e) => {
                        AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                    }
                }
            }
            (&Method::POST, "/api/admin/preset") => {
                handlers::handle_preset(&headers, req.into_body()).await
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
                    if agent_id.eq_ignore_ascii_case("primary") {
                        return handlers::handle_primary_rotate(&self.state, &self.base_url).await;
                    }
                    return handlers::handle_agent_rotate(&self.state, &agent_id, &self.base_url)
                        .await;
                }
            }

            if !rest.is_empty() && !rest.contains('/') {
                let agent_id = match Self::decode_path_segment(rest, "agent id") {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                match *method {
                    Method::PATCH => {
                        if agent_id.eq_ignore_ascii_case("primary") {
                            let primary_url = self.effective_primary_url();
                            return handlers::handle_primary_patch(
                                &self.state,
                                headers,
                                body,
                                &primary_url,
                            )
                            .await;
                        }
                        return handlers::handle_agent_patch(&self.state, headers, body, &agent_id)
                            .await;
                    }
                    Method::DELETE => {
                        if agent_id.eq_ignore_ascii_case("primary") {
                            return AdminResponse::json_err(
                                StatusCode::BAD_REQUEST,
                                "Primary agent cannot be deleted",
                            );
                        }
                        let policy = self.state.policy.clone();
                        return match tokio::task::spawn_blocking(move || {
                            policy.delete_agent(&agent_id)
                        })
                        .await
                        {
                            Ok(Ok(true)) => AdminResponse::json_ok(json!({ "deleted": true })),
                            Ok(Ok(false)) => {
                                AdminResponse::json_err(StatusCode::NOT_FOUND, "not found")
                            }
                            Ok(Err(e)) => AdminResponse::json_err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                e.to_string(),
                            ),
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
        let policy_snap = self.state.policy.snapshot();
        let configured_ext_dir = policy_snap.auto_update.extension_dir.clone();
        let sysmon = self.state.sysmon.clone();
        let ((rss_mb, cpu_pct), tunnel_providers, extension_dir, auto_restart_enabled) =
            tokio::task::spawn_blocking(move || {
                (
                    sysmon.self_process_stats(),
                    detect_tunnel_providers(),
                    crate::updater::apply::resolve_extension_dir(configured_ext_dir.as_deref())
                        .map(|p| p.to_string_lossy().into_owned()),
                    crate::updater::apply::is_auto_restart_enabled(),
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
                true,
            ));
        let (prot_paths, prot_services) = guard::protected_lists();
        let (bind_url, _) = crate::resolve_local_bind_url();
        let cws_id = std::env::var("MINI_MCP_CWS_EXTENSION_ID").ok();
        let cws_url = resolve_cws_url_from_id(cws_id.as_deref());
        let primary_url = self.effective_primary_url();
        AdminResponse::json_ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "base_url": self.base_url.trim_end_matches('/'),
            "primary_url": primary_url,
            "primary_enabled": policy_snap.primary_enabled,
            "local_url": bind_url,
            "cws_url": cws_url,
            "is_public_https": self.base_url.starts_with("https://"),
            "auto_restart_enabled": auto_restart_enabled,
            "tunnel_active": tunnel_url.is_some(),
            "tunnel_url": tunnel_url,
            "tunnel_providers": tunnel_providers,
            "cloudflared_install": install::cloudflared_install_status(),
            "policy_path": self.state.policy.path().to_string_lossy(),
            "tools": ALL_TOOLS,
            "palette": AGENT_COLOR_PALETTE,
            "revision": policy_snap.revision(),
            "policy": policy_snap,
            "update": self.state.updater.status_json(),
            "extension": self.state.ext_bridge.status(),
            "extension_dir": extension_dir,
            "pending_handoffs": self.state.handoffs.list_pending(),
            "tool_defs": cached_tool_defs(),
            "metrics": metrics_snap,
            "host": {
                "rss_mb": rss_mb,
                "cpu_pct": cpu_pct,
                "pid": std::process::id(),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "port": crate::configured_port(),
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

    async fn handle_tunnel_start(&self) -> AdminResponse {
        let port = crate::configured_port();
        match tokio::task::spawn_blocking(move || start_quick_tunnel(port)).await {
            Ok(Ok(url)) => AdminResponse::json_ok(json!({ "active": true, "url": url })),
            Ok(Err(err)) => AdminResponse::json_err(StatusCode::BAD_GATEWAY, err),
            Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }

    async fn handle_tunnel_stop(&self) -> AdminResponse {
        match tokio::task::spawn_blocking(stop_quick_tunnel).await {
            Ok(()) => AdminResponse::json_ok(json!({ "active": false })),
            Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }

    fn parse_if_match_revision(headers: &HeaderMap) -> Option<String> {
        let header = headers.get("if-match")?;
        let Ok(raw) = header.to_str() else {
            return Some(String::new());
        };
        let trimmed = raw.trim();
        if trimmed == "*" {
            return None;
        }
        let unweak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
        Some(unweak.trim_matches('"').to_owned())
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
        if let Err(msg) = cfg.validate_for_save(Some(&self.state.secret_path)) {
            return AdminResponse::json_err(StatusCode::BAD_REQUEST, msg);
        }
        let policy = self.state.policy.clone();
        let revision = Self::parse_if_match_revision(headers);
        match tokio::task::spawn_blocking(move || policy.save_if_current(cfg, revision.as_deref()))
            .await
        {
            Ok(Ok(Some(saved))) => AdminResponse::json_ok(saved),
            Ok(Ok(None)) => AdminResponse::json_err(
                StatusCode::PRECONDITION_FAILED,
                "Settings changed elsewhere. Reload and review your changes.",
            ),
            Ok(Err(e)) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }

    async fn handle_agent_create(&self, headers: &HeaderMap, body: Body) -> AdminResponse {
        let body: CreateAgentReq =
            match read_json_body(headers, body, 64 * 1024, "Invalid JSON").await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
        let policy = self.state.policy.clone();
        match tokio::task::spawn_blocking(move || {
            policy.create_agent(CreateAgentParams {
                name: body.name,
                preset: body.preset,
                enable_seat: body.enable_seat,
                enable_monitor: body.enable_monitor,
                mon_width: body.mon_width,
                mon_height: body.mon_height,
                color: body.color,
                setup: body.setup,
            })
        })
        .await
        {
            Ok(Ok(agent)) => {
                let url = format!(
                    "{}{}",
                    self.base_url.trim_end_matches('/'),
                    agent.secret_path
                );
                AdminResponse::json_status(
                    StatusCode::CREATED,
                    json!({ "agent": agent, "url": url }),
                )
            }
            Ok(Err(e)) => AdminResponse::json_err(StatusCode::BAD_REQUEST, e.to_string()),
            Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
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
