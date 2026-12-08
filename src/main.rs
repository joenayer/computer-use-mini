#![recursion_limit = "256"]

mod admin_ui;
mod browser;
mod desktop;
mod ext_bridge;
mod fs_ops;
mod guard;
mod mcp;
mod metrics;
mod policy;
mod shell;
mod sysinfo_mod;
mod tui;

use axum::{
    body::Body,
    extract::{ws::WebSocketUpgrade, ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tracing::info;

const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const MAX_RPC_BATCH_SIZE: usize = 64;
const DEFAULT_MCP_PORT: u16 = 8790;

fn normalize_secret_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') {
        Some(trimmed.to_string())
    } else {
        Some(format!("/{trimmed}"))
    }
}

/// Split a full capability URL such as `https://host/prefix/mcp-abc` into
/// `(base_url, secret_path)` without ever splitting inside the `http(s)://` scheme.
fn split_capability_url(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let scheme_pos = trimmed.find("://")?;
    let scheme = &trimmed[..scheme_pos];
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let after_scheme = scheme_pos + 3;
    let rel_slash = trimmed[after_scheme..].rfind('/')?;
    let slash_idx = after_scheme + rel_slash;
    let base = &trimmed[..slash_idx];
    let seg = &trimmed[slash_idx + 1..];
    if base.len() <= after_scheme || seg.is_empty() {
        return None;
    }
    Some((base.to_string(), format!("/{seg}")))
}

fn read_secret_path() -> String {
    if let Ok(p) = std::env::var("MINI_MCP_SECRET_PATH") {
        if let Some(norm) = normalize_secret_path(&p) {
            return norm;
        }
    }
    let path = guard::user_home_dir()
        .join("computer-use-mini")
        .join("secrets")
        .join("gemini-url.txt");
    if let Ok(content) = fs::read_to_string(&path) {
        if let Some((_, seg)) = split_capability_url(&content) {
            return seg;
        }
    }
    "/mcp-staging".to_string()
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    resp
}

fn cached_icon() -> Option<&'static [u8]> {
    static ICON: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ICON.get_or_init(|| {
        let p = guard::user_home_dir()
            .join("computer-use-mini")
            .join("gateway")
            .join("icon.png");
        fs::read(p).ok()
    })
    .as_deref()
}

async fn read_body_bounded(body: Body) -> Result<axum::body::Bytes, Response> {
    match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => Ok(b),
        Err(e) => {
            let msg = e.to_string();
            let status = if msg.to_lowercase().contains("length limit") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            Err(with_security_headers(
                (status, format!("Failed to read request body: {msg}")).into_response(),
            ))
        }
    }
}

async fn handle_mcp_request(
    State(state): State<Arc<mcp::AppState>>,
    agent_id: Option<String>,
    perms: policy::PermissionSet,
    headers: HeaderMap,
    method: Method,
    body: axum::body::Bytes,
) -> Response {
    if method == Method::DELETE {
        return with_security_headers(StatusCode::NO_CONTENT.into_response());
    }
    if method != Method::POST {
        let mut h = HeaderMap::new();
        h.insert("allow", HeaderValue::from_static("POST, DELETE"));
        return with_security_headers(
            (
                StatusCode::METHOD_NOT_ALLOWED,
                h,
                "Use POST with JSON-RPC 2.0 for MCP requests",
            )
                .into_response(),
        );
    }

    let req_val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return with_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {"code": -32700, "message": format!("Parse error: {e}")}
                    })),
                )
                    .into_response(),
            );
        }
    };

    let incoming_sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let is_initialize = req_val.get("method").and_then(|v| v.as_str()) == Some("initialize");
    let mut resp_headers = HeaderMap::new();
    if let Some(ref sid) = incoming_sid {
        if let Ok(hv) = HeaderValue::from_str(sid) {
            resp_headers.insert("mcp-session-id", hv);
        }
    } else if is_initialize {
        let new_sid = uuid::Uuid::new_v4().to_string();
        if let Ok(hv) = HeaderValue::from_str(&new_sid) {
            resp_headers.insert("mcp-session-id", hv);
        }
    }

    if let Some(arr) = req_val.as_array() {
        if arr.is_empty() {
            return with_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {"code": -32600, "message": "Invalid Request: empty batch"}
                    })),
                )
                    .into_response(),
            );
        }
        if arr.len() > MAX_RPC_BATCH_SIZE {
            return with_security_headers(
                (
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32600,
                            "message": format!("Invalid Request: batch size {} exceeds limit {}", arr.len(), MAX_RPC_BATCH_SIZE)
                        }
                    })),
                )
                    .into_response(),
            );
        }
        let mut out = Vec::new();
        for item in arr {
            if let Some(r) =
                mcp::handle_rpc_for_agent(&state, &perms, agent_id.as_deref(), item.clone()).await
            {
                out.push(r);
            }
        }
        if out.is_empty() {
            return with_security_headers((StatusCode::ACCEPTED, resp_headers).into_response());
        }
        return with_security_headers(
            (StatusCode::OK, resp_headers, Json(Value::Array(out))).into_response(),
        );
    }

    match mcp::handle_rpc_for_agent(&state, &perms, agent_id.as_deref(), req_val).await {
        Some(r) => with_security_headers((StatusCode::OK, resp_headers, Json(r)).into_response()),
        None => with_security_headers((StatusCode::ACCEPTED, resp_headers).into_response()),
    }
}

async fn proxy_to_oauth(state: &mcp::AppState, req: Request<Body>) -> Response {
    let Some(ref upstream) = state.oauth_upstream else {
        return with_security_headers((StatusCode::UNAUTHORIZED, "OAuth required").into_response());
    };
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let url = format!("{}{}", upstream.trim_end_matches('/'), path_and_query);
    let method = req.method().clone();
    let headers = req.headers().clone();
    let body_bytes = match read_body_bounded(req.into_body()).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let mut builder = state.http_client.request(method, &url).body(body_bytes);
    for (k, v) in headers.iter() {
        if k.as_str().eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(k, v);
    }

    match builder.send().await {
        Ok(resp) => {
            let status = resp.status();
            let mut out_headers = HeaderMap::new();
            for (k, v) in resp.headers() {
                let name = k.as_str();
                if !name.eq_ignore_ascii_case("transfer-encoding")
                    && !name.eq_ignore_ascii_case("connection")
                {
                    out_headers.append(k.clone(), v.clone());
                }
            }
            match resp.bytes().await {
                Ok(bytes) => (status, out_headers, bytes).into_response(),
                Err(e) => with_security_headers(
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("OAuth upstream read error: {e}"),
                    )
                        .into_response(),
                ),
            }
        }
        Err(e) => with_security_headers(
            (
                StatusCode::BAD_GATEWAY,
                format!("OAuth upstream unavailable: {e}"),
            )
                .into_response(),
        ),
    }
}

fn is_allowed_ws_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("chrome-extension://")
        || lower.starts_with("moz-extension://")
        || lower.starts_with("extension://")
    {
        return true;
    }
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"));
    let Some(host_port) = rest else {
        return false;
    };
    let host_port = host_port.split('/').next().unwrap_or("");
    if let Some(v6) = host_port.strip_prefix("[::1]") {
        return v6.is_empty()
            || (v6.starts_with(':') && v6[1..].chars().all(|c| c.is_ascii_digit()));
    }
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if let Some(p) = port {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    host == "127.0.0.1" || host == "localhost"
}

fn is_allowed_ws_ext_request(headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
    if let Some(addr) = peer {
        if !addr.ip().is_loopback() {
            return false;
        }
    }
    if !admin_ui::is_local_admin_request(headers) {
        return false;
    }
    const PROXY_HEADERS: &[&str] = &[
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "forwarded",
        "cf-connecting-ip",
        "true-client-ip",
        "via",
    ];
    for h in PROXY_HEADERS {
        if headers.contains_key(*h) {
            return false;
        }
    }
    if let Some(origin_val) = headers.get("origin") {
        let Ok(origin_str) = origin_val.to_str() else {
            return false;
        };
        if !is_allowed_ws_origin(origin_str) {
            return false;
        }
    }
    true
}

async fn ws_ext_handler(
    State(state): State<Arc<mcp::AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !is_allowed_ws_ext_request(&headers, Some(peer)) {
        return with_security_headers(
            (
                StatusCode::FORBIDDEN,
                "Extension WebSocket bridge is strictly localhost-only",
            )
                .into_response(),
        );
    }
    let bridge = state.ext_bridge.clone();
    ws.on_upgrade(move |sock| ext_bridge::ExtensionBridge::handle_ws(sock, bridge))
}

async fn router_handler(State(state): State<Arc<mcp::AppState>>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();

    if path == "/health" {
        return with_security_headers(
            (
                StatusCode::OK,
                Json(json!({
                    "status": "ok",
                    "server": "mini-mcpd",
                    "version": env!("CARGO_PKG_VERSION"),
                    "tools": 21,
                    "extension": state.ext_bridge.status()
                })),
            )
                .into_response(),
        );
    }

    if path == "/metrics" {
        let snap = state.metrics.snapshot(
            state.pty.active_count(),
            state.browser.active_session_count().await,
        );
        return with_security_headers((StatusCode::OK, Json(snap)).into_response());
    }

    if path == "/icon.png" {
        if let Some(bytes) = cached_icon() {
            return (
                StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "image/png")],
                bytes,
            )
                .into_response();
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    if path == "/ui" || path == "/ui/" || path.starts_with("/api/admin/") {
        let fallback_base = resolve_base_url();
        let effective_base = admin_ui::active_tunnel_url()
            .unwrap_or_else(|| state.policy.effective_base_url(&fallback_base));
        let primary_url = format!("{effective_base}{}", state.secret_path);
        return admin_ui::handle_admin_request(state, req, effective_base, primary_url).await;
    }

    if let Some((agent_id, perms)) = state.policy.resolve_for_request(&path, &state.secret_path) {
        let method = req.method().clone();
        let headers = req.headers().clone();
        let body = match read_body_bounded(req.into_body()).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let opt_agent = (agent_id != "global").then_some(agent_id);
        return handle_mcp_request(State(state), opt_agent, perms, headers, method, body).await;
    }

    // Preserve OAuth route (/mcp, /auth/*, /.well-known/*, /register, /token, /authorize)
    proxy_to_oauth(&state, req).await
}

fn format_client_host(host: &str) -> String {
    let trimmed = host.trim();
    match trimmed {
        "" | "0.0.0.0" => "127.0.0.1".to_string(),
        "::" | "[::]" => "[::1]".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    }
}

fn resolve_base_url() -> String {
    if let Ok(pub_url) = std::env::var("MINI_MCP_PUBLIC_URL") {
        let trimmed = pub_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let path = guard::user_home_dir()
        .join("computer-use-mini")
        .join("secrets")
        .join("gemini-url.txt");
    if let Ok(content) = fs::read_to_string(&path) {
        if let Some((base, _)) = split_capability_url(&content) {
            return base;
        }
    }
    let host =
        format_client_host(&std::env::var("MINI_MCP_HOST").unwrap_or_else(|_| "127.0.0.1".into()));
    let port = std::env::var("MINI_MCP_PORT").unwrap_or_else(|_| DEFAULT_MCP_PORT.to_string());
    format!("http://{host}:{port}")
}

fn resolve_capability_url() -> String {
    format!("{}{}", resolve_base_url(), read_secret_path())
}

fn resolve_local_bind_url() -> (String, u16) {
    let host =
        format_client_host(&std::env::var("MINI_MCP_HOST").unwrap_or_else(|_| "127.0.0.1".into()));
    let port: u16 = std::env::var("MINI_MCP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MCP_PORT);
    (format!("http://{host}:{port}"), port)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McpClient {
    Claude,
    Cursor,
    Vscode,
    Gemini,
}

impl McpClient {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "cursor" => Ok(Self::Cursor),
            "vscode" | "vs-code" => Ok(Self::Vscode),
            "gemini" => Ok(Self::Gemini),
            other => anyhow::bail!(
                "unknown --client '{other}'. Supported clients: claude, cursor, vscode, gemini"
            ),
        }
    }
}

fn parse_mcp_config_client(args: &[String]) -> anyhow::Result<Option<McpClient>> {
    match args {
        [] => Ok(None),
        [flag, val] if flag == "--client" => Ok(Some(McpClient::parse(val)?)),
        [single] if single.starts_with("--client=") => {
            let val = single.trim_start_matches("--client=");
            if val.trim().is_empty() {
                anyhow::bail!("--client requires a value: claude, cursor, vscode, or gemini");
            }
            Ok(Some(McpClient::parse(val)?))
        }
        [flag] if flag == "--client" => {
            anyhow::bail!("--client requires a value: claude, cursor, vscode, or gemini");
        }
        other => anyhow::bail!(
            "unexpected arguments for --mcp-config: {}. Expected optional --client <claude|cursor|vscode|gemini>",
            other.join(" ")
        ),
    }
}

fn build_mcp_config_json(url: &str, client: Option<McpClient>) -> Value {
    match client {
        Some(McpClient::Vscode) => json!({
            "servers": {
                "computer-use-mini": {
                    "type": "http",
                    "url": url
                }
            }
        }),
        Some(McpClient::Cursor) => json!({
            "mcpServers": {
                "computer-use-mini": {
                    "url": url
                }
            }
        }),
        Some(McpClient::Claude) | Some(McpClient::Gemini) | None => json!({
            "mcpServers": {
                "computer-use-mini": {
                    "type": "http",
                    "url": url
                }
            }
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

impl DoctorStatus {
    fn badge(self) -> &'static str {
        match self {
            Self::Pass => "[PASS]",
            Self::Warn => "[WARN]",
            Self::Fail => "[FAIL]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DoctorCheck {
    name: String,
    status: DoctorStatus,
    detail: String,
}

impl DoctorCheck {
    fn new(name: impl Into<String>, status: DoctorStatus, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status,
            detail: detail.into(),
        }
    }
}

fn format_doctor_line(check: &DoctorCheck) -> String {
    format!(
        "{} {:<16} {}",
        check.status.badge(),
        check.name,
        check.detail
    )
}

fn format_doctor_report(checks: &[DoctorCheck]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "mini-mcpd v{} doctor\n",
        env!("CARGO_PKG_VERSION")
    ));
    let mut pass = 0usize;
    let mut warn = 0usize;
    let mut fail = 0usize;
    for check in checks {
        match check.status {
            DoctorStatus::Pass => pass += 1,
            DoctorStatus::Warn => warn += 1,
            DoctorStatus::Fail => fail += 1,
        }
        out.push_str(&format_doctor_line(check));
        out.push('\n');
    }
    out.push_str(&format!(
        "Summary: {pass} passed, {warn} warnings, {fail} failed"
    ));
    out
}

fn doctor_exit_code(checks: &[DoctorCheck]) -> i32 {
    if checks.iter().any(|c| c.status == DoctorStatus::Fail) {
        1
    } else {
        0
    }
}

fn parse_doctor_strict(args: &[String]) -> anyhow::Result<bool> {
    match args {
        [] => Ok(false),
        [flag] if flag == "--strict" => Ok(true),
        other => anyhow::bail!(
            "unexpected arguments for --doctor: {}. Expected optional --strict",
            other.join(" ")
        ),
    }
}

fn format_health_summary(body: &Value) -> String {
    let version = body
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let tools = body.get("tools").and_then(|v| v.as_u64()).unwrap_or(0);
    let ext = body.get("extension");
    let ext_connected = ext
        .and_then(|e| e.get("connected"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let agent_windows = ext
        .and_then(|e| e.get("agent_windows"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let ext_state = if ext_connected {
        format!("connected, {agent_windows} agent windows")
    } else {
        format!("disconnected, {agent_windows} agent windows")
    };
    format!("v{version}, {tools} tools, MV3 extension: {ext_state}")
}

fn check_policy_file(path: &std::path::Path) -> DoctorCheck {
    match fs::metadata(path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode == 0o600 {
                    DoctorCheck::new(
                        "policy",
                        DoctorStatus::Pass,
                        format!("{} (mode 0600)", path.display()),
                    )
                } else {
                    DoctorCheck::new(
                        "policy",
                        DoctorStatus::Warn,
                        format!(
                            "{} (mode {:04o}, expected 0600; fix: chmod 600 '{}')",
                            path.display(),
                            mode,
                            path.display()
                        ),
                    )
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                DoctorCheck::new(
                    "policy",
                    DoctorStatus::Pass,
                    format!("{} (exists)", path.display()),
                )
            }
        }
        Err(_) => DoctorCheck::new(
            "policy",
            DoctorStatus::Warn,
            format!("{} not found (using built-in defaults)", path.display()),
        ),
    }
}

fn find_in_path(candidates: &[&str]) -> Option<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for cand in candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn find_playwright_chromium(cache_root: &std::path::Path) -> Option<std::path::PathBuf> {
    let entries = fs::read_dir(cache_root).ok()?;
    let mut dirs: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("chromium-"))
                .unwrap_or(false)
        })
        .collect();
    dirs.sort();
    for dir in dirs.into_iter().rev() {
        #[cfg(unix)]
        let rels = ["chrome-linux/chrome", "chrome-linux64/chrome"];
        #[cfg(windows)]
        let rels = [r"chrome-win\chrome.exe", r"chrome-win64\chrome.exe"];
        for rel in rels {
            let bin = dir.join(rel);
            if bin.is_file() {
                return Some(bin);
            }
        }
    }
    None
}

fn detect_browser_binary() -> Option<String> {
    if let Ok(bin) = std::env::var("MINI_MCP_BROWSER_BIN") {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            let p = std::path::Path::new(trimmed);
            if p.is_file() {
                return Some(trimmed.to_string());
            }
            if let Some(found) = find_in_path(&[trimmed]) {
                return Some(found.to_string_lossy().to_string());
            }
        }
    }
    #[cfg(unix)]
    {
        if let Some(found) = find_in_path(&[
            "google-chrome",
            "chromium",
            "chromium-browser",
            "brave-browser",
            "msedge",
            "microsoft-edge",
        ]) {
            return Some(found.to_string_lossy().to_string());
        }
        let pw_cache = guard::user_home_dir().join(".cache").join("ms-playwright");
        if let Some(found) = find_playwright_chromium(&pw_cache) {
            return Some(found.to_string_lossy().to_string());
        }
        None
    }
    #[cfg(windows)]
    {
        let roots = [
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
            std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into()),
            std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
                guard::user_home_dir()
                    .join("AppData")
                    .join("Local")
                    .to_string_lossy()
                    .to_string()
            }),
        ];
        let rels = [
            r"Google\Chrome\Application\chrome.exe",
            r"Microsoft\Edge\Application\msedge.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ];
        for root in &roots {
            for rel in &rels {
                let p = std::path::PathBuf::from(root).join(rel);
                if p.is_file() {
                    return Some(p.to_string_lossy().to_string());
                }
            }
        }
        let pw_cache = std::path::PathBuf::from(&roots[2]).join("ms-playwright");
        find_playwright_chromium(&pw_cache).map(|p| p.to_string_lossy().to_string())
    }
}

fn resolve_cua_probe_urls() -> Vec<String> {
    if let Ok(u) = std::env::var("CUA_MCP_URL") {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            return vec![trimmed.to_string()];
        }
    }
    if let Ok(u) = std::env::var("CUA_URL") {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            return vec![trimmed.to_string()];
        }
    }
    vec![
        "http://127.0.0.1:8791/mcp".to_string(),
        "http://127.0.0.1:8788".to_string(),
    ]
}

#[cfg(target_os = "linux")]
fn parse_linger_output(raw: &str) -> Option<bool> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Linger=") {
            return Some(val.trim().eq_ignore_ascii_case("yes"));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn check_systemd_service() -> DoctorCheck {
    let run_cmd = |bin: &str, args: &[&str]| -> Option<String> {
        std::process::Command::new(bin)
            .args(args)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let enabled = run_cmd("systemctl", &["--user", "is-enabled", "mini-mcpd.service"])
        .unwrap_or_else(|| "unknown".to_string());
    let active = run_cmd("systemctl", &["--user", "is-active", "mini-mcpd.service"])
        .unwrap_or_else(|| "unknown".to_string());
    let user = std::env::var("USER").unwrap_or_default();
    let linger = if !user.is_empty() {
        run_cmd("loginctl", &["show-user", &user, "-p", "Linger"])
            .and_then(|s| parse_linger_output(&s))
            .unwrap_or_else(|| {
                std::path::Path::new("/var/lib/systemd/linger")
                    .join(&user)
                    .exists()
            })
    } else {
        false
    };
    let linger_str = if linger { "yes" } else { "no" };
    let status = if enabled == "enabled" && active == "active" && linger {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };
    DoctorCheck::new(
        "systemd",
        status,
        format!("mini-mcpd.service {enabled}/{active}, Linger={linger_str}"),
    )
}

async fn run_doctor(strict: bool) -> i32 {
    let (bind_url, _port) = resolve_local_bind_url();
    let health_url = format!("{bind_url}/health");
    let cua_urls = resolve_cua_probe_urls();

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(600))
        .build();

    let (health_check, cua_check) = match client {
        Ok(http) => {
            let health_fut = async {
                match http.get(&health_url).send().await {
                    Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                        Ok(body) => DoctorCheck::new(
                            "daemon /health",
                            DoctorStatus::Pass,
                            format!("reachable ({})", format_health_summary(&body)),
                        ),
                        Err(e) => DoctorCheck::new(
                            "daemon /health",
                            if strict {
                                DoctorStatus::Fail
                            } else {
                                DoctorStatus::Warn
                            },
                            format!("invalid JSON from {health_url}: {e}"),
                        ),
                    },
                    Ok(resp) => DoctorCheck::new(
                        "daemon /health",
                        if strict {
                            DoctorStatus::Fail
                        } else {
                            DoctorStatus::Warn
                        },
                        format!(
                            "unexpected HTTP {} from {health_url}",
                            resp.status().as_u16()
                        ),
                    ),
                    Err(_) => DoctorCheck::new(
                        "daemon /health",
                        if strict {
                            DoctorStatus::Fail
                        } else {
                            DoctorStatus::Warn
                        },
                        format!("unreachable at {health_url}"),
                    ),
                }
            };
            let cua_fut = async {
                for url in &cua_urls {
                    if let Ok(resp) = http.get(url).send().await {
                        return DoctorCheck::new(
                            "desktop CUA",
                            DoctorStatus::Pass,
                            format!("reachable at {url} (HTTP {})", resp.status().as_u16()),
                        );
                    }
                }
                DoctorCheck::new(
                    "desktop CUA",
                    DoctorStatus::Warn,
                    format!("unreachable at {}", cua_urls.join(" or ")),
                )
            };
            tokio::join!(health_fut, cua_fut)
        }
        Err(e) => (
            DoctorCheck::new(
                "daemon /health",
                if strict {
                    DoctorStatus::Fail
                } else {
                    DoctorStatus::Warn
                },
                format!("HTTP client init failed: {e}"),
            ),
            DoctorCheck::new(
                "desktop CUA",
                DoctorStatus::Warn,
                format!("HTTP client init failed: {e}"),
            ),
        ),
    };

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut checks = vec![
        DoctorCheck::new(
            "binary",
            DoctorStatus::Pass,
            format!("v{} (bind {bind_url})", env!("CARGO_PKG_VERSION")),
        ),
        health_check,
        check_policy_file(&policy::policy_file_path()),
        match detect_browser_binary() {
            Some(bin) => DoctorCheck::new("browser", DoctorStatus::Pass, bin),
            None => DoctorCheck::new(
                "browser",
                DoctorStatus::Warn,
                "no Chromium-based browser found in PATH or Playwright cache",
            ),
        },
        cua_check,
    ];

    #[cfg(target_os = "linux")]
    checks.push(check_systemd_service());

    println!("{}", format_doctor_report(&checks));
    doctor_exit_code(&checks)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(flag) = cli_args.first().map(|s| s.as_str()) {
        match flag {
            "--help" | "-h" => {
                println!(
                    "computer-use-mini (mini-mcpd) {}\n\nUSAGE:\n  mini-mcpd [FLAG]\n\nFLAGS:\n  -V, --version      Print version\n      --doctor       Run fast self-diagnostic checks (add --strict to exit 1 if daemon unreachable)\n      --check        Print schema/token budget JSON\n      --print-tools  Print full 21-tool JSON schema\n      --print-url    Print the ready-to-paste zero-step capability MCP URL\n      --mcp-config [--client <claude|cursor|vscode|gemini>]\n                     Print ready-to-paste JSON config for MCP clients\n      --tui          Launch native terminal Control Center (tools, scope, agents)\n      --gui          Open localhost Web Control Center in app window\n  -h, --help         Print this help message",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            "--doctor" => {
                let strict = parse_doctor_strict(&cli_args[1..])?;
                let code = run_doctor(strict).await;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            "--tui" | "tui" => {
                let port: u16 = std::env::var("MINI_MCP_PORT")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(DEFAULT_MCP_PORT);
                tui::run_tui(&resolve_base_url(), port)?;
                return Ok(());
            }
            "--gui" | "gui" => {
                let port: u16 = std::env::var("MINI_MCP_PORT")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(DEFAULT_MCP_PORT);
                let url = format!("http://127.0.0.1:{port}/ui");
                #[cfg(unix)]
                {
                    let launched = std::process::Command::new("google-chrome")
                        .arg(format!("--app={url}"))
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .or_else(|_| {
                            std::process::Command::new("xdg-open")
                                .arg(&url)
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .spawn()
                        });
                    if launched.is_err() {
                        println!("Open {url} in your browser.");
                    } else {
                        println!("Opened Control Center GUI at {url}");
                    }
                }
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    let app_arg = format!("--app={url}");
                    let candidates = [
                        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                    ];
                    let mut launched = false;
                    for bin in candidates {
                        if std::path::Path::new(bin).exists()
                            && std::process::Command::new(bin)
                                .arg(&app_arg)
                                .creation_flags(CREATE_NO_WINDOW)
                                .spawn()
                                .is_ok()
                        {
                            launched = true;
                            break;
                        }
                    }
                    if !launched {
                        let _ = std::process::Command::new("cmd")
                            .args(["/C", "start", "", &url])
                            .creation_flags(CREATE_NO_WINDOW)
                            .spawn();
                    }
                    println!("Opened Control Center GUI at {url}");
                }
                return Ok(());
            }
            "--version" | "-V" => {
                println!("mini-mcpd {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--print-url" => {
                println!("{}", resolve_capability_url());
                return Ok(());
            }
            "--mcp-config" => {
                let client = parse_mcp_config_client(&cli_args[1..])?;
                let url = resolve_capability_url();
                let cfg = build_mcp_config_json(&url, client);
                println!("{}", serde_json::to_string_pretty(&cfg)?);
                return Ok(());
            }
            "--print-tools" => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&mcp::tool_definitions())?
                );
                return Ok(());
            }
            "--check" => {
                let defs = mcp::tool_definitions();
                let count = defs.as_array().map(|a| a.len()).unwrap_or(0);
                let bytes = serde_json::to_string(&defs)?.len();
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "version": env!("CARGO_PKG_VERSION"),
                        "tools": count,
                        "schema_bytes": bytes,
                        "est_tokens": bytes / 4
                    })
                );
                return Ok(());
            }
            other => {
                anyhow::bail!("unknown argument '{other}'. Run 'mini-mcpd --help' for usage.");
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mini_mcpd=info".into()),
        )
        .init();

    let port: u16 = std::env::var("MINI_MCP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MCP_PORT);
    let host = std::env::var("MINI_MCP_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let secret_path = read_secret_path();
    let oauth_upstream = std::env::var("OAUTH_UPSTREAM")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let ext_bridge = ext_bridge::ExtensionBridge::new();
    let state = Arc::new(mcp::AppState {
        pty: shell::PtyManager::new(),
        rollbacks: fs_ops::RollbackStore::new(),
        browser: browser::BrowserEngine::with_extension(ext_bridge.clone()),
        ext_bridge,
        desktop: desktop::CuaClient::new(),
        sysmon: sysinfo_mod::SysMonitor::new(),
        metrics: metrics::Metrics::new(),
        policy: policy::PolicyStore::load_default(),
        secret_path,
        oauth_upstream,
        http_client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            .timeout(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()?,
    });

    let pty_cleanup = state.pty.clone();
    let browser_cleanup = state.browser.clone();
    let app = Router::new()
        .route("/ws/ext", get(ws_ext_handler))
        .fallback(any(router_handler))
        .with_state(state);

    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    info!(
        "mini-mcpd v{} listening on http://{addr} (secret path loaded, never logged)",
        env!("CARGO_PKG_VERSION")
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut sig) => {
                    sig.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();
        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }
        info!("Shutting down mini-mcpd gracefully; cleaning up PTYs, browser, and audit log...");
        pty_cleanup.shutdown_all();
        let _ = tokio::time::timeout(Duration::from_secs(5), browser_cleanup.shutdown()).await;
        guard::flush_audit();
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_path_matching_is_exact_and_collision_free() {
        assert!(policy::path_matches_ct("/s3cr3t", "/s3cr3t"));
        assert!(policy::path_matches_ct("/s3cr3t/", "/s3cr3t"));
        assert!(policy::path_matches_ct("/s3cr3t/mcp", "/s3cr3t"));
        assert!(!policy::path_matches_ct("/s3cr3t2", "/s3cr3t"));
        assert!(!policy::path_matches_ct("/s3cr3", "/s3cr3t"));
        assert!(!policy::path_matches_ct("/mcp", "/s3cr3t"));
    }

    #[test]
    fn split_and_normalize_secret_path_handles_edge_cases() {
        assert_eq!(
            split_capability_url("https://mini.example.com/mcp-abc123/"),
            Some((
                "https://mini.example.com".to_string(),
                "/mcp-abc123".to_string()
            ))
        );
        assert_eq!(
            split_capability_url("https://mini.example.com/prefix/mcp-abc123"),
            Some((
                "https://mini.example.com/prefix".to_string(),
                "/mcp-abc123".to_string()
            ))
        );
        // Must never split inside `https://` when no path segment exists.
        assert_eq!(split_capability_url("https://mini.example.com"), None);
        assert_eq!(split_capability_url("https://mini.example.com/"), None);
        assert_eq!(split_capability_url("ftp://mini.example.com/mcp"), None);

        assert_eq!(
            normalize_secret_path("  mcp-xyz/ "),
            Some("/mcp-xyz".into())
        );
        assert_eq!(normalize_secret_path("/mcp-xyz/"), Some("/mcp-xyz".into()));
        assert_eq!(normalize_secret_path("   "), None);
        assert_eq!(normalize_secret_path("/"), None);

        assert_eq!(format_client_host("0.0.0.0"), "127.0.0.1");
        assert_eq!(format_client_host("::"), "[::1]");
        assert_eq!(format_client_host("::1"), "[::1]");
        assert_eq!(format_client_host("127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn ws_ext_allows_localhost_and_extension_origins_and_blocks_cswsh_and_proxies() {
        let local_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let remote_peer: SocketAddr = "192.168.1.50:54321".parse().unwrap();

        let mut base = HeaderMap::new();
        base.insert("host", HeaderValue::from_static("127.0.0.1:8790"));

        // Direct local connection with no Origin (native/test client)
        assert!(is_allowed_ws_ext_request(&base, Some(local_peer)));
        // Remote TCP peer rejected even with localhost Host header
        assert!(!is_allowed_ws_ext_request(&base, Some(remote_peer)));

        // Chrome MV3 extension origin allowed
        let mut ext_hdrs = base.clone();
        ext_hdrs.insert(
            "origin",
            HeaderValue::from_static("chrome-extension://abcdefghijklmnop"),
        );
        assert!(is_allowed_ws_ext_request(&ext_hdrs, Some(local_peer)));

        // Localhost origin allowed
        let mut local_origin = base.clone();
        local_origin.insert("origin", HeaderValue::from_static("http://127.0.0.1:8790"));
        assert!(is_allowed_ws_ext_request(&local_origin, Some(local_peer)));

        // Cross-site website origin blocked (prevents CSWSH)
        for evil in [
            "https://evil.com",
            "http://localhost.evil.com",
            "null",
            "http://192.168.1.5:8790",
        ] {
            let mut h = base.clone();
            h.insert("origin", HeaderValue::from_str(evil).unwrap());
            assert!(
                !is_allowed_ws_ext_request(&h, Some(local_peer)),
                "origin '{evil}' must be rejected"
            );
        }

        // Proxy headers rejected
        for proxy_hdr in [
            "x-forwarded-for",
            "x-forwarded-host",
            "forwarded",
            "cf-connecting-ip",
            "via",
        ] {
            let mut h = base.clone();
            h.insert(proxy_hdr, HeaderValue::from_static("1.2.3.4"));
            assert!(
                !is_allowed_ws_ext_request(&h, Some(local_peer)),
                "proxy header '{proxy_hdr}' must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn read_body_bounded_enforces_limit_with_413() {
        let small = Body::from(vec![b'a'; 1024]);
        let bytes = read_body_bounded(small).await.expect("small body ok");
        assert_eq!(bytes.len(), 1024);

        let oversized = Body::from(vec![b'a'; MAX_BODY_BYTES + 1]);
        let err_resp = read_body_bounded(oversized)
            .await
            .expect_err("oversized body must fail");
        assert_eq!(err_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            err_resp
                .headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
    }

    #[test]
    fn mcp_config_client_parsing_and_formatting() {
        let url = "https://mini.example.com/mcp-secret";

        // Default (omitted) preserves backward-compatible generic mcpServers JSON
        assert_eq!(parse_mcp_config_client(&[]).unwrap(), None);
        let default_cfg = build_mcp_config_json(url, None);
        assert_eq!(
            default_cfg,
            json!({
                "mcpServers": {
                    "computer-use-mini": {
                        "type": "http",
                        "url": url
                    }
                }
            })
        );

        // VS Code uses top-level `servers` + `type: "http"`
        let vscode = parse_mcp_config_client(&["--client".into(), "vscode".into()]).unwrap();
        assert_eq!(vscode, Some(McpClient::Vscode));
        assert_eq!(
            build_mcp_config_json(url, vscode),
            json!({
                "servers": {
                    "computer-use-mini": {
                        "type": "http",
                        "url": url
                    }
                }
            })
        );

        // Cursor uses `mcpServers` + `url`
        let cursor = parse_mcp_config_client(&["--client=Cursor".into()]).unwrap();
        assert_eq!(cursor, Some(McpClient::Cursor));
        assert_eq!(
            build_mcp_config_json(url, cursor),
            json!({
                "mcpServers": {
                    "computer-use-mini": {
                        "url": url
                    }
                }
            })
        );

        // Claude and Gemini use `mcpServers` + `url` (+ `type: "http"`)
        let claude = parse_mcp_config_client(&["--client".into(), "claude".into()]).unwrap();
        let gemini = parse_mcp_config_client(&["--client=gemini".into()]).unwrap();
        assert_eq!(claude, Some(McpClient::Claude));
        assert_eq!(gemini, Some(McpClient::Gemini));
        assert_eq!(
            build_mcp_config_json(url, claude)["mcpServers"]["computer-use-mini"]["url"],
            url
        );
        assert_eq!(
            build_mcp_config_json(url, gemini)["mcpServers"]["computer-use-mini"]["url"],
            url
        );

        // Invalid client or missing value returns error
        assert!(parse_mcp_config_client(&["--client".into()]).is_err());
        assert!(parse_mcp_config_client(&["--client=".into()]).is_err());
        assert!(parse_mcp_config_client(&["--client".into(), "unknown".into()]).is_err());
        assert!(parse_mcp_config_client(&["--bogus".into()]).is_err());
    }

    #[test]
    fn doctor_formatting_strict_parsing_and_exit_codes() {
        assert!(!parse_doctor_strict(&[]).unwrap());
        assert!(parse_doctor_strict(&["--strict".into()]).unwrap());
        assert!(parse_doctor_strict(&["--unknown".into()]).is_err());

        let checks = vec![
            DoctorCheck::new(
                "binary",
                DoctorStatus::Pass,
                "v0.6.0 (bind http://127.0.0.1:8790)",
            ),
            DoctorCheck::new("daemon /health", DoctorStatus::Warn, "unreachable"),
        ];
        assert_eq!(doctor_exit_code(&checks), 0);
        let report = format_doctor_report(&checks);
        assert!(report.contains("[PASS] binary"));
        assert!(report.contains("[WARN] daemon /health"));
        assert!(report.contains("Summary: 1 passed, 1 warnings, 0 failed"));

        let strict_checks = vec![
            DoctorCheck::new("binary", DoctorStatus::Pass, "v0.6.0"),
            DoctorCheck::new("daemon /health", DoctorStatus::Fail, "unreachable"),
        ];
        assert_eq!(doctor_exit_code(&strict_checks), 1);
        let strict_report = format_doctor_report(&strict_checks);
        assert!(strict_report.contains("[FAIL] daemon /health"));
        assert!(strict_report.contains("Summary: 1 passed, 0 warnings, 1 failed"));

        let health_json = json!({
            "version": "0.6.0",
            "tools": 21,
            "extension": {
                "connected": true,
                "agent_windows": 2
            }
        });
        assert_eq!(
            format_health_summary(&health_json),
            "v0.6.0, 21 tools, MV3 extension: connected, 2 agent windows"
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_policy_file_permission_check() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "mini-mcpd-doctor-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("policy.json");

        // Missing file -> Warn
        let missing = check_policy_file(&file);
        assert_eq!(missing.status, DoctorStatus::Warn);

        // Mode 0644 -> Warn
        fs::write(&file, "{}").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let loose = check_policy_file(&file);
        assert_eq!(loose.status, DoctorStatus::Warn);
        assert!(loose.detail.contains("0644"));

        // Mode 0600 -> Pass
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let strict = check_policy_file(&file);
        assert_eq!(strict.status, DoctorStatus::Pass);
        assert!(strict.detail.contains("0600"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_parses_loginctl_linger_output() {
        assert_eq!(parse_linger_output("Linger=yes\n"), Some(true));
        assert_eq!(parse_linger_output("Linger=no\n"), Some(false));
        assert_eq!(parse_linger_output("Other=yes\n"), None);
    }

    #[test]
    fn version_parity_across_manifests() {
        let pkg = env!("CARGO_PKG_VERSION");
        let server_json: serde_json::Value =
            serde_json::from_str(include_str!("../server.json")).expect("valid server.json");
        let ext_manifest: serde_json::Value =
            serde_json::from_str(include_str!("../extension/manifest.json"))
                .expect("valid extension/manifest.json");
        assert_eq!(
            server_json["version"].as_str(),
            Some(pkg),
            "server.json version must match Cargo.toml ({pkg})"
        );
        assert_eq!(
            ext_manifest["version"].as_str(),
            Some(pkg),
            "extension/manifest.json version must match Cargo.toml ({pkg})"
        );
    }
}
