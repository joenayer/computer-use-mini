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
            if let Some(r) = mcp::handle_rpc(&state, &perms, item.clone()).await {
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

    match mcp::handle_rpc(&state, &perms, req_val).await {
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
        return admin_ui::handle_admin_request(
            state,
            req,
            resolve_base_url(),
            resolve_capability_url(),
        )
        .await;
    }

    if let Some((_agent_id, perms)) = state.policy.resolve_for_request(&path, &state.secret_path) {
        let method = req.method().clone();
        let headers = req.headers().clone();
        let body = match read_body_bounded(req.into_body()).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        return handle_mcp_request(State(state), perms, headers, method, body).await;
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(flag) = cli_args.first().map(|s| s.as_str()) {
        match flag {
            "--help" | "-h" => {
                println!(
                    "computer-use-mini (mini-mcpd) {}\n\nUSAGE:\n  mini-mcpd [FLAG]\n\nFLAGS:\n  -V, --version      Print version\n      --check        Print schema/token budget JSON\n      --print-tools  Print full 21-tool JSON schema\n      --print-url    Print the ready-to-paste zero-step capability MCP URL\n      --mcp-config   Print ready-to-paste JSON config for MCP clients\n      --tui          Launch native terminal Control Center (tools, scope, agents)\n      --gui          Open localhost Web Control Center in app window\n  -h, --help         Print this help message",
                    env!("CARGO_PKG_VERSION")
                );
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
                    let _ = std::process::Command::new("cmd")
                        .args(["/C", "start", "", &url])
                        .spawn();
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
                let url = resolve_capability_url();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "mcpServers": {
                            "computer-use-mini": {
                                "type": "http",
                                "url": url
                            }
                        }
                    }))?
                );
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
}
