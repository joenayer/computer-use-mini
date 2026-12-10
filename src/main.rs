#![recursion_limit = "256"]

mod admin_ui;
mod browser;
mod cli;
mod cli_init;
mod desktop;
mod ext_bridge;
mod fs_ops;
mod guard;
mod handoff;
mod mcp;
mod mcp_activity;
mod metrics;
mod policy;
mod shell;
mod sysinfo_mod;
mod tui;

use axum::{
    body::Body,
    extract::{ws::WebSocketUpgrade, ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{any, get},
    Json, Router,
};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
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

fn persist_secret_path_atomic(path: &Path, secret: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(format!("{secret}\n").as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn config_dir() -> std::path::PathBuf {
    guard::user_home_dir()
        .join(".config")
        .join("computer-use-mini")
}

fn url_file_path() -> std::path::PathBuf {
    std::env::var("MINI_MCP_URL_FILE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| config_dir().join("mcp-url.txt"))
}

fn read_secret_path_from(
    env_val: Option<&str>,
    url_file: &Path,
    persisted_secret_file: &Path,
) -> String {
    if let Some(raw) = env_val {
        if let Some(norm) = normalize_secret_path(raw) {
            return norm;
        }
    }
    if let Ok(content) = fs::read_to_string(url_file) {
        if let Some((_, seg)) = split_capability_url(&content) {
            return seg;
        }
    }
    if let Ok(content) = fs::read_to_string(persisted_secret_file) {
        if let Some(norm) = normalize_secret_path(&content) {
            return norm;
        }
    }
    let generated = policy::generate_secret_path();
    if let Err(e) = persist_secret_path_atomic(persisted_secret_file, &generated) {
        if let Ok(content) = fs::read_to_string(persisted_secret_file) {
            if let Some(norm) = normalize_secret_path(&content) {
                return norm;
            }
        }
        tracing::warn!(
            path = %persisted_secret_file.display(),
            error = %e,
            "Failed to persist generated secret path; using ephemeral secret path for this run"
        );
    }
    generated
}

fn read_secret_path() -> String {
    let env_val = std::env::var("MINI_MCP_SECRET_PATH").ok();
    let url_file = url_file_path();
    let persisted_path = config_dir().join("secret-path");
    read_secret_path_from(env_val.as_deref(), &url_file, &persisted_path)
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

const EMBEDDED_ICON_PNG: &[u8] = include_bytes!("../docs/assets/icon.png");

fn cached_icon() -> &'static [u8] {
    static ICON: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ICON.get_or_init(|| {
        let p = config_dir().join("icon.png");
        fs::read(p).ok()
    })
    .as_deref()
    .unwrap_or(EMBEDDED_ICON_PNG)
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

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn extract_query_token(query: Option<&str>) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" && !v.is_empty() {
                return Some(
                    percent_encoding::percent_decode_str(v)
                        .decode_utf8_lossy()
                        .into_owned(),
                );
            }
        }
    }
    None
}

fn ws_ext_token_matches(
    headers: &HeaderMap,
    query: Option<&str>,
    expected_token: Option<&str>,
) -> bool {
    let Some(expected) = expected_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if let Some(qtok) = extract_query_token(query) {
        if ct_eq(&qtok, expected) {
            return true;
        }
    }
    for val in headers.get_all("sec-websocket-protocol") {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                if ct_eq(part.trim(), expected) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_allowed_ws_origin(origin: Option<&str>, listen_port: u16) -> bool {
    let Some(origin) = origin else {
        return true;
    };
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("chrome-extension://") || lower.starts_with("moz-extension://") {
        return true;
    }
    let expected = [
        format!("http://127.0.0.1:{listen_port}"),
        format!("https://127.0.0.1:{listen_port}"),
        format!("http://localhost:{listen_port}"),
        format!("https://localhost:{listen_port}"),
        format!("http://[::1]:{listen_port}"),
        format!("https://[::1]:{listen_port}"),
    ];
    expected.contains(&lower)
}

fn is_allowed_ws_ext_request(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    listen_port: u16,
    query: Option<&str>,
    expected_token: Option<&str>,
) -> bool {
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
    let mut origin_iter = headers.get_all("origin").iter();
    let origin = match origin_iter.next() {
        Some(origin_val) => {
            if origin_iter.next().is_some() {
                return false;
            }
            match origin_val.to_str() {
                Ok(s) => Some(s),
                Err(_) => return false,
            }
        }
        None => None,
    };
    if !is_allowed_ws_origin(origin, listen_port) {
        return false;
    }
    if !ws_ext_token_matches(headers, query, expected_token) {
        return false;
    }
    true
}

async fn ws_ext_handler(
    State(state): State<Arc<mcp::AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let (_, listen_port) = resolve_local_bind_url();
    let expected_token = std::env::var("MINI_MCP_EXT_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if !is_allowed_ws_ext_request(
        &headers,
        Some(peer),
        listen_port,
        uri.query(),
        expected_token.as_deref(),
    ) {
        return with_security_headers(
            (
                StatusCode::FORBIDDEN,
                "Extension WebSocket bridge is strictly localhost-only",
            )
                .into_response(),
        );
    }
    let ws = if let Some(tok) = expected_token {
        ws.protocols([tok])
    } else {
        ws
    };
    let bridge = state.ext_bridge.clone();
    ws.on_upgrade(move |sock| ext_bridge::ExtensionBridge::handle_ws(sock, bridge))
}

async fn router_handler(
    State(state): State<Arc<mcp::AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response {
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
        return (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "image/png"),
                (axum::http::header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            cached_icon(),
        )
            .into_response();
    }

    if path == "/ui" || path == "/ui/" || path == "/favicon.ico" || path.starts_with("/api/admin/")
    {
        let fallback_base = resolve_base_url();
        let effective_base = admin_ui::active_tunnel_url()
            .unwrap_or_else(|| state.policy.effective_base_url(&fallback_base));
        let primary_url = format!("{effective_base}{}", state.secret_path);
        return admin_ui::handle_admin_request(state, peer, req, effective_base, primary_url).await;
    }

    if let Some((agent_id, perms)) = state.policy.resolve_for_request(&path, &state.secret_path) {
        let method = req.method().clone();
        let headers = req.headers().clone();
        let body = match read_body_bounded(req.into_body()).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let opt_agent = (agent_id != "primary" && agent_id != "global").then_some(agent_id);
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
    let path = url_file_path();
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

pub(crate) fn resolve_local_bind_url() -> (String, u16) {
    let host =
        format_client_host(&std::env::var("MINI_MCP_HOST").unwrap_or_else(|_| "127.0.0.1".into()));
    let port: u16 = std::env::var("MINI_MCP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MCP_PORT);
    (format!("http://{host}:{port}"), port)
}

fn write_stdout_line(text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{text}") {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(e.into());
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(4);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(16)
        .thread_keep_alive(std::time::Duration::from_secs(10))
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> anyhow::Result<()> {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(flag) = cli_args.first().map(|s| s.as_str()) {
        match flag {
            "--help" | "-h" => {
                write_stdout_line(&format!(
                    "computer-use-mini (mini-mcpd) {}\n\nUSAGE:\n  mini-mcpd [FLAG]\n\nFLAGS:\n  -V, --version            Print version\n      --status [--json] [--port <port>]\n                           Check live daemon health (exit 0 online, 1 offline)\n      --doctor [--strict] [--json]\n                           Run fast self-diagnostic checks (exit 1 if failed)\n      --reload-extension [--port <port>]\n                           Trigger live MV3 browser extension reload via daemon\n      --check              Print schema/token budget JSON\n      --print-tools        Print full 21-tool JSON schema\n      --print-url          Print the ready-to-paste zero-step capability MCP URL\n      --mcp-config [--client <claude|cursor|vscode|gemini>] [--agent <id>]\n                           Print ready-to-paste JSON config for MCP clients\n      --init [--preset <gemini-safe|claude-dev|readonly|full>] [--client <gemini|claude|cursor|vscode>] [--name <agent>] [--url <https://...>] [--non-interactive]
                           30-second guided setup wizard (provisions agent & prints 1-URL link)
      --tui                Launch native terminal Control Center (tools, scope, agents, URL & tunnel)\n      --gui                Open localhost Web Control Center in app window\n  -h, --help               Print this help message",
                    env!("CARGO_PKG_VERSION")
                ))?;
                return Ok(());
            }
            "--status" => {
                let opts = cli::parse_status_args(&cli_args[1..])?;
                let code = cli::run_status(opts).await;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            "--reload-extension" => {
                let port = cli::parse_reload_extension_args(&cli_args[1..])?;
                let code = cli::run_reload_extension(port).await;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            "--doctor" => {
                let opts = cli::parse_doctor_args(&cli_args[1..])?;
                let code = cli::run_doctor(opts).await;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            "--init" | "init" => {
                let opts = cli_init::parse_init_args(&cli_args[1..])?;
                cli_init::run_init(opts, &resolve_base_url())?;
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
                let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
                if std::net::TcpStream::connect_timeout(
                    &addr,
                    std::time::Duration::from_millis(150),
                )
                .is_err()
                {
                    let mut started = false;
                    if let Ok(exe) = std::env::current_exe() {
                        let mut cmd = std::process::Command::new(exe);
                        cmd.stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null());
                        #[cfg(windows)]
                        {
                            use std::os::windows::process::CommandExt;
                            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                            cmd.creation_flags(CREATE_NO_WINDOW);
                        }
                        if cmd.spawn().is_ok() {
                            for _ in 0..25 {
                                std::thread::sleep(std::time::Duration::from_millis(100));
                                if std::net::TcpStream::connect_timeout(
                                    &addr,
                                    std::time::Duration::from_millis(100),
                                )
                                .is_ok()
                                {
                                    started = true;
                                    break;
                                }
                            }
                        }
                    }
                    if !started {
                        eprintln!(
                            "Note: mini-mcpd daemon is not running on 127.0.0.1:{port} yet. Start it with 'mini-mcpd' first."
                        );
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    let app_arg = format!("--app={url}");
                    let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
                    let launched = if std::path::Path::new(chrome).exists() {
                        std::process::Command::new(chrome)
                            .arg(&app_arg)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                    } else {
                        std::process::Command::new("open")
                            .arg(&url)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                    };
                    if launched.is_err() {
                        write_stdout_line(&format!("Open {url} in your browser."))?;
                    } else {
                        write_stdout_line(&format!("Opened Control Center GUI at {url}"))?;
                    }
                }
                #[cfg(all(unix, not(target_os = "macos")))]
                {
                    let app_arg = format!("--app={url}");
                    let mut launched = false;
                    for bin in [
                        "google-chrome",
                        "chromium",
                        "chromium-browser",
                        "brave-browser",
                        "microsoft-edge",
                    ] {
                        if std::process::Command::new(bin)
                            .arg(&app_arg)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                            .is_ok()
                        {
                            launched = true;
                            break;
                        }
                    }
                    if !launched {
                        launched = std::process::Command::new("xdg-open")
                            .arg(&url)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                            .is_ok();
                    }
                    if !launched {
                        write_stdout_line(&format!("Open {url} in your browser."))?;
                    } else {
                        write_stdout_line(&format!("Opened Control Center GUI at {url}"))?;
                    }
                }
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    let app_arg = format!("--app={url}");
                    let mut candidates: Vec<std::path::PathBuf> = vec![
                        r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
                        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe".into(),
                        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".into(),
                        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe".into(),
                    ];
                    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
                        candidates.insert(
                            0,
                            std::path::PathBuf::from(local_app)
                                .join("Google")
                                .join("Chrome")
                                .join("Application")
                                .join("chrome.exe"),
                        );
                    }
                    let mut launched = false;
                    for bin in &candidates {
                        if bin.exists()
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
                    write_stdout_line(&format!("Opened Control Center GUI at {url}"))?;
                }
                return Ok(());
            }
            "--version" | "-V" => {
                write_stdout_line(&format!("mini-mcpd {}", env!("CARGO_PKG_VERSION")))?;
                return Ok(());
            }
            "--print-url" => {
                write_stdout_line(&resolve_capability_url())?;
                return Ok(());
            }
            "--mcp-config" => {
                let opts = cli::parse_mcp_config_args(&cli_args[1..])?;
                let cfg_policy = policy::PolicyStore::load_default().snapshot();
                let url = cli::resolve_mcp_config_url(
                    &resolve_base_url(),
                    &read_secret_path(),
                    &cfg_policy,
                    opts.agent.as_deref(),
                )?;
                let cfg = cli::build_mcp_config_json(&url, opts.client);
                write_stdout_line(&serde_json::to_string_pretty(&cfg)?)?;
                return Ok(());
            }
            "--print-tools" => {
                write_stdout_line(&serde_json::to_string_pretty(&mcp::tool_definitions())?)?;
                return Ok(());
            }
            "--check" => {
                let defs = mcp::tool_definitions();
                let count = defs.as_array().map(|a| a.len()).unwrap_or(0);
                let bytes = serde_json::to_string(&defs)?.len();
                write_stdout_line(
                    &json!({
                        "ok": true,
                        "version": env!("CARGO_PKG_VERSION"),
                        "tools": count,
                        "schema_bytes": bytes,
                        "est_tokens": bytes / 4
                    })
                    .to_string(),
                )?;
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
    let handoffs = handoff::HandoffHub::new();
    ext_bridge.attach_handoffs(handoffs.clone());
    let state = Arc::new(mcp::AppState {
        pty: shell::PtyManager::new(),
        rollbacks: fs_ops::RollbackStore::new(),
        browser: browser::BrowserEngine::with_extension(ext_bridge.clone()),
        ext_bridge,
        handoffs,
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
        info!("Shutting down mini-mcpd gracefully; cleaning up tunnel, PTYs, browser, and audit log...");
        admin_ui::stop_quick_tunnel();
        pty_cleanup.shutdown_all();
        let _ = tokio::time::timeout(Duration::from_secs(5), browser_cleanup.shutdown()).await;
        guard::flush_audit();
    })
    .await?;
    Ok(())
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
