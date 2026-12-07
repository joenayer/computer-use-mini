#![recursion_limit = "256"]

mod browser;
mod desktop;
mod fs_ops;
mod guard;
mod mcp;
mod metrics;
mod shell;
mod sysinfo_mod;

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
    Json, Router,
};
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tracing::info;

fn read_secret_path() -> String {
    if let Ok(p) = std::env::var("MINI_MCP_SECRET_PATH") {
        if !p.is_empty() {
            return if p.starts_with('/') { p } else { format!("/{p}") };
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".into());
    let path = format!("{home}/computer-use-mini/secrets/gemini-url.txt");
    if let Ok(content) = fs::read_to_string(&path) {
        let trimmed = content.trim().trim_end_matches('/');
        if let Some((_, seg)) = trimmed.rsplit_once('/') {
            if !seg.is_empty() {
                return format!("/{seg}");
            }
        }
    }
    "/mcp-staging".to_string()
}

fn secret_path_matches(req_path: &str, secret_path: &str) -> bool {
    let trimmed = req_path.trim_end_matches('/');
    let target = secret_path.trim_end_matches('/');
    if trimmed.len() == target.len() && bool::from(trimmed.as_bytes().ct_eq(target.as_bytes())) {
        return true;
    }
    let prefix = format!("{target}/");
    if req_path.len() >= prefix.len() {
        let head = &req_path.as_bytes()[..prefix.len()];
        return bool::from(head.ct_eq(prefix.as_bytes()));
    }
    false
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

async fn handle_mcp_request(
    State(state): State<Arc<mcp::AppState>>,
    headers: HeaderMap,
    method: Method,
    body: axum::body::Bytes,
) -> Response {
    if method == Method::DELETE {
        return with_security_headers(StatusCode::NO_CONTENT.into_response());
    }
    if method == Method::GET {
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
        let mut out = Vec::new();
        for item in arr {
            if let Some(r) = mcp::handle_rpc(&state, item.clone()).await {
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

    match mcp::handle_rpc(&state, req_val).await {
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
    let body_bytes = axum::body::to_bytes(req.into_body(), 10 * 1024 * 1024)
        .await
        .unwrap_or_default();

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
                if !k.as_str().eq_ignore_ascii_case("transfer-encoding") {
                    out_headers.insert(k.clone(), v.clone());
                }
            }
            let bytes = resp.bytes().await.unwrap_or_default();
            (status, out_headers, bytes).into_response()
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
                    "tools": 21
                })),
            )
                .into_response(),
        );
    }

    if path == "/metrics" {
        let snap = state
            .metrics
            .snapshot(state.pty.active_count(), state.browser.active_session_count().await);
        return with_security_headers((StatusCode::OK, Json(snap)).into_response());
    }

    if path == "/icon.png" {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".into());
        if let Ok(bytes) = fs::read(format!("{home}/computer-use-mini/gateway/icon.png")) {
            return (
                StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "image/png")],
                bytes,
            )
                .into_response();
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    if secret_path_matches(&path, &state.secret_path) {
        let method = req.method().clone();
        let headers = req.headers().clone();
        let body = axum::body::to_bytes(req.into_body(), 10 * 1024 * 1024)
            .await
            .unwrap_or_default();
        return handle_mcp_request(State(state), headers, method, body).await;
    }

    // Preserve OAuth route (/mcp, /auth/*, /.well-known/*, /register, /token, /authorize)
    proxy_to_oauth(&state, req).await
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Companion CLI flags (top-2026 MCP best practice: single binary serves both daemon & CLI)
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(flag) = cli_args.first().map(|s| s.as_str()) {
        match flag {
            "--version" | "-V" => {
                println!("mini-mcpd {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--print-tools" => {
                println!("{}", serde_json::to_string_pretty(&mcp::tool_definitions())?);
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
            _ => {}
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
        .unwrap_or(8795);
    let host = std::env::var("MINI_MCP_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let secret_path = read_secret_path();
    let oauth_upstream = std::env::var("OAUTH_UPSTREAM")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let state = Arc::new(mcp::AppState {
        pty: shell::PtyManager::new(),
        rollbacks: fs_ops::RollbackStore::new(),
        browser: browser::BrowserEngine::new(),
        desktop: desktop::CuaClient::new(),
        sysmon: sysinfo_mod::SysMonitor::new(),
        metrics: metrics::Metrics::new(),
        secret_path,
        oauth_upstream,
        http_client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .build()?,
    });

    let pty_cleanup = state.pty.clone();
    let app = Router::new()
        .fallback(any(router_handler))
        .with_state(state);

    let addr: SocketAddr = format!("{host}:{port}").parse()?;
    info!(
        "mini-mcpd v{} listening on http://{addr} (secret path loaded, never logged)",
        env!("CARGO_PKG_VERSION")
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let ctrl_c = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            #[cfg(unix)]
            let terminate = async {
                if let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                {
                    sig.recv().await;
                }
            };
            #[cfg(not(unix))]
            let terminate = std::future::pending::<()>();
            tokio::select! {
                _ = ctrl_c => {},
                _ = terminate => {},
            }
            info!("Shutting down mini-mcpd gracefully; cleaning up PTY sessions...");
            pty_cleanup.shutdown_all();
        })
        .await?;
    Ok(())
}
