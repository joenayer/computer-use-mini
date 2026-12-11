use super::{
    active_tunnel_url, ext_token_configured, local_port, read_body_with_limit, read_json_body,
    AdminResponse,
};
use crate::cli::McpClient;
use crate::guard;
use crate::mcp::AppState;
use crate::policy::{PermissionSet, ToolLevel};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const MAX_AUDIT_TAIL_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Deserialize)]
struct GuardTestReq {
    mode: String,
    value: String,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Deserialize)]
struct UpdateAgentReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

fn parse_query_params(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_encoding::percent_decode_str(k)
            .decode_utf8_lossy()
            .into_owned();
        let val = percent_encoding::percent_decode_str(v)
            .decode_utf8_lossy()
            .into_owned();
        map.insert(key, val);
    }
    map
}

pub(super) fn read_audit_entries(path: &Path, limit: usize, q: &str) -> Vec<Value> {
    read_audit_entries_with_cap(path, limit, q, MAX_AUDIT_TAIL_BYTES)
}

pub(super) fn read_audit_entries_with_cap(
    path: &Path,
    limit: usize,
    q: &str,
    max_tail_bytes: u64,
) -> Vec<Value> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    let truncated = len > max_tail_bytes;
    let start = len.saturating_sub(max_tail_bytes);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity((len - start).min(max_tail_bytes) as usize);
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let slice = if truncated {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => return Vec::new(),
        }
    } else {
        &buf[..]
    };
    let content = String::from_utf8_lossy(slice);
    let needle = q.trim().to_ascii_lowercase();
    let mut entries = Vec::with_capacity(limit.min(128));
    for line in content.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !needle.is_empty() && !trimmed.to_ascii_lowercase().contains(&needle) {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            entries.push(val);
            if entries.len() >= limit {
                break;
            }
        }
    }
    entries
}

fn extract_ua_major<'a>(ua: &'a str, token: &str) -> Option<&'a str> {
    let idx = ua.find(token)?;
    let rest = &ua[idx + token.len()..];
    let major_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let major = &rest[..major_end];
    if major.is_empty() {
        None
    } else {
        Some(major)
    }
}

pub(super) fn summarize_browser_ua(ua: &str) -> String {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return "Browser".to_string();
    }
    for (token, label) in [
        ("Edg/", "Edge"),
        ("Edge/", "Edge"),
        ("OPR/", "Opera"),
        ("Chromium/", "Chromium"),
        ("Chrome/", "Chrome"),
        ("Firefox/", "Firefox"),
    ] {
        if let Some(major) = extract_ua_major(trimmed, token) {
            return format!("{label} {major}");
        }
    }
    if trimmed.contains("Safari/") {
        if let Some(major) = extract_ua_major(trimmed, "Version/") {
            return format!("Safari {major}");
        }
        return "Safari".to_string();
    }
    trimmed
        .chars()
        .take(32)
        .collect::<String>()
        .trim_end()
        .to_string()
}

fn evaluate_guard_test(
    mode: &str,
    value: &str,
    perms: &PermissionSet,
) -> Result<Value, &'static str> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "command" => {
            if let Some(reason) = guard::check_command_guard(value, false) {
                return Ok(json!({
                    "allowed": false,
                    "reason": reason
                }));
            }
            match perms.level_for("shell_exec") {
                ToolLevel::Off => Ok(json!({
                    "allowed": false,
                    "reason": "Policy blocked: tool 'shell_exec' is disabled (OFF)"
                })),
                ToolLevel::ReadOnly => Ok(json!({
                    "allowed": false,
                    "reason": "Policy blocked: tool 'shell_exec' is restricted to READ_ONLY"
                })),
                ToolLevel::Scoped | ToolLevel::Full => Ok(json!({
                    "allowed": true,
                    "reason": "Allowed by Protected Infrastructure Guard and target policy"
                })),
            }
        }
        "path" => {
            let expanded = crate::fs_ops::expand_path(value);
            let expanded_str = expanded.to_string_lossy().to_string();
            #[cfg(not(windows))]
            let resolved_path = guard::normalize_windows_path(&expanded_str).or_else(|| {
                guard::resolve_canonical_path(&expanded_str)
                    .ok()
                    .map(|p| p.to_string_lossy().to_string())
            });
            #[cfg(windows)]
            let resolved_path = guard::resolve_canonical_path(&expanded_str)
                .ok()
                .map(|p| p.to_string_lossy().to_string());
            if let Some(reason) = guard::check_path_guard(&expanded_str, false) {
                return Ok(json!({
                    "allowed": false,
                    "reason": reason,
                    "resolved_path": resolved_path
                }));
            }
            if let Err(reason) = crate::policy::check_path_scope(perms, value) {
                return Ok(json!({
                    "allowed": false,
                    "reason": reason,
                    "resolved_path": resolved_path
                }));
            }
            Ok(json!({
                "allowed": true,
                "reason": "Allowed by Protected Path Guard and target policy",
                "resolved_path": resolved_path
            }))
        }
        _ => Err("mode must be 'command' or 'path'"),
    }
}

fn run_admin_doctor(state: &AppState, base_url: &str, port: u16) -> Vec<Value> {
    let policy_path = state.policy.path();
    let policy_check = match std::fs::metadata(policy_path) {
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode == 0o600 {
                    json!({
                        "name": "policy",
                        "ok": true,
                        "detail": format!("{} (mode 0600)", policy_path.display())
                    })
                } else {
                    json!({
                        "name": "policy",
                        "ok": false,
                        "detail": format!("{} (mode {:04o}, expected 0600)", policy_path.display(), mode)
                    })
                }
            }
            #[cfg(not(unix))]
            {
                let _ = meta;
                json!({
                    "name": "policy",
                    "ok": true,
                    "detail": format!("{} (exists)", policy_path.display())
                })
            }
        }
        Err(_) => json!({
            "name": "policy",
            "ok": false,
            "detail": format!("{} not found (using built-in defaults)", policy_path.display())
        }),
    };

    let ext = state.ext_bridge.status();
    let ext_connected = ext
        .get("connected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ext_check = if ext_connected {
        let browser = summarize_browser_ua(
            ext.get("browser")
                .and_then(|v| v.as_str())
                .unwrap_or("Chrome"),
        );
        let version = ext
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let wins = ext
            .get("agent_windows")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        json!({
            "name": "extension",
            "ok": true,
            "detail": format!("connected ({browser} v{version}, {wins} agent window(s))")
        })
    } else {
        json!({
            "name": "extension",
            "ok": false,
            "detail": "disconnected (CDP fallback active)"
        })
    };

    let browser_check = match crate::cli::detect_browser_binary() {
        Some(bin) => json!({
            "name": "browser",
            "ok": true,
            "detail": bin
        }),
        None => json!({
            "name": "browser",
            "ok": false,
            "detail": "no Chromium-based browser found in PATH or Playwright cache"
        }),
    };

    let oauth_check = match state.oauth_upstream.as_deref() {
        Some(up) => json!({
            "name": "oauth",
            "ok": true,
            "detail": format!("configured ({up})")
        }),
        None => json!({
            "name": "oauth",
            "ok": true,
            "detail": "not configured (capability-URL mode)"
        }),
    };

    let ext_tok = ext_token_configured();
    let ext_token_check = json!({
        "name": "ext_token",
        "ok": ext_tok,
        "detail": if ext_tok {
            "MINI_MCP_EXT_TOKEN configured"
        } else {
            "MINI_MCP_EXT_TOKEN not set (localhost-only WS auth)"
        }
    });

    let tunnel_url = active_tunnel_url();
    let tunnel_check = if let Some(u) = tunnel_url {
        json!({
            "name": "tunnel",
            "ok": true,
            "detail": format!("active ({u})")
        })
    } else if base_url.starts_with("https://") {
        json!({
            "name": "tunnel",
            "ok": true,
            "detail": format!("public HTTPS configured ({base_url})")
        })
    } else {
        json!({
            "name": "tunnel",
            "ok": false,
            "detail": "inactive (localhost only)"
        })
    };

    let port_check = json!({
        "name": "port",
        "ok": true,
        "detail": format!("listening on port {port} ({base_url})")
    });

    vec![
        policy_check,
        ext_check,
        browser_check,
        oauth_check,
        ext_token_check,
        tunnel_check,
        port_check,
    ]
}

async fn fetch_admin_browser_tabs(state: &AppState) -> (String, Vec<Value>) {
    if state.ext_bridge.is_connected() {
        if let Ok(Ok(val)) = tokio::time::timeout(
            Duration::from_secs(2),
            state
                .ext_bridge
                .call("tabs", json!({"action": "list"}), 2000),
        )
        .await
        {
            let tabs = val
                .get("tabs")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            return ("extension".to_string(), tabs);
        }
    }

    if let Ok(Ok(val)) = tokio::time::timeout(
        Duration::from_secs(2),
        state.browser.tabs(&json!({
            "action": "list",
            "transport": "cdp",
            "profile": "user"
        })),
    )
    .await
    {
        let tabs = val
            .get("tabs")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        return ("cdp".to_string(), tabs);
    }

    let agent_cdp_port: u16 = std::env::var("MINI_MCP_AGENT_CDP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(9223);
    if let Ok(Ok(resp)) = tokio::time::timeout(
        Duration::from_millis(800),
        state
            .http_client
            .get(format!("http://127.0.0.1:{agent_cdp_port}/json/list"))
            .send(),
    )
    .await
    {
        if resp.status().is_success() {
            if let Ok(raw) = resp.json::<Vec<Value>>().await {
                let tabs: Vec<Value> = raw
                    .into_iter()
                    .filter(|t| t.get("type").and_then(|v| v.as_str()) == Some("page"))
                    .map(|t| {
                        json!({
                            "tab_id": t["id"],
                            "title": t["title"],
                            "url": t["url"]
                        })
                    })
                    .collect();
                return ("cdp".to_string(), tabs);
            }
        }
    }

    ("none".to_string(), Vec::new())
}

pub(super) async fn handle_audit(query_str: Option<&str>) -> AdminResponse {
    let params = parse_query_params(query_str);
    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let q = params.get("q").cloned().unwrap_or_default();
    let audit_path = guard::audit_log_path();
    let audit_path_str = audit_path.to_string_lossy().to_string();
    let entries = tokio::task::spawn_blocking(move || read_audit_entries(&audit_path, limit, &q))
        .await
        .unwrap_or_default();
    AdminResponse::json_ok(json!({
        "entries": entries,
        "path": audit_path_str
    }))
}

pub(super) async fn handle_guard_test(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: Body,
) -> AdminResponse {
    let body: GuardTestReq = match read_json_body(headers, body, 16 * 1024, "Invalid JSON").await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let cfg = state.policy.snapshot();
    let perms = match body.target.as_deref().map(str::trim) {
        None | Some("") | Some("primary") | Some("global") => cfg.global,
        Some(aid) => match cfg.agents.into_iter().find(|a| a.id == aid) {
            Some(a) => a.permissions,
            None => {
                return AdminResponse::json_err(StatusCode::NOT_FOUND, "unknown target agent");
            }
        },
    };
    match evaluate_guard_test(&body.mode, &body.value, &perms) {
        Ok(val) => AdminResponse::json_ok(val),
        Err(msg) => AdminResponse::json_err(StatusCode::BAD_REQUEST, msg),
    }
}

pub(super) fn handle_ptys_list(state: &Arc<AppState>) -> AdminResponse {
    let sessions = state.pty.list_sessions();
    AdminResponse::json_ok(json!({ "sessions": sessions }))
}

pub(super) async fn handle_pty_kill(state: &Arc<AppState>, raw_pty_id: &str) -> AdminResponse {
    let pty_id = percent_encoding::percent_decode_str(raw_pty_id)
        .decode_utf8_lossy()
        .into_owned();
    if pty_id.trim().is_empty() {
        return AdminResponse::json_err(StatusCode::BAD_REQUEST, "empty pty id");
    }
    if state.pty.kill_session(&pty_id).await {
        AdminResponse::json_ok(json!({ "killed": true }))
    } else {
        AdminResponse::json_err(StatusCode::NOT_FOUND, "not found")
    }
}

pub(super) fn handle_rollbacks_list(state: &Arc<AppState>) -> AdminResponse {
    let rollbacks = state.rollbacks.list();
    AdminResponse::json_ok(json!({ "rollbacks": rollbacks }))
}

pub(super) async fn handle_rollback_restore(
    state: &Arc<AppState>,
    raw_rb_id: &str,
) -> AdminResponse {
    let rb_id = percent_encoding::percent_decode_str(raw_rb_id)
        .decode_utf8_lossy()
        .into_owned();
    if rb_id.trim().is_empty() {
        return AdminResponse::json_err(StatusCode::BAD_REQUEST, "empty rollback id");
    }
    let store = state.rollbacks.clone();
    let rb_id_clone = rb_id.clone();
    match tokio::task::spawn_blocking(move || store.restore_if_exists(&rb_id_clone, false)).await {
        Ok(Ok(Some(restored))) => {
            guard::log_audit(
                "fs_rollback",
                json!({
                    "rollback_id": rb_id,
                    "restored": restored,
                    "source": "admin_ui"
                }),
            );
            let primary_path = restored.first().cloned().unwrap_or_default();
            AdminResponse::json_ok(json!({
                "restored": true,
                "path": primary_path,
                "paths": restored
            }))
        }
        Ok(Ok(None)) => AdminResponse::json_err(StatusCode::NOT_FOUND, "not found"),
        Ok(Err(e)) => AdminResponse::json_err(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn handle_browser_tabs(state: &Arc<AppState>) -> AdminResponse {
    let (transport, tabs) = fetch_admin_browser_tabs(state).await;
    AdminResponse::json_ok(json!({
        "transport": transport,
        "tabs": tabs
    }))
}

pub(super) async fn handle_reload_extension(state: &Arc<AppState>) -> AdminResponse {
    if !state.ext_bridge.is_connected() {
        return AdminResponse::json_err(StatusCode::SERVICE_UNAVAILABLE, "extension not connected");
    }
    match tokio::time::timeout(
        Duration::from_secs(3),
        state.ext_bridge.call("reload_extension", json!({}), 3000),
    )
    .await
    {
        Ok(Ok(_)) => AdminResponse::json_ok(json!({ "ok": true, "reloading": true })),
        Ok(Err(e)) => {
            let msg = e.to_string();
            let status = if msg.to_ascii_lowercase().contains("not connected") {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::BAD_GATEWAY
            };
            AdminResponse::json_err(status, msg)
        }
        Err(_) => {
            AdminResponse::json_err(StatusCode::GATEWAY_TIMEOUT, "extension reload timed out")
        }
    }
}

pub(super) fn handle_open_chrome_extensions() -> AdminResponse {
    let Some(bin) = crate::cli::detect_browser_binary() else {
        return AdminResponse::json_err(
            StatusCode::NOT_FOUND,
            "No Chromium-based browser found — open chrome://extensions manually",
        );
    };
    let mut cmd = std::process::Command::new(&bin);
    cmd.arg("chrome://extensions")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    match cmd.spawn() {
        Ok(_) => AdminResponse::json_ok(json!({
            "ok": true,
            "opened": "chrome://extensions",
            "browser": bin
        })),
        Err(e) => AdminResponse::json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to launch browser: {e}"),
        ),
    }
}

pub(super) fn handle_open_extension_dir(state: &Arc<AppState>) -> AdminResponse {
    let configured = state.policy.snapshot().auto_update.extension_dir;
    let Some(dir) = crate::updater::apply::resolve_extension_dir(configured.as_deref()) else {
        return AdminResponse::json_err(
            StatusCode::NOT_FOUND,
            "Extension folder not found on this host",
        );
    };
    if !dir.is_dir() || !dir.join("manifest.json").is_file() {
        return AdminResponse::json_err(
            StatusCode::NOT_FOUND,
            "Extension folder is missing manifest.json",
        );
    }
    #[cfg(target_os = "macos")]
    let spawn_res = std::process::Command::new("open")
        .arg(&dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let spawn_res = std::process::Command::new("xdg-open")
        .arg(&dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    #[cfg(windows)]
    let spawn_res = {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("explorer.exe")
            .arg(&dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
    };
    match spawn_res {
        Ok(_) => AdminResponse::json_ok(json!({
            "ok": true,
            "path": dir.to_string_lossy()
        })),
        Err(e) => AdminResponse::json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to open extension folder: {e}"),
        ),
    }
}

pub(super) fn handle_mcp_config(
    state: &Arc<AppState>,
    query_str: Option<&str>,
    base_url: &str,
    primary_url: &str,
) -> AdminResponse {
    let params = parse_query_params(query_str);
    let client_raw = params
        .get("client")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("claude");
    let mcp_client = match McpClient::parse(client_raw) {
        Ok(c) => c,
        Err(e) => return AdminResponse::json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let client_name = match mcp_client {
        McpClient::Claude => "claude",
        McpClient::Cursor => "cursor",
        McpClient::Vscode => "vscode",
        McpClient::Gemini => "gemini",
    };
    let target_raw = params
        .get("target")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("primary");
    let target_url = if target_raw == "primary" || target_raw == "global" {
        primary_url.to_string()
    } else {
        let cfg = state.policy.snapshot();
        match cfg.agents.into_iter().find(|a| a.id == target_raw) {
            Some(a) => format!("{base_url}{}", a.secret_path),
            None => {
                return AdminResponse::json_err(StatusCode::NOT_FOUND, "unknown target agent");
            }
        }
    };
    let config_json = crate::cli::build_mcp_config_json(&target_url, Some(mcp_client));
    AdminResponse::json_ok(json!({
        "client": client_name,
        "url": target_url,
        "config_json": config_json
    }))
}

pub(super) fn handle_doctor(state: &Arc<AppState>, base_url: &str) -> AdminResponse {
    let port = local_port();
    let checks = run_admin_doctor(state, base_url, port);
    AdminResponse::json_ok(json!({ "checks": checks }))
}

pub(super) fn handle_agent_rotate(
    state: &Arc<AppState>,
    raw_agent_id: &str,
    base_url: &str,
) -> AdminResponse {
    let agent_id = percent_encoding::percent_decode_str(raw_agent_id)
        .decode_utf8_lossy()
        .into_owned();
    if agent_id.trim().is_empty() {
        return AdminResponse::json_err(StatusCode::BAD_REQUEST, "empty agent id");
    }
    match state.policy.rotate_agent_secret(&agent_id) {
        Ok(Some(agent)) => {
            let url = format!("{base_url}{}", agent.secret_path);
            AdminResponse::json_ok(json!({ "agent": agent, "url": url }))
        }
        Ok(None) => AdminResponse::json_err(StatusCode::NOT_FOUND, "not found"),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
struct UpdateApplyReq {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    no_restart: bool,
}

pub(super) async fn handle_update_check(state: &Arc<AppState>) -> AdminResponse {
    match state.updater.check_now().await {
        Ok(status) => AdminResponse::json_ok(status),
        Err(e) => AdminResponse::json_err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

pub(super) async fn handle_update_apply(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: Body,
) -> AdminResponse {
    let bytes = match read_body_with_limit(headers, body, 16 * 1024).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: UpdateApplyReq = if bytes.is_empty() {
        UpdateApplyReq::default()
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                return AdminResponse::json_err(StatusCode::BAD_REQUEST, "Invalid JSON");
            }
        }
    };
    let version = req
        .version
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref v) = version {
        if !crate::updater::github::is_valid_release_tag(v) {
            return AdminResponse::json_err(StatusCode::BAD_REQUEST, "invalid release version tag");
        }
    }
    if req.no_restart {
        return match state.updater.apply_now(version, true).await {
            Ok(status) => AdminResponse::json_ok(status),
            Err(e) => AdminResponse::json_err(StatusCode::BAD_GATEWAY, e.to_string()),
        };
    }
    let updater = state.updater.clone();
    let version_for_task = version.clone();
    tokio::spawn(async move {
        if let Err(e) = updater.apply_now(version_for_task, false).await {
            tracing::warn!(error = %e, "Admin update apply failed");
        }
    });
    AdminResponse::json_status(
        StatusCode::ACCEPTED,
        json!({
            "ok": true,
            "status": "applying",
            "version": version,
            "no_restart": false
        }),
    )
}

pub(super) async fn handle_agent_patch(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: Body,
    agent_id: &str,
) -> AdminResponse {
    let body: UpdateAgentReq = match read_json_body(headers, body, 16 * 1024, "Invalid JSON").await
    {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match state
        .policy
        .update_agent(agent_id, body.name, body.color, body.enabled)
    {
        Ok(Some(agent)) => AdminResponse::json_ok(json!({ "agent": agent })),
        Ok(None) => AdminResponse::json_err(StatusCode::NOT_FOUND, "not found"),
        Err(e) => AdminResponse::json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}
