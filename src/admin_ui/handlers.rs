use super::present::{
    humanize_admin_text, humanize_guard_reason, read_audit_entries_filtered, AuditFilter,
    MAX_AUDIT_TAIL_BYTES,
};
use super::{
    active_tunnel_url, ext_token_configured, read_body_with_limit, read_json_body, AdminResponse,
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
#[cfg(test)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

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
    #[serde(default)]
    use_remote: Option<bool>,
}

#[derive(Deserialize)]
struct UpdatePrimaryReq {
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
        let k_norm = k.replace('+', " ");
        let v_norm = v.replace('+', " ");
        let key = percent_encoding::percent_decode_str(&k_norm)
            .decode_utf8_lossy()
            .into_owned();
        let val = percent_encoding::percent_decode_str(&v_norm)
            .decode_utf8_lossy()
            .into_owned();
        map.insert(key, val);
    }
    map
}

#[cfg(test)]
pub(super) fn read_audit_entries(path: &Path, limit: usize, q: &str) -> Vec<Value> {
    read_audit_entries_with_cap(path, limit, q, MAX_AUDIT_TAIL_BYTES)
}

#[cfg(test)]
pub(super) fn read_audit_entries_with_cap(
    path: &Path,
    limit: usize,
    q: &str,
    max_tail_bytes: u64,
) -> Vec<Value> {
    let filter = AuditFilter {
        q: q.to_string(),
        ..AuditFilter::default()
    };
    read_audit_entries_filtered(path, limit, &filter, max_tail_bytes)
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
                    "reason": humanize_guard_reason(&reason)
                }));
            }
            match perms.level_for("shell_exec") {
                ToolLevel::Off => Ok(json!({
                    "allowed": false,
                    "reason": "Running commands is turned off for this agent."
                })),
                ToolLevel::ReadOnly => Ok(json!({
                    "allowed": false,
                    "reason": "Running commands is limited to read-only access for this agent."
                })),
                ToolLevel::Scoped | ToolLevel::Full => Ok(json!({
                    "allowed": true,
                    "reason": "Allowed by safety checks and this agent's permissions."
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
                    "reason": humanize_guard_reason(&reason),
                    "resolved_path": resolved_path
                }));
            }
            if let Err(reason) = crate::policy::check_path_scope(perms, value) {
                return Ok(json!({
                    "allowed": false,
                    "reason": humanize_guard_reason(&reason),
                    "resolved_path": resolved_path
                }));
            }
            Ok(json!({
                "allowed": true,
                "reason": "Allowed by protected-folder checks and this agent's permissions.",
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
        let server_version = env!("CARGO_PKG_VERSION");
        let version_ok = version == server_version;
        let detail = if version_ok {
            format!("Connected ({browser} v{version}, {wins} agent window(s))")
        } else {
            format!(
                "Extension version mismatch ({browser} v{version}, server v{server_version}; reload extension)"
            )
        };
        json!({
            "name": "extension",
            "ok": version_ok,
            "detail": humanize_admin_text(&detail)
        })
    } else {
        json!({
            "name": "extension",
            "ok": false,
            "detail": "Extension disconnected (using built-in browser control)"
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
            "detail": "No Chromium-based browser found on this computer"
        }),
    };

    let oauth_check = match state.oauth_upstream.as_deref() {
        Some(_) => json!({
            "name": "oauth",
            "ok": true,
            "detail": "Sign-in provider configured"
        }),
        None => json!({
            "name": "oauth",
            "ok": true,
            "detail": "Using private agent links (default)"
        }),
    };

    let ext_tok = ext_token_configured();
    let ext_token_check = json!({
        "name": "ext_token",
        "ok": true,
        "detail": if ext_tok {
            "Extension token configured"
        } else {
            "Local connections only (default)"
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
    } else if let Some(err) = super::tunnel::last_tunnel_error() {
        json!({
            "name": "tunnel",
            "ok": false,
            "detail": humanize_admin_text(&err)
        })
    } else {
        json!({
            "name": "tunnel",
            "ok": false,
            "detail": "inactive (localhost only)"
        })
    };

    let upd = state.updater.status_json();
    let upd_state = upd.get("state").and_then(|v| v.as_str()).unwrap_or("idle");
    let upd_ok = upd_state != "error";
    let upd_detail = if upd_ok {
        let current = upd
            .get("current_version")
            .and_then(|v| v.as_str())
            .unwrap_or(env!("CARGO_PKG_VERSION"));
        if upd
            .get("update_available")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let latest = upd
                .get("latest_version")
                .and_then(|v| v.as_str())
                .unwrap_or("newer");
            format!("v{current} (update available: v{latest})")
        } else {
            format!("v{current} ({upd_state})")
        }
    } else {
        let err = upd
            .get("last_error")
            .and_then(|v| v.as_str())
            .unwrap_or("update check failed");
        humanize_admin_text(&format!("Update error: {err}"))
    };
    let updater_check = json!({
        "name": "updater",
        "ok": upd_ok,
        "detail": upd_detail
    });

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
        updater_check,
        port_check,
    ]
}

async fn fetch_admin_browser_tabs(
    state: &AppState,
) -> (&'static str, Option<&'static str>, Vec<Value>) {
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
            return ("extension", Some("user"), tabs);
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
        return ("cdp", Some("user"), tabs);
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
                return ("cdp", Some("agent"), tabs);
            }
        }
    }

    ("none", None, Vec::new())
}

pub(super) async fn handle_audit(query_str: Option<&str>) -> AdminResponse {
    let params = parse_query_params(query_str);
    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let filter = AuditFilter {
        q: params.get("q").cloned().unwrap_or_default(),
        agent: params
            .get("agent")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        category: params
            .get("category")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        status: params
            .get("status")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    };
    let audit_path = guard::audit_log_path();
    let audit_path_str = audit_path.to_string_lossy().to_string();
    let entries = tokio::task::spawn_blocking(move || {
        read_audit_entries_filtered(&audit_path, limit, &filter, MAX_AUDIT_TAIL_BYTES)
    })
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
    let res = if body.mode.trim().eq_ignore_ascii_case("path") {
        let mode = body.mode;
        let value = body.value;
        match tokio::task::spawn_blocking(move || evaluate_guard_test(&mode, &value, &perms)).await
        {
            Ok(r) => r,
            Err(e) => {
                return AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
        }
    } else {
        evaluate_guard_test(&body.mode, &body.value, &perms)
    };
    match res {
        Ok(val) => AdminResponse::json_ok(val),
        Err(msg) => AdminResponse::json_err(StatusCode::BAD_REQUEST, msg),
    }
}

pub(super) fn handle_ptys_list(state: &Arc<AppState>) -> AdminResponse {
    let sessions = state.pty.list_sessions();
    AdminResponse::json_ok(json!({ "sessions": sessions }))
}

pub(super) async fn handle_pty_kill(state: &Arc<AppState>, pty_id: &str) -> AdminResponse {
    if state.pty.kill_session(pty_id).await {
        AdminResponse::json_ok(json!({ "killed": true }))
    } else {
        AdminResponse::json_err(StatusCode::NOT_FOUND, "not found")
    }
}

pub(super) fn handle_rollbacks_list(state: &Arc<AppState>) -> AdminResponse {
    let rollbacks = state.rollbacks.list();
    AdminResponse::json_ok(json!({ "rollbacks": rollbacks }))
}

pub(super) async fn handle_rollback_restore(state: &Arc<AppState>, rb_id: &str) -> AdminResponse {
    let store = state.rollbacks.clone();
    let rb_id_clone = rb_id.to_string();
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
    let (transport, profile, tabs) = fetch_admin_browser_tabs(state).await;
    AdminResponse::json_ok(json!({
        "transport": transport,
        "profile": profile,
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

pub(super) fn spawn_detached_and_reap(mut cmd: tokio::process::Command) -> std::io::Result<()> {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn()?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
}

pub(super) async fn handle_open_chrome_extensions() -> AdminResponse {
    let bin = match tokio::task::spawn_blocking(crate::cli::detect_browser_binary).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            return AdminResponse::json_err(
                StatusCode::NOT_FOUND,
                "No Chromium-based browser found — open chrome://extensions manually",
            );
        }
        Err(e) => {
            return AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    };
    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg("chrome://extensions");
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    match spawn_detached_and_reap(cmd) {
        Ok(()) => AdminResponse::json_ok(json!({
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

pub(super) async fn handle_open_extension_dir(state: &Arc<AppState>) -> AdminResponse {
    let configured = state.policy.snapshot().auto_update.extension_dir;
    let dir = match tokio::task::spawn_blocking(move || {
        let dir = crate::updater::apply::resolve_extension_dir(configured.as_deref())?;
        let has_manifest = dir.is_dir() && dir.join("manifest.json").is_file();
        Some((dir, has_manifest))
    })
    .await
    {
        Ok(Some((dir, true))) => dir,
        Ok(Some((_, false))) => {
            return AdminResponse::json_err(
                StatusCode::NOT_FOUND,
                "Extension folder is missing manifest.json",
            );
        }
        Ok(None) => {
            return AdminResponse::json_err(
                StatusCode::NOT_FOUND,
                "Extension folder not found on this host",
            );
        }
        Err(e) => {
            return AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    };
    #[cfg(target_os = "macos")]
    let cmd = {
        let mut c = tokio::process::Command::new("open");
        c.arg(&dir);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = {
        let mut c = tokio::process::Command::new("xdg-open");
        c.arg(&dir);
        c
    };
    #[cfg(windows)]
    let cmd = {
        let mut c = tokio::process::Command::new("explorer.exe");
        c.arg(&dir);
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        c
    };
    match spawn_detached_and_reap(cmd) {
        Ok(()) => AdminResponse::json_ok(json!({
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
        Err(_) => {
            return AdminResponse::json_err(
                StatusCode::BAD_REQUEST,
                format!(
                    "unknown client '{client_raw}'. Supported clients: claude, cursor, vscode, gemini"
                ),
            );
        }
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
    let use_local = params
        .get("local")
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        .unwrap_or(false);
    let bind_url = if use_local {
        Some(crate::resolve_local_bind_url().0)
    } else {
        None
    };
    let target_url = if target_raw == "primary" || target_raw == "global" {
        match bind_url.as_deref() {
            Some(local) => {
                let primary_secret = state
                    .policy
                    .effective_primary_secret_path(&state.secret_path);
                format!("{local}{primary_secret}")
            }
            None => primary_url.to_string(),
        }
    } else {
        let cfg = state.policy.snapshot();
        match cfg.agents.into_iter().find(|a| a.id == target_raw) {
            Some(a) => {
                let eff_base = bind_url.as_deref().unwrap_or(base_url);
                format!("{eff_base}{}", a.secret_path)
            }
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

pub(super) async fn handle_doctor(state: &Arc<AppState>, base_url: &str) -> AdminResponse {
    let port = crate::configured_port();
    let state = state.clone();
    let base_url = base_url.to_string();
    match tokio::task::spawn_blocking(move || run_admin_doctor(&state, &base_url, port)).await {
        Ok(checks) => AdminResponse::json_ok(json!({ "checks": checks })),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn handle_agent_rotate(
    state: &Arc<AppState>,
    agent_id: &str,
    base_url: &str,
) -> AdminResponse {
    let policy = state.policy.clone();
    let aid = agent_id.to_string();
    match tokio::task::spawn_blocking(move || policy.rotate_agent_secret(&aid)).await {
        Ok(Ok(Some(agent))) => {
            let url = format!("{base_url}{}", agent.secret_path);
            AdminResponse::json_ok(json!({ "agent": agent, "url": url }))
        }
        Ok(Ok(None)) => AdminResponse::json_err(StatusCode::NOT_FOUND, "not found"),
        Ok(Err(e)) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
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
    if state.updater.is_busy() {
        return AdminResponse::json_err(StatusCode::CONFLICT, "update already in progress");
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

pub(super) async fn handle_primary_patch(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: Body,
    primary_url: &str,
) -> AdminResponse {
    let body: UpdatePrimaryReq =
        match read_json_body(headers, body, 16 * 1024, "Invalid JSON").await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
    let policy = state.policy.clone();
    match tokio::task::spawn_blocking(move || {
        policy.update_primary_agent(body.name, body.color, body.enabled)
    })
    .await
    {
        Ok(Ok(summary)) => AdminResponse::json_ok(json!({
            "agent": summary,
            "primary_enabled": summary.enabled,
            "primary_url": primary_url
        })),
        Ok(Err(e)) => AdminResponse::json_err(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn handle_primary_rotate(state: &Arc<AppState>, base_url: &str) -> AdminResponse {
    let policy = state.policy.clone();
    match tokio::task::spawn_blocking(move || policy.rotate_primary_secret()).await {
        Ok(Ok(secret_path)) => {
            let url = format!("{}{}", base_url.trim_end_matches('/'), secret_path);
            AdminResponse::json_ok(json!({
                "ok": true,
                "url": url,
                "primary_url": url,
                "secret_path": secret_path
            }))
        }
        Ok(Err(e)) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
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
    let policy = state.policy.clone();
    let aid = agent_id.to_string();
    match tokio::task::spawn_blocking(move || {
        policy.update_agent(&aid, body.name, body.color, body.enabled, body.use_remote)
    })
    .await
    {
        Ok(Ok(Some(agent))) => AdminResponse::json_ok(json!({ "agent": agent })),
        Ok(Ok(None)) => AdminResponse::json_err(StatusCode::NOT_FOUND, "not found"),
        Ok(Err(e)) => AdminResponse::json_err(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
