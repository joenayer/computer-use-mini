use super::present::humanize_admin_text;
use super::{active_tunnel_url, ext_token_configured, read_body_with_limit, AdminResponse};
use crate::mcp::AppState;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

#[derive(Deserialize, Default)]
struct UpdateApplyReq {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    no_restart: bool,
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

pub(super) async fn handle_doctor(state: &Arc<AppState>, base_url: &str) -> AdminResponse {
    let port = crate::configured_port();
    let state = state.clone();
    let base_url = base_url.to_string();
    match tokio::task::spawn_blocking(move || run_admin_doctor(&state, &base_url, port)).await {
        Ok(checks) => AdminResponse::json_ok(json!({ "checks": checks })),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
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
    let Some(op_guard) = state.updater.try_acquire_op_lock() else {
        return AdminResponse::json_err(StatusCode::CONFLICT, "update already in progress");
    };
    if req.no_restart {
        return match state
            .updater
            .apply_now_with_guard(op_guard, version, true)
            .await
        {
            Ok(status) => AdminResponse::json_ok(status),
            Err(e) => AdminResponse::json_err(StatusCode::BAD_GATEWAY, e.to_string()),
        };
    }
    let updater = state.updater.clone();
    let version_for_task = version.clone();
    tokio::spawn(async move {
        if let Err(e) = updater
            .apply_now_with_guard(op_guard, version_for_task, false)
            .await
        {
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

#[derive(serde::Deserialize)]
struct AutoRestartReq {
    enabled: bool,
}

pub(super) async fn handle_service_auto_restart(headers: &HeaderMap, body: Body) -> AdminResponse {
    let bytes = match read_body_with_limit(headers, body, 16 * 1024).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: AutoRestartReq = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return AdminResponse::json_err(StatusCode::BAD_REQUEST, "Invalid JSON"),
    };
    match tokio::task::spawn_blocking(move || {
        crate::updater::apply::set_auto_restart_enabled(req.enabled)
    })
    .await
    {
        Ok(Ok(enabled)) => {
            crate::guard::log_audit(
                "service_auto_restart_updated",
                json!({ "enabled": enabled }),
            );
            AdminResponse::json_ok(json!({
                "ok": true,
                "auto_restart_enabled": enabled
            }))
        }
        Ok(Err(e)) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn handle_service_shutdown(state: &Arc<AppState>) -> AdminResponse {
    let auto_restart_enabled = match tokio::task::spawn_blocking(|| {
        crate::updater::apply::set_auto_restart_enabled(false)
    })
    .await
    {
        Ok(Ok(enabled)) => enabled,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "Failed to disable auto-restart flag during shutdown");
            tokio::task::spawn_blocking(crate::updater::apply::is_auto_restart_enabled)
                .await
                .unwrap_or(true)
        }
        Err(e) => {
            tracing::warn!(error = %e, "Failed to join auto-restart shutdown task");
            true
        }
    };
    crate::guard::log_audit(
        "service_shutdown",
        json!({ "source": "control_center", "auto_restart_enabled": auto_restart_enabled }),
    );
    crate::guard::flush_audit();
    crate::failure_log::flush_failure_log();

    let updater = state.updater.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        #[cfg(unix)]
        if std::env::var_os("INVOCATION_ID").is_some() {
            let status = tokio::process::Command::new("systemctl")
                .args(["--user", "stop", "mini-mcpd.service"])
                .status()
                .await;
            if status.map(|s| s.success()).unwrap_or(false) {
                return;
            }
        }
        updater.request_shutdown();
    });

    AdminResponse::json_ok(json!({
        "ok": true,
        "shutting_down": true,
        "auto_restart_enabled": auto_restart_enabled
    }))
}
