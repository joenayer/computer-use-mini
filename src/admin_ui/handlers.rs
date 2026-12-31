use super::http::is_allowed_test_link;
use super::present::{
    humanize_guard_reason, read_audit_entries_filtered, AuditFilter, MAX_AUDIT_TAIL_BYTES,
};
use super::{read_json_body, AdminResponse};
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
use std::time::{Duration, Instant};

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

#[derive(Deserialize)]
struct PresetReq {
    preset: String,
}

#[derive(Deserialize)]
struct TestLinkReq {
    url: String,
}

#[derive(Deserialize)]
struct HandoffResolveReq {
    id: String,
    #[serde(default = "default_true")]
    approved: bool,
    #[serde(default)]
    reply: Option<String>,
    #[serde(flatten)]
    attestation: crate::confirm_gate::ConfirmAttestation,
}

fn default_true() -> bool {
    true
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

fn evaluate_guard_test(
    mode: &str,
    value: &str,
    perms: &PermissionSet,
) -> Result<Value, &'static str> {
    if value.trim().is_empty() {
        return Err("value must not be empty");
    }
    match mode.trim().to_ascii_lowercase().as_str() {
        "command" => {
            if let Some(reason) = guard::check_command_guard(value, false) {
                return Ok(json!({
                    "allowed": false,
                    "reason": humanize_guard_reason(&reason)
                }));
            }
            let shell_level = perms.level_for("shell_exec");
            match shell_level {
                ToolLevel::Off => Ok(json!({
                    "allowed": false,
                    "reason": "Running commands is turned off for this agent."
                })),
                ToolLevel::ReadOnly => Ok(json!({
                    "allowed": false,
                    "reason": "Running commands is limited to read-only access for this agent."
                })),
                ToolLevel::Scoped | ToolLevel::Full => {
                    if crate::shell::contains_sudo_word(value)
                        && (!perms.allow_sudo || shell_level == ToolLevel::Scoped)
                    {
                        return Ok(json!({
                            "allowed": false,
                            "reason": "Sudo commands are not allowed for this agent."
                        }));
                    }
                    Ok(json!({
                        "allowed": true,
                        "reason": "Allowed by safety checks and this agent's permissions."
                    }))
                }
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

pub(super) async fn handle_failures(query: Option<&str>) -> AdminResponse {
    let params = parse_query_params(query);
    let window =
        match crate::failure_log::FailureWindow::parse(params.get("window").map(String::as_str)) {
            Ok(w) => w,
            Err(msg) => return AdminResponse::json_err(StatusCode::BAD_REQUEST, msg),
        };
    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(crate::failure_log::DEFAULT_FAILURE_LIMIT)
        .clamp(1, crate::failure_log::MAX_FAILURE_LIMIT);
    let tool = params
        .get("tool")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let report = tokio::task::spawn_blocking(move || {
        crate::failure_log::summarize_failures(window, limit, tool.as_deref())
    })
    .await
    .unwrap_or_else(|_| {
        json!({
            "window": window.as_str(),
            "total_failures": 0,
            "by_tool": [],
            "by_category": [],
            "top_patterns": [],
            "recent": [],
            "path": crate::failure_log::failure_log_path().display().to_string(),
        })
    });
    AdminResponse::json_ok(report)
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
        None | Some("") => cfg.global,
        Some(t) if t.eq_ignore_ascii_case("primary") || t.eq_ignore_ascii_case("global") => {
            cfg.global
        }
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

pub(super) async fn handle_handoff_resolve(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: Body,
) -> AdminResponse {
    let req: HandoffResolveReq =
        match read_json_body(headers, body, 16 * 1024, "Invalid JSON").await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let id = req.id.trim();
    if id.is_empty() {
        return AdminResponse::json_err(StatusCode::BAD_REQUEST, "missing 'id'");
    }
    // Require browser-sent same-origin signal (Origin already validated by is_allowed_csrf,
    // or Sec-Fetch-Site: same-origin) so headerless local scripts cannot self-approve.
    let has_origin = headers.get("origin").is_some();
    let is_same_origin_fetch = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("same-origin"));
    if !has_origin && !is_same_origin_fetch {
        return AdminResponse::json_err(
            StatusCode::FORBIDDEN,
            "handoff resolve requires same-origin browser headers (Origin or Sec-Fetch-Site: same-origin)",
        );
    }
    match state.handoffs.resolve_with_attestation(
        id,
        req.approved,
        req.reply,
        &req.attestation,
        &state.confirm_gate,
    ) {
        crate::handoff::ResolveResult::Resolved => AdminResponse::json_ok(json!({
            "ok": true,
            "resolved": true,
            "id": id,
            "approved": req.approved
        })),
        crate::handoff::ResolveResult::NotFound => {
            AdminResponse::json_err(StatusCode::NOT_FOUND, "not found")
        }
        crate::handoff::ResolveResult::Rejected(reason) => {
            AdminResponse::json_err(StatusCode::FORBIDDEN, reason)
        }
    }
}

pub(super) async fn handle_test_link(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    body: Body,
    base_url: &str,
    primary_url: &str,
) -> AdminResponse {
    let body: TestLinkReq = match read_json_body(headers, body, 16 * 1024, "Invalid JSON").await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let target = body.url.trim().to_string();
    let port = crate::configured_port();
    let cfg = state.policy.snapshot();
    if !is_allowed_test_link(&target, primary_url, base_url, port, &cfg) {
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
        .unwrap_or_else(|_| state.http_client.clone());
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
        Err(_) => AdminResponse::json_ok(
            json!({ "ok": false, "error": "Could not reach this address. Check the connection and try again." }),
        ),
    }
}

pub(super) async fn handle_preset(headers: &HeaderMap, body: Body) -> AdminResponse {
    let body: PresetReq = match read_json_body(headers, body, 64 * 1024, "Invalid JSON").await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let preset = body.preset.trim().to_ascii_lowercase();
    if !crate::policy::is_known_preset(&preset) {
        return AdminResponse::json_err(StatusCode::BAD_REQUEST, "unknown preset");
    }
    AdminResponse::json_ok(crate::policy::PermissionSet::from_preset(&preset))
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
                    "unknown client '{client_raw}'. Supported clients: {}",
                    McpClient::SUPPORTED_LIST
                ),
            );
        }
    };
    let client_name = mcp_client.as_str();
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
    let target_url = if target_raw.eq_ignore_ascii_case("primary")
        || target_raw.eq_ignore_ascii_case("global")
    {
        match bind_url.as_deref() {
            Some(local) => {
                let primary_secret = state
                    .policy
                    .effective_primary_secret_path(&state.secret_path);
                format!("{}{}", local.trim_end_matches('/'), primary_secret)
            }
            None => primary_url.to_string(),
        }
    } else {
        let cfg = state.policy.snapshot();
        match cfg.agents.into_iter().find(|a| a.id == target_raw) {
            Some(a) => {
                let eff_base = bind_url
                    .as_deref()
                    .unwrap_or(base_url)
                    .trim_end_matches('/');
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

pub(super) async fn handle_agent_rotate(
    state: &Arc<AppState>,
    agent_id: &str,
    base_url: &str,
) -> AdminResponse {
    let policy = state.policy.clone();
    let aid = agent_id.to_string();
    match tokio::task::spawn_blocking(move || policy.rotate_agent_secret(&aid)).await {
        Ok(Ok(Some(agent))) => {
            let url = format!("{}{}", base_url.trim_end_matches('/'), agent.secret_path);
            AdminResponse::json_ok(json!({ "agent": agent, "url": url }))
        }
        Ok(Ok(None)) => AdminResponse::json_err(StatusCode::NOT_FOUND, "not found"),
        Ok(Err(e)) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => AdminResponse::json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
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
