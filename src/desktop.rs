use crate::guard;
use anyhow::{anyhow, Result};
use reqwest::Client;
use serde_json::{json, Value};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

fn parse_cua_env_token(content: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        if let Some((key, val)) = line.split_once('=') {
            let key = key.trim();
            let cleaned = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string();
            if cleaned.is_empty() {
                continue;
            }
            if matches!(
                key,
                "CUA_DRIVER_RS_MCP_HTTP_TOKEN" | "CUA_TOKEN" | "AUTH_TOKEN" | "CUA_AUTH_TOKEN"
            ) {
                return Some(cleaned);
            }
            if fallback.is_none() && key.ends_with("_TOKEN") {
                fallback = Some(cleaned);
            }
        }
    }
    fallback
}

fn inspect_pid_cmdline(pid: u64) -> Option<String> {
    #[cfg(unix)]
    {
        if let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) {
            let cmdline: String = bytes
                .into_iter()
                .map(|b| if b == 0 { ' ' } else { b as char })
                .collect();
            let trimmed = cmdline.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            let trimmed = comm.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        None
    }
}

fn check_kill_app_guard(obj: &Value, confirm: bool) -> Option<String> {
    let target = obj
        .get("app")
        .or_else(|| obj.get("name"))
        .or_else(|| obj.get("process"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !target.is_empty() {
        if let Some(reason) = guard::check_command_guard(&format!("kill {target}"), confirm) {
            return Some(reason);
        }
    }
    if let Some(pid) = obj.get("pid").and_then(|v| v.as_u64()) {
        if let Some(cmdline) = inspect_pid_cmdline(pid) {
            if let Some(reason) = guard::check_command_guard(&format!("kill {cmdline}"), confirm) {
                return Some(reason);
            }
        }
    }
    None
}

const MIN_OBSERVE_TIMEOUT_MS: u64 = 100;
const MAX_OBSERVE_TIMEOUT_MS: u64 = 55_000;

fn clamp_timeout_ms(val: &Value) -> Option<u64> {
    if let Some(u) = val.as_u64() {
        return Some(u.clamp(MIN_OBSERVE_TIMEOUT_MS, MAX_OBSERVE_TIMEOUT_MS));
    }
    if let Some(i) = val.as_i64() {
        let clamped = if i <= 0 {
            MIN_OBSERVE_TIMEOUT_MS
        } else {
            (i as u64).clamp(MIN_OBSERVE_TIMEOUT_MS, MAX_OBSERVE_TIMEOUT_MS)
        };
        return Some(clamped);
    }
    None
}

fn is_mcp_tool_error(val: &Value) -> bool {
    val.get("isError").and_then(|v| v.as_bool()) == Some(true)
}

fn extract_mcp_error_text(val: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(arr) = val.get("content").and_then(|c| c.as_array()) {
        for block in arr {
            if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                if !text.trim().is_empty() {
                    parts.push(text.trim());
                }
            }
        }
    }
    if parts.is_empty() {
        val.to_string()
    } else {
        parts.join(" | ")
    }
}

fn has_non_null_field(args: &Value, key: &str) -> bool {
    matches!(args.get(key), Some(v) if !v.is_null())
}

fn should_fallback_hybrid_to_desktop(args: &Value, err_msg: &str) -> bool {
    if !has_non_null_field(args, "pid") && !has_non_null_field(args, "window_id") {
        return true;
    }
    let lower = err_msg.to_ascii_lowercase();
    [
        "not found",
        "no window",
        "no active window",
        "no focused window",
        "no matching window",
        "window closed",
        "disappeared",
        "invalid window",
        "no such window",
        "does not exist",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn should_retry_session(status_code: u16, body: &str) -> bool {
    if status_code == 404 {
        return true;
    }
    if status_code == 400 {
        let lower = body.to_ascii_lowercase();
        return [
            "mcp-session-id",
            "session id",
            "session_id",
            "invalid session",
            "missing session",
            "unknown session",
            "session not found",
            "session expired",
            "no session",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
    }
    false
}

#[derive(Clone)]
pub struct CuaClient {
    http: Client,
    url: String,
    token: String,
    session_id: Arc<Mutex<Option<String>>>,
    next_id: Arc<AtomicU64>,
}

impl CuaClient {
    pub fn new() -> Self {
        let env_path = crate::guard::user_home_dir()
            .join("computer-use-mini")
            .join("secrets")
            .join("cua.env");
        let token = std::env::var("CUA_DRIVER_RS_MCP_HTTP_TOKEN")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("CUA_TOKEN").ok().filter(|s| !s.is_empty()))
            .or_else(|| {
                fs::read_to_string(&env_path)
                    .ok()
                    .and_then(|s| parse_cua_env_token(&s))
            })
            .unwrap_or_default();
        let url = std::env::var("CUA_MCP_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8791/mcp".to_string());
        Self {
            http: Client::builder()
                .no_proxy()
                .tcp_nodelay(true)
                .pool_max_idle_per_host(8)
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .unwrap_or_else(|_| Client::new()),
            url,
            token,
            session_id: Arc::new(Mutex::new(None)),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    #[cfg(test)]
    fn with_url(url: String) -> Self {
        Self {
            http: Client::builder()
                .no_proxy()
                .tcp_nodelay(true)
                .connect_timeout(std::time::Duration::from_secs(2))
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_else(|_| Client::new()),
            url,
            token: String::new(),
            session_id: Arc::new(Mutex::new(None)),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    fn post_json(&self, body: &Value) -> reqwest::RequestBuilder {
        let req = self
            .http
            .post(&self.url)
            .header("Accept", "application/json, text/event-stream")
            .json(body);
        if !self.token.is_empty() {
            req.header("Authorization", format!("Bearer {}", self.token))
        } else {
            req
        }
    }

    async fn ensure_session(&self) -> Result<String> {
        let mut guard = self.session_id.lock().await;
        if let Some(ref sid) = *guard {
            return Ok(sid.clone());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req_body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "mini-mcpd", "version": env!("CARGO_PKG_VERSION")}
            }
        });
        let resp = self.post_json(&req_body).send().await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("cua-driver initialize HTTP {status}: {body}"));
        }

        let sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_default();
        // Drain response body so reqwest/hyper reuses the HTTP keep-alive connection.
        let _ = resp.bytes().await;

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let mut nreq = self.post_json(&notif);
        if !sid.is_empty() {
            nreq = nreq.header("mcp-session-id", &sid);
        }
        if let Ok(nresp) = nreq.send().await {
            let _ = nresp.bytes().await;
        }

        *guard = Some(sid.clone());
        Ok(sid)
    }

    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        let sid = self.ensure_session().await?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": &arguments
            }
        });

        let mut req = self.post_json(&body);
        if !sid.is_empty() {
            req = req.header("mcp-session-id", &sid);
        }

        let resp = req.send().await?;
        let status = resp.status();
        if status.as_u16() == 404 || status.as_u16() == 400 {
            let err_bytes = resp.bytes().await.unwrap_or_default();
            let err_text = String::from_utf8_lossy(&err_bytes);
            if should_retry_session(status.as_u16(), &err_text) {
                {
                    let mut guard = self.session_id.lock().await;
                    if guard.as_deref() == Some(sid.as_str()) {
                        *guard = None;
                    }
                }
                let sid2 = self.ensure_session().await?;
                let id2 = self.next_id.fetch_add(1, Ordering::Relaxed);
                let body2 = json!({
                    "jsonrpc": "2.0",
                    "id": id2,
                    "method": "tools/call",
                    "params": {
                        "name": name,
                        "arguments": arguments
                    }
                });
                let mut req2 = self.post_json(&body2);
                if !sid2.is_empty() {
                    req2 = req2.header("mcp-session-id", &sid2);
                }
                let resp2 = req2.send().await?;
                return Self::parse_mcp_response(resp2).await;
            }
            return Err(anyhow!("cua-driver HTTP {status}: {err_text}"));
        }
        Self::parse_mcp_response(resp).await
    }

    async fn parse_mcp_response(resp: reqwest::Response) -> Result<Value> {
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(anyhow!("cua-driver HTTP {status}: {text}"));
        }
        let json_val: Value = if text.trim_start().starts_with('{') {
            serde_json::from_str(&text)?
        } else {
            let mut last = None;
            for line in text.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if trimmed.starts_with('{') {
                        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                            last = Some(v);
                        }
                    }
                }
            }
            last.ok_or_else(|| anyhow!("invalid SSE from cua-driver: {text}"))?
        };

        if let Some(err) = json_val.get("error") {
            return Err(anyhow!("cua-driver error: {err}"));
        }
        Ok(json_val.get("result").cloned().unwrap_or(json_val))
    }

    /// Tool: desktop_observe
    pub async fn observe(&self, args: &Value) -> Result<Value> {
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("windows");
        match mode {
            "apps" => {
                let res = self.call_tool("list_apps", json!({})).await?;
                let filter = args.get("filter").and_then(|v| v.as_str());
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
                Ok(filter_apps_result(res, filter, limit))
            }
            "windows" => {
                let mut p = serde_json::Map::new();
                for k in ["app", "pid", "on_screen_only", "session"] {
                    if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                        p.insert(k.into(), v.clone());
                    }
                }
                self.call_tool("list_windows", Value::Object(p)).await
            }
            "window" => {
                let mut p = serde_json::Map::new();
                for k in [
                    "pid",
                    "window_id",
                    "query",
                    "since",
                    "max_elements",
                    "max_depth",
                    "include_screenshot",
                    "include_accessibility_tree",
                    "tree_format",
                    "session",
                ] {
                    if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                        p.insert(k.into(), v.clone());
                    }
                }
                if let Some(tm) = args.get("timeout_ms").and_then(clamp_timeout_ms) {
                    p.insert("timeout_ms".into(), json!(tm));
                }
                if let Some(dim) = effective_max_image_dimension(args) {
                    p.insert("max_image_dimension".into(), json!(dim));
                }
                self.call_tool("get_window_state", Value::Object(p)).await
            }
            "hybrid" => {
                let mut p = serde_json::Map::new();
                for k in [
                    "pid",
                    "window_id",
                    "query",
                    "since",
                    "max_elements",
                    "max_depth",
                    "tree_format",
                    "session",
                ] {
                    if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                        p.insert(k.into(), v.clone());
                    }
                }
                if let Some(tm) = args.get("timeout_ms").and_then(clamp_timeout_ms) {
                    p.insert("timeout_ms".into(), json!(tm));
                }
                p.insert("include_accessibility_tree".into(), json!(true));
                p.insert("include_screenshot".into(), json!(true));
                if let Some(dim) = effective_max_image_dimension_with_default(args, 1024) {
                    p.insert("max_image_dimension".into(), json!(dim));
                }
                let build_desktop_params = || {
                    let mut dp = serde_json::Map::new();
                    for k in ["screenshot_out_file", "session"] {
                        if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                            dp.insert(k.into(), v.clone());
                        }
                    }
                    if let Some(dim) = effective_max_image_dimension_with_default(args, 1024) {
                        dp.insert("max_image_dimension".into(), json!(dim));
                    }
                    Value::Object(dp)
                };
                match self.call_tool("get_window_state", Value::Object(p)).await {
                    Ok(res) if !is_mcp_tool_error(&res) => Ok(res),
                    Ok(res) => {
                        let err_msg = extract_mcp_error_text(&res);
                        if should_fallback_hybrid_to_desktop(args, &err_msg) {
                            match self
                                .call_tool("get_desktop_state", build_desktop_params())
                                .await
                            {
                                Ok(desk_res) if !is_mcp_tool_error(&desk_res) => Ok(desk_res),
                                _ => Ok(res),
                            }
                        } else {
                            Ok(res)
                        }
                    }
                    Err(win_err) => {
                        if should_fallback_hybrid_to_desktop(args, &win_err.to_string()) {
                            self.call_tool("get_desktop_state", build_desktop_params())
                                .await
                                .map_err(|desk_err| {
                                    anyhow!(
                                        "get_window_state failed ({win_err}); desktop fallback failed ({desk_err})"
                                    )
                                })
                        } else {
                            Err(win_err)
                        }
                    }
                }
            }
            "desktop" => {
                let mut p = serde_json::Map::new();
                for k in ["screenshot_out_file", "session"] {
                    if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                        p.insert(k.into(), v.clone());
                    }
                }
                if let Some(dim) = effective_max_image_dimension(args) {
                    p.insert("max_image_dimension".into(), json!(dim));
                }
                self.call_tool("get_desktop_state", Value::Object(p)).await
            }
            "zoom" => {
                let mut p = serde_json::Map::new();
                for k in ["pid", "window_id", "x1", "y1", "x2", "y2", "session"] {
                    if let Some(v) = args.get(k).filter(|v| !v.is_null()) {
                        p.insert(k.into(), v.clone());
                    }
                }
                self.call_tool("zoom", Value::Object(p)).await
            }
            "screen" => self.call_tool("get_screen_size", json!({})).await,
            "cursor" => self.call_tool("get_cursor_position", json!({})).await,
            "health" => self.call_tool("health_report", json!({})).await,
            other => Err(anyhow!(
                "unknown mode '{other}'; use windows, apps, window, hybrid, desktop, zoom, screen, cursor, or health"
            )),
        }
    }

    /// Tool: desktop_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
            for step in steps {
                if step.get("action").and_then(|v| v.as_str()) == Some("kill_app") {
                    let step_confirm = step
                        .get("confirm_destructive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(confirm);
                    if let Some(reason) = check_kill_app_guard(step, step_confirm) {
                        return Ok(json!({"blocked": true, "reason": reason}));
                    }
                    let target = step
                        .get("app")
                        .or_else(|| step.get("name"))
                        .or_else(|| step.get("process"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    guard::log_audit(
                        "desktop_kill_app",
                        json!({
                            "app": target,
                            "pid": step.get("pid"),
                            "confirm_destructive": step_confirm
                        }),
                    );
                }
            }
            let mut forward_args = args.clone();
            if let Some(obj) = forward_args.as_object_mut() {
                obj.remove("confirm_destructive");
                if let Some(fwd_steps) = obj.get_mut("steps").and_then(|v| v.as_array_mut()) {
                    for s in fwd_steps.iter_mut() {
                        if let Some(sobj) = s.as_object_mut() {
                            sobj.remove("confirm_destructive");
                        }
                    }
                }
            }
            return self.call_tool("run_steps", forward_args).await;
        }
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("provide 'action' or 'steps' array"))?;
        let mut p = args.as_object().cloned().unwrap_or_default();
        p.remove("action");
        p.remove("confirm_destructive");
        if action == "kill_app" {
            if let Some(reason) = check_kill_app_guard(args, confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
            let target = p
                .get("app")
                .or_else(|| p.get("name"))
                .or_else(|| p.get("process"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            guard::log_audit(
                "desktop_kill_app",
                json!({
                    "app": target,
                    "pid": p.get("pid"),
                    "confirm_destructive": confirm
                }),
            );
        }
        let tool_name = match action {
            "click" => "click",
            "double_click" => "double_click",
            "right_click" => "right_click",
            "type_text" | "type" => "type_text",
            "press_key" => "press_key",
            "hotkey" => "hotkey",
            "scroll" => "scroll",
            "drag" => "drag",
            "parallel_drag" => "parallel_mouse_drag",
            "mouse_down" => "mouse_button_down",
            "mouse_drag" => "mouse_drag",
            "mouse_up" => "mouse_button_up",
            "move_cursor" => "move_cursor",
            "set_value" => "set_value",
            "invoke_menu" => "invoke_menu",
            "launch_app" | "launch" => "launch_app",
            "kill_app" => "kill_app",
            "set_window_frame" => "set_window_frame",
            "bring_to_front" => "bring_to_front",
            "verify_state" => "verify_state",
            other => return Err(anyhow!("unknown desktop action '{other}'")),
        };
        self.call_tool(tool_name, Value::Object(p)).await
    }

    /// Tool: desktop_clipboard
    pub async fn clipboard(&self, args: &Value) -> Result<Value> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("read");
        match action {
            "read" => {
                let include_text = args
                    .get("include_text")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                self.call_tool("clipboard_read", json!({"include_text": include_text}))
                    .await
            }
            "write" => {
                let mut p = serde_json::Map::new();
                for k in ["text", "image_path", "file_path"] {
                    if let Some(v) = args.get(k) {
                        p.insert(k.into(), v.clone());
                    }
                }
                self.call_tool("clipboard_write", Value::Object(p)).await
            }
            other => Err(anyhow!(
                "unknown clipboard action '{other}'; use read or write"
            )),
        }
    }

    /// Tool: desktop_advanced (full passthrough for every remaining cua-driver capability)
    pub async fn advanced(&self, args: &Value) -> Result<Value> {
        let op = args
            .get("op")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'op'"))?;
        let mut params = args.get("params").cloned().unwrap_or_else(|| json!({}));
        let confirm = args
            .get("confirm_destructive")
            .or_else(|| params.get("confirm_destructive"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let allowed = [
            "run_script",
            "parse_visual_regions",
            "start_recording",
            "stop_recording",
            "get_recording_state",
            "start_session",
            "end_session",
            "get_session",
            "list_sessions",
            "get_config",
            "set_config",
            "get_guide",
            "check_permissions",
            "check_for_update",
            "install_extension",
            "get_agent_cursor_state",
            "set_agent_cursor_enabled",
            "set_agent_cursor_theme",
            "set_agent_cursor_motion",
            "set_agent_cursor_badge",
            "get_screen_size",
            "get_cursor_position",
            "health_report",
            "browser_prepare",
            "get_browser_state",
            "browser_click",
            "browser_type",
            "browser_pointer",
            "browser_select",
            "browser_navigate",
            "browser_dialog",
            "browser_download",
            "browser_set_input_files",
            "browser_motion_policy",
            "page",
        ];
        if !allowed.contains(&op) {
            return Err(anyhow!("unsupported op '{op}'"));
        }
        if op == "run_script" {
            let script = params
                .get("script")
                .or_else(|| params.get("code"))
                .or_else(|| params.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Some(reason) = guard::check_command_guard(script, confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
            let preview: String = script.chars().take(200).collect();
            if let Some(obj) = params.as_object_mut() {
                obj.remove("confirm_destructive");
            }
            guard::log_audit(
                "desktop_run_script",
                json!({"script_preview": preview, "confirm_destructive": confirm}),
            );
        }
        self.call_tool(op, params).await
    }
}

fn effective_max_image_dimension_with_default(args: &Value, default_dim: u64) -> Option<u64> {
    match args.get("max_image_dimension") {
        Some(v) => match v.as_u64() {
            Some(0) => None,
            other => other,
        },
        None => Some(default_dim),
    }
}

fn effective_max_image_dimension(args: &Value) -> Option<u64> {
    effective_max_image_dimension_with_default(args, 1440)
}

fn filter_apps_result(mut res: Value, filter: Option<&str>, limit: usize) -> Value {
    let filter_lc = filter
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let content_arr = match res.get_mut("content").and_then(|c| c.as_array_mut()) {
        Some(arr) => arr,
        None => return res,
    };
    for block in content_arr.iter_mut() {
        if block.get("type").and_then(|t| t.as_str()) != Some("text") {
            continue;
        }
        let Some(text) = block.get("text").and_then(|t| t.as_str()) else {
            continue;
        };
        if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
            if let Some(arr) = parsed.as_array_mut() {
                if let Some(ref f) = filter_lc {
                    arr.retain(|item| item.to_string().to_lowercase().contains(f));
                }
                let total_matched = arr.len();
                if limit > 0 && arr.len() > limit {
                    arr.truncate(limit);
                }
                let out = json!({
                    "apps": arr,
                    "total_matched": total_matched,
                    "returned": arr.len(),
                    "truncated": arr.len() < total_matched
                });
                block["text"] = Value::String(out.to_string());
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
                return res;
            }
            if let Some(apps_arr) = parsed.get_mut("apps").and_then(|a| a.as_array_mut()) {
                if let Some(ref f) = filter_lc {
                    apps_arr.retain(|item| item.to_string().to_lowercase().contains(f));
                }
                let total_matched = apps_arr.len();
                if limit > 0 && apps_arr.len() > limit {
                    apps_arr.truncate(limit);
                }
                let returned = apps_arr.len();
                parsed["total_matched"] = json!(total_matched);
                parsed["returned"] = json!(returned);
                parsed["truncated"] = json!(returned < total_matched);
                block["text"] = Value::String(parsed.to_string());
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
                return res;
            }
        } else {
            let mut lines: Vec<&str> = text.lines().collect();
            if let Some(ref f) = filter_lc {
                lines.retain(|l| l.to_lowercase().contains(f));
            }
            let total_matched = lines.len();
            if limit > 0 && lines.len() > limit {
                lines.truncate(limit);
                lines.push("... (truncated; pass filter or higher limit)");
            }
            if filter_lc.is_some() || (limit > 0 && total_matched > limit) {
                block["text"] = Value::String(lines.join("\n"));
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
            }
            return res;
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cua_env_with_comments_and_blank_lines() {
        let env_text = "\n# CUA driver secret\n\nOTHER_VAR=ignored\nCUA_TOKEN=my-secret-token\n";
        assert_eq!(
            parse_cua_env_token(env_text).as_deref(),
            Some("my-secret-token")
        );

        let auth_env = "# comment\nexport AUTH_TOKEN=\"quoted-token-123\"\n";
        assert_eq!(
            parse_cua_env_token(auth_env).as_deref(),
            Some("quoted-token-123")
        );

        let single_quoted = "CUA_TOKEN='single-quoted'\n";
        assert_eq!(
            parse_cua_env_token(single_quoted).as_deref(),
            Some("single-quoted")
        );

        let cua_driver_key = "CUA_DRIVER_RS_MCP_HTTP_TOKEN=live-cua-token\n";
        assert_eq!(
            parse_cua_env_token(cua_driver_key).as_deref(),
            Some("live-cua-token")
        );

        let missing = "# only comments\n\nUNRELATED=abc\n";
        assert_eq!(parse_cua_env_token(missing), None);
    }

    #[test]
    fn retry_session_only_on_404_or_session_400() {
        assert!(should_retry_session(404, ""));
        assert!(should_retry_session(404, "not found"));
        assert!(should_retry_session(400, "Missing mcp-session-id header"));
        assert!(should_retry_session(400, "Invalid Session ID"));
        assert!(should_retry_session(400, "session expired"));
        assert!(!should_retry_session(400, "invalid parameter 'session'"));
        assert!(!should_retry_session(400, "invalid coordinate x=-1"));
        assert!(!should_retry_session(400, "unknown argument 'foo'"));
        assert!(!should_retry_session(400, ""));
        assert!(!should_retry_session(500, "session expired"));
        assert!(!should_retry_session(200, "ok"));
    }

    #[test]
    fn clamp_timeout_ms_bounds_extremes() {
        assert_eq!(clamp_timeout_ms(&json!(0)), Some(MIN_OBSERVE_TIMEOUT_MS));
        assert_eq!(clamp_timeout_ms(&json!(-50)), Some(MIN_OBSERVE_TIMEOUT_MS));
        assert_eq!(clamp_timeout_ms(&json!(50)), Some(MIN_OBSERVE_TIMEOUT_MS));
        assert_eq!(clamp_timeout_ms(&json!(2500)), Some(2500));
        assert_eq!(
            clamp_timeout_ms(&json!(999_999)),
            Some(MAX_OBSERVE_TIMEOUT_MS)
        );
        assert_eq!(clamp_timeout_ms(&json!(null)), None);
        assert_eq!(clamp_timeout_ms(&json!("fast")), None);
    }

    #[test]
    fn hybrid_fallback_decision_handles_omitted_null_and_disappeared_window() {
        assert!(should_fallback_hybrid_to_desktop(&json!({}), "any error"));
        assert!(should_fallback_hybrid_to_desktop(
            &json!({"pid": null, "window_id": null}),
            "any error"
        ));
        assert!(should_fallback_hybrid_to_desktop(
            &json!({"pid": 1234}),
            "Window not found for pid 1234"
        ));
        assert!(should_fallback_hybrid_to_desktop(
            &json!({"window_id": 42}),
            "target window closed mid-call"
        ));
        assert!(!should_fallback_hybrid_to_desktop(
            &json!({"pid": 1234}),
            "permission denied by compositor"
        ));
    }

    #[tokio::test]
    async fn cua_client_retries_once_on_expired_session_and_not_on_bad_arg() {
        use axum::{
            extract::State,
            http::{HeaderMap, HeaderValue, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };
        use std::sync::atomic::AtomicUsize;

        #[derive(Clone)]
        struct MockState {
            init_count: Arc<AtomicUsize>,
            call_count: Arc<AtomicUsize>,
        }

        let st = MockState {
            init_count: Arc::new(AtomicUsize::new(0)),
            call_count: Arc::new(AtomicUsize::new(0)),
        };

        let app =
            Router::new()
                .route(
                    "/mcp",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Json(body): Json<Value>| async move {
                            let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                            if method == "initialize" {
                                let n = st.init_count.fetch_add(1, Ordering::SeqCst) + 1;
                                let mut h = HeaderMap::new();
                                h.insert(
                                    "mcp-session-id",
                                    HeaderValue::from_str(&format!("sid-{n}")).unwrap(),
                                );
                                return (
                                    StatusCode::OK,
                                    h,
                                    Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {}})),
                                )
                                    .into_response();
                            }
                            if method == "notifications/initialized" {
                                return StatusCode::ACCEPTED.into_response();
                            }
                            let sid = headers
                                .get("mcp-session-id")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let tool = body["params"]["name"].as_str().unwrap_or("");
                            let c = st.call_count.fetch_add(1, Ordering::SeqCst) + 1;
                            if tool == "bad_arg" {
                                return (StatusCode::BAD_REQUEST, "invalid parameter 'session'")
                                    .into_response();
                            }
                            // Expire sid-1 on first call to force one re-init + retry
                            if sid == "sid-1" {
                                return (StatusCode::NOT_FOUND, "session not found")
                                    .into_response();
                            }
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {"ok": true, "sid": sid, "call": c}
                                })),
                            )
                                .into_response()
                        },
                    ),
                )
                .with_state(st.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = CuaClient::with_url(format!("http://{addr}/mcp"));
        let res = client.call_tool("ping", json!({})).await.unwrap();
        assert_eq!(res["sid"], json!("sid-2"));
        assert_eq!(st.init_count.load(Ordering::SeqCst), 2);
        assert_eq!(st.call_count.load(Ordering::SeqCst), 2);

        // Non-session 400 error must NOT tear down or re-initialize the session
        let err = client.call_tool("bad_arg", json!({})).await.unwrap_err();
        assert!(err.to_string().contains("invalid parameter 'session'"));
        assert_eq!(st.init_count.load(Ordering::SeqCst), 2);

        server.abort();
    }

    #[tokio::test]
    async fn hybrid_observe_falls_back_to_desktop_on_tool_is_error_and_clamps_timeout() {
        use axum::{
            extract::State,
            http::{HeaderMap, HeaderValue, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };

        let seen_timeout = Arc::new(Mutex::new(None::<u64>));
        let st = seen_timeout.clone();

        let app = Router::new()
            .route(
                "/mcp",
                post(
                    |State(seen): State<Arc<Mutex<Option<u64>>>>, Json(body): Json<Value>| async move {
                        let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        if method == "initialize" {
                            let mut h = HeaderMap::new();
                            h.insert("mcp-session-id", HeaderValue::from_static("sid-1"));
                            return (
                                StatusCode::OK,
                                h,
                                Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {}})),
                            )
                                .into_response();
                        }
                        if method == "notifications/initialized" {
                            return StatusCode::ACCEPTED.into_response();
                        }
                        let tool = body["params"]["name"].as_str().unwrap_or("");
                        if tool == "get_window_state" {
                            *seen.lock().await =
                                body["params"]["arguments"]["timeout_ms"].as_u64();
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {
                                        "isError": true,
                                        "content": [{"type": "text", "text": "Window not found"}]
                                    }
                                })),
                            )
                                .into_response();
                        }
                        if tool == "get_desktop_state" {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {
                                        "fallback": "desktop",
                                        "max_image_dimension": body["params"]["arguments"]["max_image_dimension"]
                                    }
                                })),
                            )
                                .into_response();
                        }
                        StatusCode::NOT_FOUND.into_response()
                    },
                ),
            )
            .with_state(st);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = CuaClient::with_url(format!("http://{addr}/mcp"));
        let res = client
            .observe(&json!({
                "mode": "hybrid",
                "pid": 99999,
                "timeout_ms": 999_999
            }))
            .await
            .unwrap();
        assert_eq!(res["fallback"], json!("desktop"));
        assert_eq!(res["max_image_dimension"], json!(1024));
        assert_eq!(*seen_timeout.lock().await, Some(MAX_OBSERVE_TIMEOUT_MS));

        server.abort();
    }

    #[test]
    fn default_max_image_dimension_behavior() {
        assert_eq!(effective_max_image_dimension(&json!({})), Some(1440));
        assert_eq!(
            effective_max_image_dimension(&json!({"max_image_dimension": 800})),
            Some(800)
        );
        assert_eq!(
            effective_max_image_dimension(&json!({"max_image_dimension": 0})),
            None
        );
    }

    #[test]
    fn filter_apps_result_filters_and_limits() {
        let raw = json!({
            "content": [{
                "type": "text",
                "text": json!({"apps": [
                    {"name": "Firefox"},
                    {"name": "Chromium"},
                    {"name": "Chrome"},
                    {"name": "Konsole"}
                ]}).to_string()
            }],
            "isError": false
        });
        let filtered = filter_apps_result(raw, Some("chrom"), 1);
        let parsed: Value =
            serde_json::from_str(filtered["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed["total_matched"], json!(2));
        assert_eq!(parsed["returned"], json!(1));
        assert_eq!(parsed["truncated"], json!(true));
        assert_eq!(parsed["apps"][0]["name"], json!("Chromium"));
    }
}
