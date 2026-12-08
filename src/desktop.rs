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

/// Detects when `get_window_state` returns no image/screenshot and only warns about
/// tiny phantom X11 stub popups (e.g. `3x3` or `56x56` invisible tray/tooltip windows).
fn is_phantom_popup_only_response(val: &Value) -> bool {
    let Some(arr) = val.get("content").and_then(|c| c.as_array()) else {
        return false;
    };
    if arr
        .iter()
        .any(|b| b.get("type").and_then(|t| t.as_str()) == Some("image"))
    {
        return false;
    }
    let text = extract_mcp_error_text(val);
    let lower = text.to_ascii_lowercase();
    if !lower.contains("popup (window_id ") || !lower.contains("bounds ") {
        return false;
    }
    let mut found_bounds = 0usize;
    let mut rest = lower.as_str();
    while let Some(idx) = rest.find("bounds ") {
        rest = &rest[idx + 7..];
        let seg = rest.split(')').next().unwrap_or("");
        // Look for `<w>x<h>` token inside `bounds x=0 y=0 56x56`
        let mut parsed_wh = None;
        for tok in seg.split_whitespace() {
            if let Some((w_str, h_str)) = tok.split_once('x') {
                if let (Ok(w), Ok(h)) = (w_str.parse::<u32>(), h_str.parse::<u32>()) {
                    parsed_wh = Some((w, h));
                }
            }
        }
        match parsed_wh {
            Some((w, h)) if w <= 64 && h <= 64 => found_bounds += 1,
            _ => return false,
        }
    }
    found_bounds > 0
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

#[derive(Debug, Clone, PartialEq)]
struct AutoHybridWindow {
    pid: Option<u64>,
    window_id: Option<Value>,
    title: Option<String>,
    app: Option<String>,
    is_active: bool,
}

fn extract_windows_array(payload: &Value) -> Option<Vec<Value>> {
    if is_mcp_tool_error(payload) {
        return None;
    }
    if let Some(arr) = payload.as_array() {
        return Some(arr.clone());
    }
    for key in ["windows", "items", "data"] {
        if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
            return Some(arr.clone());
        }
    }
    if let Some(structured) = payload.get("structuredContent") {
        if let Some(arr) = extract_windows_array(structured) {
            return Some(arr);
        }
    }
    if let Some(content) = payload.get("content").and_then(|v| v.as_array()) {
        for block in content {
            if let Some(text) = block.get("text").and_then(|v| v.as_str()) {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if let Some(arr) = extract_windows_array(&parsed) {
                        return Some(arr);
                    }
                }
            }
        }
    }
    None
}

fn get_non_empty_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn is_window_minimized_or_hidden(obj: &Value) -> bool {
    for key in [
        "minimized",
        "is_minimized",
        "isMinimized",
        "iconic",
        "is_iconic",
        "hidden",
        "is_hidden",
        "isHidden",
    ] {
        if obj.get(key).and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
    }
    for key in [
        "visible",
        "is_visible",
        "isVisible",
        "on_screen",
        "onScreen",
        "is_on_screen",
    ] {
        if obj.get(key).and_then(|v| v.as_bool()) == Some(false) {
            return true;
        }
    }
    if let Some(state) = obj.get("state").and_then(|v| v.as_str()) {
        let lower = state.to_ascii_lowercase();
        if ["minimized", "iconic", "hidden", "withdrawn"]
            .iter()
            .any(|s| lower.contains(s))
        {
            return true;
        }
    }
    if let Some(states) = obj.get("states").and_then(|v| v.as_array()) {
        for st in states {
            if let Some(s) = st.as_str() {
                let lower = s.to_ascii_lowercase();
                if ["minimized", "iconic", "hidden", "withdrawn"]
                    .iter()
                    .any(|bad| lower.contains(bad))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn check_rect_dimensions(rect: &Value) -> Option<bool> {
    let w = rect
        .get("width")
        .or_else(|| rect.get("w"))
        .and_then(|v| v.as_f64());
    let h = rect
        .get("height")
        .or_else(|| rect.get("h"))
        .and_then(|v| v.as_f64());
    if let (Some(w), Some(h)) = (w, h) {
        return Some(w > 0.0 && h > 0.0);
    }
    if let Some(w) = w {
        if w <= 0.0 {
            return Some(false);
        }
    }
    if let Some(h) = h {
        if h <= 0.0 {
            return Some(false);
        }
    }
    let left = rect.get("left").and_then(|v| v.as_f64());
    let right = rect.get("right").and_then(|v| v.as_f64());
    let top = rect.get("top").and_then(|v| v.as_f64());
    let bottom = rect.get("bottom").and_then(|v| v.as_f64());
    if let (Some(l), Some(r), Some(t), Some(b)) = (left, right, top, bottom) {
        return Some((r - l) > 0.0 && (b - t) > 0.0);
    }
    None
}

fn has_valid_window_geometry(obj: &Value) -> bool {
    if let Some(valid) = check_rect_dimensions(obj) {
        return valid;
    }
    for key in ["bounds", "frame", "rect", "geometry", "size"] {
        if let Some(nested) = obj.get(key) {
            if let Some(valid) = check_rect_dimensions(nested) {
                return valid;
            }
        }
    }
    true
}

fn is_desktop_shell_chrome(obj: &Value) -> bool {
    for key in ["window_type", "windowType", "type", "role", "layer"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            let lower = s.trim().to_ascii_lowercase();
            if [
                "desktop",
                "dock",
                "panel",
                "wallpaper",
                "notification",
                "splash",
                "tooltip",
                "toolbar",
                "popup",
                "overlay",
                "background",
            ]
            .iter()
            .any(|needle| lower.contains(needle))
            {
                return true;
            }
        }
    }

    for key in [
        "app",
        "app_name",
        "appName",
        "application",
        "process",
        "process_name",
        "processName",
        "wm_class",
        "wmClass",
        "class",
        "class_name",
        "className",
        "executable",
        "bundle_id",
    ] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            let lower = s.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "dock"
                    | "panel"
                    | "desktop"
                    | "wallpaper"
                    | "plasma"
                    | "kwin"
                    | "kwin_x11"
                    | "kwin_wayland"
                    | "plank"
                    | "tint2"
                    | "dunst"
                    | "mako"
                    | "waybar"
                    | "polybar"
                    | "krunner"
                    | "plasmashell"
                    | "kded5"
                    | "kded6"
                    | "ksmserver"
                    | "ksplashqml"
                    | "progman"
            ) {
                return true;
            }
            if [
                "plasmashell",
                "krunner",
                "latte-dock",
                "cairo-dock",
                "xfce4-panel",
                "gnome-shell",
                "shellexperiencehost",
                "searchhost",
                "wallpaper",
                "ksplash",
            ]
            .iter()
            .any(|needle| lower.contains(needle))
            {
                return true;
            }
        }
    }

    if let Some(title) = get_non_empty_str(obj, &["title", "name", "window_title"]) {
        let lower = title.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "desktop"
                | "plasma"
                | "desktop — plasma"
                | "desktop - plasma"
                | "panel"
                | "dock"
                | "wallpaper"
                | "krunner"
                | "program manager"
                | "taskbar"
                | "system tray"
                | "top bar"
        ) {
            return true;
        }
        if [
            "plasmashell",
            "desktop — plasma",
            "desktop - plasma",
            "wallpaper",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
        {
            return true;
        }
    }

    false
}

fn is_window_active(obj: &Value) -> bool {
    for key in [
        "active",
        "is_active",
        "isActive",
        "focused",
        "is_focused",
        "isFocused",
        "frontmost",
        "is_frontmost",
        "isFrontmost",
        "has_focus",
        "hasFocus",
        "foreground",
        "is_foreground",
    ] {
        if obj.get(key).and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
    }
    if let Some(state) = obj.get("state").and_then(|v| v.as_str()) {
        let lower = state.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "active" | "focused" | "frontmost") {
            return true;
        }
    }
    false
}

fn select_auto_hybrid_window(payload: &Value) -> Option<AutoHybridWindow> {
    let windows = extract_windows_array(payload)?;
    let mut first_visible: Option<AutoHybridWindow> = None;

    for win in &windows {
        if !win.is_object() {
            continue;
        }
        let pid = win
            .get("pid")
            .or_else(|| win.get("process_id"))
            .or_else(|| win.get("processId"))
            .and_then(|v| v.as_u64())
            .filter(|&p| p > 0);
        let window_id = win
            .get("window_id")
            .or_else(|| win.get("windowId"))
            .or_else(|| win.get("id"))
            .or_else(|| win.get("hwnd"))
            .filter(|v| !v.is_null())
            .cloned();
        if pid.is_none() && window_id.is_none() {
            continue;
        }
        if is_window_minimized_or_hidden(win)
            || !has_valid_window_geometry(win)
            || is_desktop_shell_chrome(win)
        {
            continue;
        }

        let is_active = is_window_active(win);
        let candidate = AutoHybridWindow {
            pid,
            window_id,
            title: get_non_empty_str(win, &["title", "name", "window_title"]).map(str::to_string),
            app: get_non_empty_str(
                win,
                &[
                    "app",
                    "app_name",
                    "appName",
                    "application",
                    "process",
                    "process_name",
                    "wm_class",
                ],
            )
            .map(str::to_string),
            is_active,
        };

        if is_active {
            return Some(candidate);
        }
        if first_visible.is_none() {
            first_visible = Some(candidate);
        }
    }

    first_visible
}

fn format_auto_hybrid_header(target: &AutoHybridWindow) -> String {
    let mut parts = Vec::new();
    if let Some(ref title) = target.title {
        parts.push(format!("title={title:?}"));
    }
    if let Some(ref app) = target.app {
        parts.push(format!("app={app:?}"));
    }
    if let Some(pid) = target.pid {
        parts.push(format!("pid={pid}"));
    }
    if let Some(ref wid) = target.window_id {
        match wid {
            Value::String(s) => parts.push(format!("window_id={s}")),
            other => parts.push(format!("window_id={other}")),
        }
    }
    let selection = if target.is_active {
        "active"
    } else {
        "first_visible"
    };
    parts.push(format!("selection={selection}"));
    format!("[hybrid auto-target] {}", parts.join(" | "))
}

fn prepend_hybrid_note(res: &mut Value, note: &str) {
    if let Some(arr) = res.get_mut("content").and_then(|c| c.as_array_mut()) {
        for block in arr.iter_mut() {
            if block.get("type").and_then(|t| t.as_str()) == Some("text") {
                if let Some(existing) = block.get("text").and_then(|t| t.as_str()) {
                    let updated = if existing.is_empty() {
                        note.to_string()
                    } else {
                        format!("{note}\n{existing}")
                    };
                    block["text"] = Value::String(updated);
                    return;
                }
            }
        }
        arr.insert(0, json!({"type": "text", "text": note}));
        return;
    }
    if let Some(obj) = res.as_object_mut() {
        obj.insert("hybrid_note".into(), Value::String(note.to_string()));
    }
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

                let auto_resolve =
                    !has_non_null_field(args, "pid") && !has_non_null_field(args, "window_id");
                let mut auto_target: Option<AutoHybridWindow> = None;

                if auto_resolve {
                    let mut lw_params = serde_json::Map::new();
                    lw_params.insert("on_screen_only".into(), json!(true));
                    if let Some(v) = args.get("session").filter(|v| !v.is_null()) {
                        lw_params.insert("session".into(), v.clone());
                    }
                    let fallback_reason =
                        match self.call_tool("list_windows", Value::Object(lw_params)).await {
                            Ok(lw_res) if !is_mcp_tool_error(&lw_res) => {
                                if let Some(selected) = select_auto_hybrid_window(&lw_res) {
                                    if let Some(pid) = selected.pid {
                                        p.insert("pid".into(), json!(pid));
                                    }
                                    if let Some(ref wid) = selected.window_id {
                                        p.insert("window_id".into(), wid.clone());
                                    }
                                    auto_target = Some(selected);
                                    None
                                } else {
                                    Some("no suitable visible application window found".to_string())
                                }
                            }
                            Ok(lw_res) => Some(format!(
                                "list_windows returned error: {}",
                                extract_mcp_error_text(&lw_res)
                            )),
                            Err(lw_err) => Some(format!("list_windows failed: {lw_err}")),
                        };

                    if let Some(reason) = fallback_reason {
                        let mut desk_res = self
                            .call_tool("get_desktop_state", build_desktop_params())
                            .await
                            .map_err(|desk_err| {
                                anyhow!(
                                    "hybrid auto-target failed ({reason}); desktop fallback failed ({desk_err})"
                                )
                            })?;
                        prepend_hybrid_note(
                            &mut desk_res,
                            &format!(
                                "[hybrid auto-target] Fell back to full desktop screenshot ({reason})."
                            ),
                        );
                        return Ok(desk_res);
                    }
                }

                match self.call_tool("get_window_state", Value::Object(p)).await {
                    Ok(mut res) if !is_mcp_tool_error(&res) => {
                        if is_phantom_popup_only_response(&res) {
                            if let Ok(mut desk_res) = self
                                .call_tool("get_desktop_state", build_desktop_params())
                                .await
                            {
                                if !is_mcp_tool_error(&desk_res) {
                                    prepend_hybrid_note(
                                        &mut desk_res,
                                        "[hybrid auto-target] Fell back to full desktop screenshot (window blocked by tiny phantom X11 popup <= 64x64).",
                                    );
                                    return Ok(desk_res);
                                }
                            }
                        }
                        if let Some(ref target) = auto_target {
                            prepend_hybrid_note(&mut res, &format_auto_hybrid_header(target));
                        }
                        Ok(res)
                    }
                    Ok(res) => {
                        let err_msg = extract_mcp_error_text(&res);
                        if should_fallback_hybrid_to_desktop(args, &err_msg) {
                            match self
                                .call_tool("get_desktop_state", build_desktop_params())
                                .await
                            {
                                Ok(mut desk_res) if !is_mcp_tool_error(&desk_res) => {
                                    if auto_resolve {
                                        prepend_hybrid_note(
                                            &mut desk_res,
                                            &format!(
                                                "[hybrid auto-target] Fell back to full desktop screenshot (get_window_state error: {err_msg})."
                                            ),
                                        );
                                    }
                                    Ok(desk_res)
                                }
                                _ => Ok(res),
                            }
                        } else {
                            Ok(res)
                        }
                    }
                    Err(win_err) => {
                        if should_fallback_hybrid_to_desktop(args, &win_err.to_string()) {
                            let mut desk_res = self
                                .call_tool("get_desktop_state", build_desktop_params())
                                .await
                                .map_err(|desk_err| {
                                    anyhow!(
                                        "get_window_state failed ({win_err}); desktop fallback failed ({desk_err})"
                                    )
                                })?;
                            if auto_resolve {
                                prepend_hybrid_note(
                                    &mut desk_res,
                                    &format!(
                                        "[hybrid auto-target] Fell back to full desktop screenshot (get_window_state failed: {win_err})."
                                    ),
                                );
                            }
                            Ok(desk_res)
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
            let has_wait_ms = steps
                .iter()
                .any(|s| s.get("action").and_then(|v| v.as_str()) == Some("wait_ms"));
            if !has_wait_ms {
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
            // Split around native wait_ms steps so multi-step GUI workflows can pause cleanly in 1 call.
            let mut base_args = args.as_object().cloned().unwrap_or_default();
            base_args.remove("confirm_destructive");
            base_args.remove("steps");
            let final_observe = base_args.remove("observe");
            let mut chunk: Vec<Value> = Vec::new();
            let mut last_res = json!({"ok": true, "steps_executed": 0});
            let mut waited_total_ms = 0u64;
            for step in steps {
                if step.get("action").and_then(|v| v.as_str()) == Some("wait_ms") {
                    if !chunk.is_empty() {
                        let mut chunk_args = base_args.clone();
                        chunk_args.insert("steps".into(), Value::Array(std::mem::take(&mut chunk)));
                        last_res = self
                            .call_tool("run_steps", Value::Object(chunk_args))
                            .await?;
                    }
                    let ms = step
                        .get("ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(250)
                        .min(15_000);
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                    waited_total_ms += ms;
                } else {
                    let mut cleaned = step.clone();
                    if let Some(sobj) = cleaned.as_object_mut() {
                        sobj.remove("confirm_destructive");
                    }
                    chunk.push(cleaned);
                }
            }
            if !chunk.is_empty() {
                let mut chunk_args = base_args;
                chunk_args.insert("steps".into(), Value::Array(chunk));
                if let Some(obs) = final_observe {
                    chunk_args.insert("observe".into(), obs);
                }
                last_res = self
                    .call_tool("run_steps", Value::Object(chunk_args))
                    .await?;
            } else if waited_total_ms > 0 {
                return Ok(json!({"action": "wait_ms", "waited_ms": waited_total_ms, "ok": true}));
            }
            return Ok(last_res);
        }
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("provide 'action' or 'steps' array"))?;
        if action == "wait_ms" {
            let ms = args
                .get("ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(250)
                .min(15_000);
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            return Ok(json!({"action": "wait_ms", "ms": ms, "ok": true}));
        }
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
    match args
        .get("max_image_dimension")
        .or_else(|| args.get("max_dim"))
        .or_else(|| args.get("max_width"))
    {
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

    #[test]
    fn select_auto_hybrid_window_prefers_active_focused_window() {
        let payload = json!({
            "content": [{
                "type": "text",
                "text": json!({
                    "windows": [
                        {
                            "pid": 1001,
                            "window_id": 11,
                            "title": "Background Terminal",
                            "app": "konsole",
                            "active": false,
                            "width": 900,
                            "height": 600
                        },
                        {
                            "pid": 2002,
                            "window_id": 22,
                            "title": "Code - main.rs",
                            "app": "code",
                            "is_focused": true,
                            "bounds": {"x": 0, "y": 0, "width": 1440, "height": 900}
                        },
                        {
                            "pid": 3003,
                            "window_id": 33,
                            "title": "Firefox",
                            "app": "firefox",
                            "width": 1200,
                            "height": 800
                        }
                    ]
                }).to_string()
            }],
            "isError": false
        });

        let selected = select_auto_hybrid_window(&payload).expect("should select focused window");
        assert_eq!(selected.pid, Some(2002));
        assert_eq!(selected.window_id, Some(json!(22)));
        assert_eq!(selected.title.as_deref(), Some("Code - main.rs"));
        assert_eq!(selected.app.as_deref(), Some("code"));
        assert!(selected.is_active);
    }

    #[test]
    fn select_auto_hybrid_window_skips_shell_chrome_minimized_and_zero_size() {
        let payload = json!({
            "windows": [
                {
                    "pid": 100,
                    "window_id": 1,
                    "title": "Desktop — Plasma",
                    "app": "plasmashell",
                    "active": true,
                    "width": 2560,
                    "height": 1440
                },
                {
                    "pid": 101,
                    "window_id": 2,
                    "title": "Top Panel",
                    "app": "waybar",
                    "window_type": "dock",
                    "focused": true,
                    "width": 2560,
                    "height": 40
                },
                {
                    "pid": 102,
                    "window_id": 3,
                    "title": "krunner",
                    "app": "krunner",
                    "is_active": true,
                    "width": 600,
                    "height": 80
                },
                {
                    "pid": 103,
                    "window_id": 4,
                    "title": "Minimized Editor",
                    "app": "kate",
                    "active": true,
                    "minimized": true,
                    "width": 1000,
                    "height": 700
                },
                {
                    "pid": 104,
                    "window_id": 5,
                    "title": "Zero Width Helper",
                    "app": "helper",
                    "active": true,
                    "bounds": {"x": 0, "y": 0, "width": 0, "height": 500}
                },
                {
                    "pid": 105,
                    "window_id": 6,
                    "title": "Hidden App",
                    "app": "slack",
                    "visible": false,
                    "width": 1000,
                    "height": 700
                },
                {
                    "pid": 505,
                    "window_id": "0x04000009",
                    "title": "Docker Desktop",
                    "app": "docker-desktop",
                    "bounds": {"x": 100, "y": 100, "width": 1280, "height": 720}
                }
            ]
        });

        let selected = select_auto_hybrid_window(&payload).expect("should pick real app window");
        assert_eq!(selected.pid, Some(505));
        assert_eq!(selected.window_id, Some(json!("0x04000009")));
        assert_eq!(selected.title.as_deref(), Some("Docker Desktop"));
        assert!(!selected.is_active);
    }

    #[test]
    fn select_auto_hybrid_window_falls_back_to_first_visible_app_window() {
        let payload = json!([
            {
                "pid": 700,
                "window_id": 70,
                "title": "Wallpaper",
                "window_type": "desktop",
                "width": 1920,
                "height": 1080
            },
            {
                "pid": 800,
                "window_id": 80,
                "title": "Firefox",
                "app": "firefox",
                "width": 1280,
                "height": 800
            },
            {
                "pid": 900,
                "window_id": 90,
                "title": "Konsole",
                "app": "konsole",
                "width": 800,
                "height": 600
            }
        ]);

        let selected =
            select_auto_hybrid_window(&payload).expect("should fall back to first visible app");
        assert_eq!(selected.pid, Some(800));
        assert_eq!(selected.window_id, Some(json!(80)));
        assert_eq!(selected.title.as_deref(), Some("Firefox"));
        assert!(!selected.is_active);
    }

    #[test]
    fn select_auto_hybrid_window_returns_none_on_empty_or_malformed_payloads() {
        assert_eq!(select_auto_hybrid_window(&json!([])), None);
        assert_eq!(select_auto_hybrid_window(&json!({"windows": []})), None);
        assert_eq!(select_auto_hybrid_window(&json!(null)), None);
        assert_eq!(
            select_auto_hybrid_window(&json!({
                "content": [{"type": "text", "text": "not valid json"}]
            })),
            None
        );
        assert_eq!(
            select_auto_hybrid_window(&json!({
                "isError": true,
                "content": [{"type": "text", "text": "[{\"pid\": 1, \"window_id\": 2, \"width\": 800, \"height\": 600}]"}]
            })),
            None
        );
        assert_eq!(
            select_auto_hybrid_window(&json!({
                "windows": [
                    {"title": "No IDs", "width": 800, "height": 600},
                    {"pid": 1, "window_id": 2, "app": "plasmashell", "width": 1920, "height": 1080}
                ]
            })),
            None
        );
    }

    #[tokio::test]
    async fn hybrid_observe_auto_resolves_active_window_and_injects_header() {
        use axum::{
            extract::State,
            http::{HeaderMap, HeaderValue, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };

        type CallLog = Arc<Mutex<Vec<(String, Value)>>>;

        let captured: CallLog = Arc::new(Mutex::new(Vec::new()));
        let st = captured.clone();

        let app = Router::new()
            .route(
                "/mcp",
                post(
                    |State(log): State<CallLog>, Json(body): Json<Value>| async move {
                        let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        if method == "initialize" {
                            let mut h = HeaderMap::new();
                            h.insert("mcp-session-id", HeaderValue::from_static("sid-auto"));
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
                        let tool = body["params"]["name"].as_str().unwrap_or("").to_string();
                        let args = body["params"]["arguments"].clone();
                        log.lock().await.push((tool.clone(), args));
                        if tool == "list_windows" {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {
                                        "content": [{
                                            "type": "text",
                                            "text": json!({
                                                "windows": [
                                                    {"pid": 10, "window_id": 1, "title": "Desktop — Plasma", "app": "plasmashell", "active": true, "width": 1920, "height": 1080},
                                                    {"pid": 4242, "window_id": 99, "title": "Chromium", "app": "chromium", "focused": true, "width": 1280, "height": 800}
                                                ]
                                            }).to_string()
                                        }]
                                    }
                                })),
                            )
                                .into_response();
                        }
                        if tool == "get_window_state" {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {
                                        "content": [
                                            {"type": "text", "text": "button[1] Submit"},
                                            {"type": "image", "data": "ZmFrZQ==", "mimeType": "image/png"}
                                        ]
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
        let res = client.observe(&json!({"mode": "hybrid"})).await.unwrap();

        let calls = captured.lock().await;
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "list_windows");
        assert_eq!(calls[0].1["on_screen_only"], json!(true));
        assert_eq!(calls[1].0, "get_window_state");
        assert_eq!(calls[1].1["pid"], json!(4242));
        assert_eq!(calls[1].1["window_id"], json!(99));
        assert_eq!(calls[1].1["max_image_dimension"], json!(1024));
        assert_eq!(calls[1].1["include_accessibility_tree"], json!(true));
        assert_eq!(calls[1].1["include_screenshot"], json!(true));

        let text = res["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("[hybrid auto-target]"));
        assert!(text.contains("title=\"Chromium\""));
        assert!(text.contains("pid=4242"));
        assert!(text.contains("window_id=99"));
        assert!(text.contains("selection=active"));
        assert!(text.contains("button[1] Submit"));

        server.abort();
    }

    #[tokio::test]
    async fn hybrid_observe_auto_resolve_falls_back_to_desktop_with_note_when_no_window() {
        use axum::{
            extract::State,
            http::{HeaderMap, HeaderValue, StatusCode},
            response::IntoResponse,
            routing::post,
            Json, Router,
        };

        type CallLog = Arc<Mutex<Vec<(String, Value)>>>;

        let captured: CallLog = Arc::new(Mutex::new(Vec::new()));
        let st = captured.clone();

        let app = Router::new()
            .route(
                "/mcp",
                post(
                    |State(log): State<CallLog>, Json(body): Json<Value>| async move {
                        let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        if method == "initialize" {
                            let mut h = HeaderMap::new();
                            h.insert("mcp-session-id", HeaderValue::from_static("sid-desk"));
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
                        let tool = body["params"]["name"].as_str().unwrap_or("").to_string();
                        let args = body["params"]["arguments"].clone();
                        log.lock().await.push((tool.clone(), args));
                        if tool == "list_windows" {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {
                                        "content": [{"type": "text", "text": "{\"windows\": []}"}]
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
                                        "content": [
                                            {"type": "image", "data": "ZGVza3RvcA==", "mimeType": "image/png"}
                                        ]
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
        let res = client.observe(&json!({"mode": "hybrid"})).await.unwrap();

        let calls = captured.lock().await;
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "list_windows");
        assert_eq!(calls[1].0, "get_desktop_state");
        assert_eq!(calls[1].1["max_image_dimension"], json!(1024));

        assert_eq!(res["content"][0]["type"], json!("text"));
        let note = res["content"][0]["text"].as_str().unwrap();
        assert!(note.contains("[hybrid auto-target] Fell back to full desktop screenshot"));
        assert!(note.contains("no suitable visible application window found"));
        assert_eq!(res["content"][1]["type"], json!("image"));

        server.abort();
    }

    #[test]
    fn detects_phantom_tiny_popup_only_responses() {
        let phantom = json!({
            "content": [{
                "type": "text",
                "text": "popup (window_id 29360256, bounds x=0 y=0 56x56) is open: call get_window_state(pid=2272242, window_id=29360256). popup (window_id 29360255, bounds x=0 y=0 3x3) is open: call get_window_state(pid=2272242, window_id=29360255)."
            }]
        });
        assert!(is_phantom_popup_only_response(&phantom));

        let real_dialog = json!({
            "content": [{
                "type": "text",
                "text": "popup (window_id 29361408, bounds x=1375 y=449 658x350) is open: call get_window_state(pid=2272434, window_id=29361408)."
            }]
        });
        assert!(!is_phantom_popup_only_response(&real_dialog));

        let with_image = json!({
            "content": [
                {"type": "text", "text": "popup (window_id 1, bounds x=0 y=0 3x3) is open"},
                {"type": "image", "data": "abc", "mimeType": "image/png"}
            ]
        });
        assert!(!is_phantom_popup_only_response(&with_image));
    }
}
