use anyhow::{anyhow, Result};
use reqwest::Client;
use serde_json::{json, Value};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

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
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".into());
        let env_path = format!("{home}/computer-use-mini/secrets/cua.env");
        let token = fs::read_to_string(&env_path)
            .ok()
            .and_then(|s| s.split_once('=').map(|(_, v)| v.trim().to_string()))
            .unwrap_or_default();
        let url = std::env::var("CUA_MCP_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8791/mcp".to_string());
        Self {
            http: Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .unwrap(),
            url,
            token,
            session_id: Arc::new(Mutex::new(None)),
            next_id: Arc::new(AtomicU64::new(1)),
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
                "clientInfo": {"name": "mini-mcpd", "version": "2.1.0"}
            }
        });
        let resp = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json, text/event-stream")
            .json(&req_body)
            .send()
            .await?;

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

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let mut nreq = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json, text/event-stream")
            .json(&notif);
        if !sid.is_empty() {
            nreq = nreq.header("mcp-session-id", &sid);
        }
        let _ = nreq.send().await;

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
                "arguments": arguments
            }
        });

        let mut req = self
            .http
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json, text/event-stream")
            .json(&body);
        if !sid.is_empty() {
            req = req.header("mcp-session-id", &sid);
        }

        let resp = req.send().await?;
        if resp.status().as_u16() == 404 || resp.status().as_u16() == 400 {
            {
                let mut guard = self.session_id.lock().await;
                if guard.as_deref() == Some(sid.as_str()) {
                    *guard = None;
                }
            }
            let sid2 = self.ensure_session().await?;
            let mut req2 = self
                .http
                .post(&self.url)
                .header("Authorization", format!("Bearer {}", self.token))
                .header("Accept", "application/json, text/event-stream")
                .json(&body);
            if !sid2.is_empty() {
                req2 = req2.header("mcp-session-id", &sid2);
            }
            let resp2 = req2.send().await?;
            return Self::parse_mcp_response(resp2).await;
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
            "apps" => self.call_tool("list_apps", json!({})).await,
            "windows" => {
                let mut p = serde_json::Map::new();
                for k in ["app", "pid", "on_screen_only", "session"] {
                    if let Some(v) = args.get(k) {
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
                    "max_image_dimension",
                    "timeout_ms",
                    "tree_format",
                    "session",
                ] {
                    if let Some(v) = args.get(k) {
                        p.insert(k.into(), v.clone());
                    }
                }
                self.call_tool("get_window_state", Value::Object(p)).await
            }
            "desktop" => {
                let mut p = serde_json::Map::new();
                for k in ["max_image_dimension", "screenshot_out_file", "session"] {
                    if let Some(v) = args.get(k) {
                        p.insert(k.into(), v.clone());
                    }
                }
                self.call_tool("get_desktop_state", Value::Object(p)).await
            }
            "zoom" => {
                let mut p = serde_json::Map::new();
                for k in ["pid", "window_id", "x1", "y1", "x2", "y2", "session"] {
                    if let Some(v) = args.get(k) {
                        p.insert(k.into(), v.clone());
                    }
                }
                self.call_tool("zoom", Value::Object(p)).await
            }
            "screen" => self.call_tool("get_screen_size", json!({})).await,
            "cursor" => self.call_tool("get_cursor_position", json!({})).await,
            "health" => self.call_tool("health_report", json!({})).await,
            other => Err(anyhow!(
                "unknown mode '{other}'; use windows, apps, window, desktop, zoom, screen, cursor, or health"
            )),
        }
    }

    /// Tool: desktop_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        if args.get("steps").is_some() {
            return self.call_tool("run_steps", args.clone()).await;
        }
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("provide 'action' or 'steps' array"))?;
        let mut p = args.as_object().cloned().unwrap_or_default();
        p.remove("action");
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
        let params = args.get("params").cloned().unwrap_or_else(|| json!({}));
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
        self.call_tool(op, params).await
    }
}
