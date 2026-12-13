use super::win_tab::{parse_select_tab_request, select_tab_windows};
use super::window_select::is_mcp_tool_error;
use super::CuaClient;
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

pub(super) const MAX_SINGLE_WAIT_MS: u64 = 15_000;
pub(super) const MAX_TOTAL_STEPS_WAIT_MS: u64 = 30_000;

const SUPPORTED_DESKTOP_ACTIONS: &str = "click, double_click, right_click, type_text, press_key, hotkey, scroll, drag, parallel_drag, mouse_down, mouse_drag, mouse_up, move_cursor, set_value, select_tab, invoke_menu, launch_app, kill_app, set_window_frame, bring_to_front, verify_state, wait_ms";

/// Normalize common LLM step shapes into the canonical `desktop_act` / `cua-driver` format:
/// - promotes `op` or `type` to `action` when `action` is omitted
/// - flattens nested `args` or `params` object fields into the step (without overwriting explicit keys)
/// - canonicalizes common action aliases (`type` -> `type_text`, `launch` -> `launch_app`, `wait` -> `wait_ms`)
pub(super) fn normalize_step(step: &Value) -> Value {
    let Some(orig) = step.as_object() else {
        return step.clone();
    };
    let mut out = orig.clone();
    if !out.contains_key("action") {
        if let Some(op) = out.remove("op") {
            out.insert("action".into(), op);
        } else if let Some(ty) = out.remove("type") {
            out.insert("action".into(), ty);
        }
    }
    for nested_key in ["args", "params"] {
        if let Some(Value::Object(nested)) = out.get(nested_key).cloned() {
            out.remove(nested_key);
            for (k, v) in nested {
                out.entry(k).or_insert(v);
            }
        }
    }
    if let Some(act) = out.get("action").and_then(|v| v.as_str()) {
        let canonical = match act {
            "type" => Some("type_text"),
            "launch" => Some("launch_app"),
            "wait" => Some("wait_ms"),
            _ => None,
        };
        if let Some(c) = canonical {
            out.insert("action".into(), Value::String(c.to_string()));
        }
    }
    Value::Object(out)
}

pub(super) fn clamp_step_wait_ms(step: &Value, waited_total_ms: u64) -> u64 {
    let remaining = MAX_TOTAL_STEPS_WAIT_MS.saturating_sub(waited_total_ms);
    step.get("ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(250)
        .min(MAX_SINGLE_WAIT_MS)
        .min(remaining)
}

async fn check_kill_app_guard(obj: &Value, confirm: bool) -> Option<String> {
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
    if let Some(pid_raw) = obj.get("pid").and_then(|v| v.as_u64()) {
        let Ok(pid_u32) = u32::try_from(pid_raw) else {
            return Some(format!("invalid pid {pid_raw}: exceeds u32::MAX"));
        };
        if let Ok(Some(reason)) =
            tokio::task::spawn_blocking(move || guard::check_pid_guard(pid_u32, confirm)).await
        {
            return Some(reason);
        }
    }
    None
}

impl CuaClient {
    async fn execute_select_tab(&self, args: &Value) -> Result<Value> {
        #[cfg(not(windows))]
        {
            let has_click_target = args
                .get("element_token")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
                || (args.get("x").is_some() && args.get("y").is_some());
            if has_click_target {
                let mut click_args = args.as_object().cloned().unwrap_or_default();
                click_args.remove("action");
                click_args.remove("confirm_destructive");
                return self.call_tool("click", Value::Object(click_args)).await;
            }
        }
        let req = parse_select_tab_request(args)?;
        select_tab_windows(&req).await
    }

    /// Tool: desktop_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(raw_steps) = args.get("steps").and_then(|v| v.as_array()) {
            let steps: Vec<Value> = raw_steps.iter().map(normalize_step).collect();
            let mut pending_audits: Vec<Value> = Vec::new();
            for step in &steps {
                if step.get("action").and_then(|v| v.as_str()) == Some("kill_app") {
                    let step_confirm = step
                        .get("confirm_destructive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(confirm);
                    if let Some(reason) = check_kill_app_guard(step, step_confirm).await {
                        return Ok(json!({"blocked": true, "reason": reason}));
                    }
                    let target = step
                        .get("app")
                        .or_else(|| step.get("name"))
                        .or_else(|| step.get("process"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    pending_audits.push(json!({
                        "app": target,
                        "pid": step.get("pid"),
                        "confirm_destructive": step_confirm
                    }));
                }
            }
            for details in pending_audits {
                guard::log_audit("desktop_kill_app", details);
            }
            let has_native_step = steps.iter().any(|s| {
                matches!(
                    s.get("action").and_then(|v| v.as_str()),
                    Some("wait_ms" | "select_tab")
                )
            });
            if !has_native_step {
                let mut forward_args = args.clone();
                if let Some(obj) = forward_args.as_object_mut() {
                    obj.remove("confirm_destructive");
                    let cleaned_steps: Vec<Value> = steps
                        .into_iter()
                        .map(|mut s| {
                            if let Some(sobj) = s.as_object_mut() {
                                sobj.remove("confirm_destructive");
                            }
                            s
                        })
                        .collect();
                    obj.insert("steps".into(), Value::Array(cleaned_steps));
                }
                return self.call_tool("run_steps", forward_args).await;
            }
            // Split around native wait_ms / select_tab steps so multi-step GUI workflows stay 1 call.
            let mut base_args = args.as_object().cloned().unwrap_or_default();
            base_args.remove("confirm_destructive");
            base_args.remove("steps");
            let final_observe = base_args.remove("observe");
            let mut chunk: Vec<Value> = Vec::new();
            let mut last_res = json!({"ok": true, "steps_executed": 0});
            let mut ran_chunk = false;
            let mut waited_total_ms = 0u64;
            for step in &steps {
                let step_act = step.get("action").and_then(|v| v.as_str());
                if matches!(step_act, Some("wait_ms" | "select_tab")) {
                    if !chunk.is_empty() {
                        let mut chunk_args = base_args.clone();
                        chunk_args.insert("steps".into(), Value::Array(std::mem::take(&mut chunk)));
                        last_res = self
                            .call_tool("run_steps", Value::Object(chunk_args))
                            .await?;
                        ran_chunk = true;
                        if is_mcp_tool_error(&last_res) {
                            return Ok(last_res);
                        }
                    }
                    if step_act == Some("wait_ms") {
                        let ms = clamp_step_wait_ms(step, waited_total_ms);
                        if ms > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                            waited_total_ms = waited_total_ms.saturating_add(ms);
                        }
                    } else {
                        let mut merged = step.as_object().cloned().unwrap_or_default();
                        for k in ["pid", "window_id", "window_title", "app", "delivery_mode"] {
                            if !merged.contains_key(k) {
                                if let Some(v) = base_args.get(k).filter(|v| !v.is_null()) {
                                    merged.insert(k.into(), v.clone());
                                }
                            }
                        }
                        last_res = self.execute_select_tab(&Value::Object(merged)).await?;
                        ran_chunk = true;
                        if last_res.get("ok").and_then(|v| v.as_bool()) == Some(false)
                            || is_mcp_tool_error(&last_res)
                        {
                            return Ok(last_res);
                        }
                    }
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
                return Ok(last_res);
            }
            if let Some(obs) = final_observe.filter(|v| !v.is_null() && v.as_bool() != Some(false))
            {
                let mut obs_args = obs.as_object().cloned().unwrap_or_default();
                for k in ["pid", "window_id", "session"] {
                    if !obs_args.contains_key(k) {
                        if let Some(v) = base_args.get(k).filter(|v| !v.is_null()) {
                            obs_args.insert(k.into(), v.clone());
                        }
                    }
                }
                if !obs_args.contains_key("mode") {
                    obs_args.insert("mode".into(), json!("hybrid"));
                }
                let mut obs_res = self.observe(&Value::Object(obs_args)).await?;
                if waited_total_ms > 0 {
                    if let Some(obj) = obs_res.as_object_mut() {
                        obj.insert("waited_ms".into(), json!(waited_total_ms));
                    }
                }
                return Ok(obs_res);
            }
            if ran_chunk {
                if waited_total_ms > 0 {
                    if let Some(obj) = last_res.as_object_mut() {
                        obj.insert("waited_ms".into(), json!(waited_total_ms));
                    }
                }
                return Ok(last_res);
            }
            if waited_total_ms > 0 {
                return Ok(json!({"action": "wait_ms", "waited_ms": waited_total_ms, "ok": true}));
            }
            return Ok(last_res);
        }
        let action = args.get("action").and_then(|v| v.as_str()).ok_or_else(|| {
            anyhow!(
                "provide 'action' or 'steps' array; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
            )
        })?;
        if action == "wait_ms" || action == "wait" {
            let ms = args
                .get("ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(250)
                .min(MAX_SINGLE_WAIT_MS);
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            return Ok(json!({"action": "wait_ms", "ms": ms, "ok": true}));
        }
        if action == "select_tab" {
            return self.execute_select_tab(args).await;
        }
        let mut p = args.as_object().cloned().unwrap_or_default();
        p.remove("action");
        p.remove("confirm_destructive");
        if action == "kill_app" {
            if let Some(reason) = check_kill_app_guard(args, confirm).await {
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
            other => {
                return Err(anyhow!(
                    "unknown desktop action '{other}'; supported: {SUPPORTED_DESKTOP_ACTIONS}"
                ));
            }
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
            return Err(anyhow!(
                "unsupported op '{op}'; supported: {}",
                allowed.join(", ")
            ));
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
