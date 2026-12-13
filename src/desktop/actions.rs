use super::window_select::is_mcp_tool_error;
use super::CuaClient;
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
#[cfg(unix)]
use std::fs;

pub(super) const MAX_SINGLE_WAIT_MS: u64 = 15_000;
pub(super) const MAX_TOTAL_STEPS_WAIT_MS: u64 = 30_000;

pub(super) fn clamp_step_wait_ms(step: &Value, waited_total_ms: u64) -> u64 {
    let remaining = MAX_TOTAL_STEPS_WAIT_MS.saturating_sub(waited_total_ms);
    step.get("ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(250)
        .min(MAX_SINGLE_WAIT_MS)
        .min(remaining)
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

impl CuaClient {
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
            let mut ran_chunk = false;
            let mut waited_total_ms = 0u64;
            for step in steps {
                if step.get("action").and_then(|v| v.as_str()) == Some("wait_ms") {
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
                    let ms = clamp_step_wait_ms(step, waited_total_ms);
                    if ms > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                        waited_total_ms = waited_total_ms.saturating_add(ms);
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
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("provide 'action' or 'steps' array"))?;
        if action == "wait_ms" {
            let ms = args
                .get("ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(250)
                .min(MAX_SINGLE_WAIT_MS);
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
