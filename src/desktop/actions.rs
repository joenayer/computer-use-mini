use super::win_dialog::{
    act_win_dialog_windows, extract_win_dialog_request, is_explicit_win32_dialog_target,
    should_try_win_dialog_fallback,
};
use super::win_tab::{parse_select_tab_request, select_tab_windows};
use super::window_select::{extract_mcp_error_text, is_mcp_tool_error};
use super::CuaClient;
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

pub(super) const MAX_SINGLE_WAIT_MS: u64 = 15_000;
pub(super) const MAX_TOTAL_STEPS_WAIT_MS: u64 = 30_000;
const SET_VALUE_READBACK_TIMEOUT_MS: u64 = 900;
const SET_VALUE_DRIVER_TIMEOUT_MS: u64 = 800;

const SUPPORTED_DESKTOP_ACTIONS: &str = "click, double_click, right_click, type_text, press_key, hotkey, scroll, drag, parallel_drag, mouse_down, mouse_drag, mouse_up, move_cursor, set_value, select_tab, invoke_menu, launch_app, kill_app, set_window_frame, bring_to_front, verify_state, wait_ms";

fn is_supported_step_action(action: &str) -> bool {
    matches!(
        action,
        "click"
            | "double_click"
            | "right_click"
            | "type_text"
            | "press_key"
            | "hotkey"
            | "scroll"
            | "drag"
            | "parallel_drag"
            | "parallel_mouse_drag"
            | "mouse_down"
            | "mouse_button_down"
            | "mouse_drag"
            | "mouse_up"
            | "mouse_button_up"
            | "move_cursor"
            | "set_value"
            | "select_tab"
            | "invoke_menu"
            | "launch_app"
            | "kill_app"
            | "set_window_frame"
            | "bring_to_front"
            | "verify_state"
            | "wait_ms"
    )
}

fn is_batch_action_alias(action: &str) -> bool {
    let trimmed = action.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("batch")
        || trimmed.eq_ignore_ascii_case("steps")
        || trimmed.eq_ignore_ascii_case("sequence")
        || trimmed.eq_ignore_ascii_case("run_steps")
}

fn canonicalize_action_name(act: &str) -> Option<&'static str> {
    match act.trim().to_ascii_lowercase().as_str() {
        "type" => Some("type_text"),
        "launch" => Some("launch_app"),
        "wait" | "sleep" => Some("wait_ms"),
        "press" => Some("press_key"),
        "kill" => Some("kill_app"),
        "tab" => Some("select_tab"),
        _ => None,
    }
}

fn normalize_common_fields(out: &mut serde_json::Map<String, Value>) {
    // Normalize window handle / window aliases
    if !out.contains_key("window_id") || out.get("window_id").is_some_and(Value::is_null) {
        if let Some(hwnd) = out.remove("hwnd").filter(|v| !v.is_null()) {
            out.insert("window_id".into(), hwnd);
        }
    } else {
        out.remove("hwnd");
    }

    if let Some(win_val) = out.remove("window").filter(|v| !v.is_null()) {
        if win_val.is_u64() || win_val.is_i64() {
            if !out.contains_key("window_id") || out.get("window_id").is_some_and(Value::is_null) {
                out.insert("window_id".into(), win_val);
            }
        } else if let Some(s) = win_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            if !out.contains_key("window_title")
                || out.get("window_title").is_some_and(Value::is_null)
            {
                out.insert("window_title".into(), Value::String(s.to_string()));
            }
        }
    }

    // Normalize element_token aliases: element / element_id / ref / target
    let has_token = out
        .get("element_token")
        .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()));
    let mut promoted_token: Option<Value> = None;
    for alias in ["element_id", "element", "ref", "target"] {
        if let Some(val) = out.remove(alias) {
            if !has_token && promoted_token.is_none() && !val.is_null() {
                if let Some(s) = val.as_str() {
                    if !s.trim().is_empty() {
                        promoted_token = Some(Value::String(s.trim().to_string()));
                    }
                } else {
                    promoted_token = Some(val);
                }
            }
        }
    }
    if let Some(tok) = promoted_token {
        out.insert("element_token".into(), tok);
    }

    // Action-specific text/value and key/keys normalization
    let act = out
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if act == "set_value" {
        if (!out.contains_key("value") || out.get("value").is_some_and(Value::is_null))
            && out.get("text").is_some_and(|v| !v.is_null())
        {
            if let Some(t) = out.remove("text") {
                out.insert("value".into(), t);
            }
        }
    } else if act == "type_text"
        && (!out.contains_key("text") || out.get("text").is_some_and(Value::is_null))
        && out.get("value").is_some_and(|v| !v.is_null())
    {
        if let Some(v) = out.remove("value") {
            out.insert("text".into(), v);
        }
    }

    if act == "press_key" {
        if !out.contains_key("key") || out.get("key").is_some_and(Value::is_null) {
            if let Some(keys_val) = out.get("keys").cloned() {
                if let Some(s) = keys_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    out.remove("keys");
                    out.insert("key".into(), Value::String(s.to_string()));
                } else if let Some(arr) = keys_val.as_array() {
                    if arr.len() == 1 {
                        if let Some(s) = arr[0].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            out.remove("keys");
                            out.insert("key".into(), Value::String(s.to_string()));
                        }
                    }
                }
            }
        }
    } else if act == "hotkey" {
        if !out.contains_key("keys") || out.get("keys").is_some_and(Value::is_null) {
            if let Some(key_val) = out.remove("key") {
                if key_val.is_array() {
                    out.insert("keys".into(), key_val);
                } else if let Some(s) = key_val.as_str() {
                    let parts: Vec<Value> = s
                        .split('+')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(|p| Value::String(p.to_string()))
                        .collect();
                    if !parts.is_empty() {
                        out.insert("keys".into(), Value::Array(parts));
                    }
                }
            }
        } else if let Some(s) = out.get("keys").and_then(|v| v.as_str()).map(str::to_string) {
            let parts: Vec<Value> = s
                .split('+')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(|p| Value::String(p.to_string()))
                .collect();
            if !parts.is_empty() {
                out.insert("keys".into(), Value::Array(parts));
            }
        }
    }
}

/// Normalize common LLM step shapes into the canonical `desktop_act` / `cua-driver` format:
/// - promotes `op`, `type`, or `cmd` to `action` when `action` is omitted/empty
/// - flattens nested `args` or `params` object fields into the step (without overwriting explicit keys)
/// - canonicalizes common action aliases (`type` -> `type_text`, `launch` -> `launch_app`, `wait` -> `wait_ms`, `press` -> `press_key`)
/// - normalizes `element`/`element_id`/`ref`/`target` -> `element_token`, `hwnd`/`window` -> `window_id`/`window_title`, `text`/`value`, and `key`/`keys`
pub(super) fn normalize_step(step: &Value) -> Value {
    let Some(orig) = step.as_object() else {
        return step.clone();
    };
    let mut out = orig.clone();
    let missing_action = match out.get("action") {
        None => true,
        Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(_) => false,
    };
    if missing_action {
        for alias in ["op", "type", "cmd"] {
            if let Some(v) = out.remove(alias).filter(|v| !v.is_null()) {
                out.insert("action".into(), v);
                break;
            }
        }
    } else {
        // Clean up redundant alias keys if explicit action is already present
        for alias in ["op", "cmd"] {
            out.remove(alias);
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
    // Check again in case action was inside nested args/params under op/type/cmd
    let still_missing_action = match out.get("action") {
        None => true,
        Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(_) => false,
    };
    if still_missing_action {
        for alias in ["op", "type", "cmd"] {
            if let Some(v) = out.remove(alias).filter(|v| !v.is_null()) {
                out.insert("action".into(), v);
                break;
            }
        }
    }
    if let Some(act) = out.get("action").and_then(|v| v.as_str()) {
        let trimmed = act.trim();
        if let Some(c) = canonicalize_action_name(trimmed) {
            out.insert("action".into(), Value::String(c.to_string()));
        } else if trimmed != act {
            out.insert("action".into(), Value::String(trimmed.to_string()));
        }
    }
    normalize_common_fields(&mut out);
    Value::Object(out)
}

fn inherit_top_level_into_step(
    step_obj: &mut serde_json::Map<String, Value>,
    top_context: &serde_json::Map<String, Value>,
) {
    for k in [
        "pid",
        "window_id",
        "window_title",
        "app",
        "delivery_mode",
        "session",
    ] {
        let needs_val = !step_obj.contains_key(k) || step_obj.get(k).is_some_and(Value::is_null);
        if needs_val {
            if let Some(v) = top_context.get(k).filter(|v| !v.is_null()) {
                step_obj.insert(k.into(), v.clone());
            }
        }
    }
}

fn extract_top_level_context(args: &Value) -> serde_json::Map<String, Value> {
    let mut ctx = serde_json::Map::new();
    let Some(obj) = args.as_object() else {
        return ctx;
    };
    for k in [
        "pid",
        "window_id",
        "hwnd",
        "window",
        "window_title",
        "app",
        "delivery_mode",
        "session",
    ] {
        if let Some(v) = obj.get(k).filter(|v| !v.is_null()) {
            ctx.insert(k.into(), v.clone());
        }
    }
    normalize_common_fields(&mut ctx);
    ctx
}

/// Normalizes and validates every step in a `steps` batch, inheriting top-level targeting fields
/// (`pid`, `window_id`, `hwnd`, `window`, `window_title`, `app`, `delivery_mode`, `session`) and
/// returning a precise error naming `steps[i]`, the offending value, and the supported action list.
pub(super) fn normalize_and_validate_steps(args: &Value, raw_steps: &[Value]) -> Result<Vec<Value>> {
    let top_ctx = extract_top_level_context(args);
    let mut out = Vec::with_capacity(raw_steps.len());

    for (idx, raw) in raw_steps.iter().enumerate() {
        if !raw.is_object() {
            return Err(anyhow!(
                "steps[{idx}] must be an object, got {raw}; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
            ));
        }
        let mut norm = normalize_step(raw);
        let Some(step_obj) = norm.as_object_mut() else {
            return Err(anyhow!(
                "steps[{idx}] must be an object, got {raw}; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
            ));
        };
        inherit_top_level_into_step(step_obj, &top_ctx);

        match step_obj.get("action") {
            None => {
                return Err(anyhow!(
                    "steps[{idx}] is missing 'action' (got {raw}); supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
                ));
            }
            Some(Value::Null) => {
                return Err(anyhow!(
                    "steps[{idx}] has invalid action null; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
                ));
            }
            Some(Value::String(s)) if s.trim().is_empty() => {
                return Err(anyhow!(
                    "steps[{idx}] has empty 'action' (''); supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
                ));
            }
            Some(Value::String(act)) => {
                if !is_supported_step_action(act) {
                    return Err(anyhow!(
                        "steps[{idx}] has invalid action '{act}'; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
                    ));
                }
            }
            Some(other) => {
                return Err(anyhow!(
                    "steps[{idx}] has invalid action {other}; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
                ));
            }
        }
        out.push(norm);
    }

    Ok(out)
}

pub(super) fn clamp_step_wait_ms(step: &Value, waited_total_ms: u64) -> u64 {
    let remaining = MAX_TOTAL_STEPS_WAIT_MS.saturating_sub(waited_total_ms);
    step.get("ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(250)
        .min(MAX_SINGLE_WAIT_MS)
        .min(remaining)
}

/// Detects when `set_value` returned an unverified success such as `"Sent, effect not verified"`.
pub(super) fn is_unverified_set_value_response(res: &Value) -> bool {
    if is_mcp_tool_error(res) {
        return false;
    }
    if res.get("verified").and_then(|v| v.as_bool()) == Some(false) {
        return true;
    }
    let text = extract_mcp_error_text(res);
    let lower = text.to_ascii_lowercase();
    lower.contains("sent, effect not verified")
        || lower.contains("effect not verified")
        || lower.contains("not verified")
}

fn find_value_in_json_node(node: &Value, element_token: &str) -> Option<String> {
    if let Some(obj) = node.as_object() {
        let matches_token = ["element_token", "token", "id", "ref", "element_id"]
            .iter()
            .any(|k| {
                obj.get(*k)
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s == element_token)
            });
        if matches_token {
            for vk in ["value", "text", "current_value"] {
                if let Some(v) = obj.get(vk).and_then(|v| v.as_str()) {
                    return Some(v.to_string());
                }
            }
        }
        for child_key in ["children", "elements", "nodes", "items"] {
            if let Some(arr) = obj.get(child_key).and_then(|v| v.as_array()) {
                for child in arr {
                    if let Some(found) = find_value_in_json_node(child, element_token) {
                        return Some(found);
                    }
                }
            }
        }
    } else if let Some(arr) = node.as_array() {
        for item in arr {
            if let Some(found) = find_value_in_json_node(item, element_token) {
                return Some(found);
            }
        }
    }
    None
}

fn extract_attr_value_from_line(line: &str) -> Option<String> {
    for prefix in ["value=\"", "val=\"", "text=\"", "value='", "val='"] {
        if let Some(idx) = line.find(prefix) {
            let quote = prefix.chars().last().unwrap_or('"');
            let rest = &line[idx + prefix.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_string());
            }
        }
    }
    for prefix in ["value=", "val="] {
        if let Some(idx) = line.find(prefix) {
            let rest = &line[idx + prefix.len()..];
            let end = rest
                .find(|c: char| c.is_whitespace() || c == ']' || c == ')' || c == ',')
                .unwrap_or(rest.len());
            if end > 0 {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

/// Extracts an element's current value from a `get_window_state` response (JSON or text/Markdown tree).
pub(super) fn extract_observed_element_value(
    state_res: &Value,
    element_token: Option<&str>,
    expected_value: &str,
) -> Option<String> {
    if is_mcp_tool_error(state_res) {
        return None;
    }
    let token = element_token.map(str::trim).filter(|s| !s.is_empty())?;
    let text = extract_mcp_error_text(state_res);

    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
        if let Some(found) = find_value_in_json_node(&parsed, token) {
            return Some(found);
        }
    }
    if let Some(structured) = state_res.get("structuredContent") {
        if let Some(found) = find_value_in_json_node(structured, token) {
            return Some(found);
        }
    }

    for line in text.lines() {
        if line.contains(token) {
            if let Some(val) = extract_attr_value_from_line(line) {
                return Some(val);
            }
            if !expected_value.is_empty() && line.contains(expected_value) {
                return Some(expected_value.to_string());
            }
        }
    }
    None
}

/// Enriches an unverified `set_value` response with `verified` and `observed_value` (or a clear note).
pub(super) fn enrich_set_value_response(
    mut original_res: Value,
    expected_value: &str,
    observed: Option<String>,
    readback_error: Option<&str>,
) -> Value {
    let (verified, payload_fields) = match observed {
        Some(obs) if obs == expected_value => (
            true,
            json!({
                "ok": true,
                "verified": true,
                "observed_value": obs,
                "expected_value": expected_value
            }),
        ),
        Some(obs) => (
            false,
            json!({
                "ok": true,
                "verified": false,
                "observed_value": obs,
                "expected_value": expected_value,
                "verification_note": "read-back value did not match expected value"
            }),
        ),
        None => {
            let reason = readback_error.unwrap_or("element value could not be read back from UIA tree");
            (
                false,
                json!({
                    "ok": true,
                    "verified": false,
                    "expected_value": expected_value,
                    "verification_note": format!("read-back unavailable: {reason}")
                }),
            )
        }
    };

    if let Some(content) = original_res.get_mut("content").and_then(|c| c.as_array_mut()) {
        for block in content.iter_mut() {
            if block.get("type").and_then(|t| t.as_str()) == Some("text") {
                let raw_text = block
                    .get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                let mut merged = serde_json::from_str::<Value>(&raw_text)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_else(|| {
                        let mut m = serde_json::Map::new();
                        if !raw_text.is_empty() {
                            m.insert("driver_message".into(), Value::String(raw_text));
                        }
                        m
                    });
                if let Some(pf) = payload_fields.as_object() {
                    for (k, v) in pf {
                        merged.insert(k.clone(), v.clone());
                    }
                }
                block["text"] = Value::String(Value::Object(merged).to_string());
                if let Some(obj) = original_res.as_object_mut() {
                    obj.remove("structuredContent");
                    obj.insert("verified".into(), json!(verified));
                    if let Some(obs) = payload_fields.get("observed_value") {
                        obj.insert("observed_value".into(), obs.clone());
                    }
                }
                return original_res;
            }
        }
    }

    if let Some(obj) = original_res.as_object_mut() {
        if let Some(pf) = payload_fields.as_object() {
            for (k, v) in pf {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    original_res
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

    async fn verify_set_value_readback(&self, params: &Value, original_res: Value) -> Value {
        if !is_unverified_set_value_response(&original_res) {
            return original_res;
        }
        let Some(expected_value) = params.get("value").and_then(|v| v.as_str()) else {
            return original_res;
        };
        let element_token = params
            .get("element_token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_target = params.get("pid").is_some_and(|v| !v.is_null())
            || params.get("window_id").is_some_and(|v| !v.is_null());

        if !has_target || element_token.is_none() {
            return enrich_set_value_response(
                original_res,
                expected_value,
                None,
                Some("pid/window_id or element_token missing for read-back"),
            );
        }

        let mut ws_params = serde_json::Map::new();
        for k in ["pid", "window_id", "session"] {
            if let Some(v) = params.get(k).filter(|v| !v.is_null()) {
                ws_params.insert(k.into(), v.clone());
            }
        }
        ws_params.insert("include_screenshot".into(), json!(false));
        ws_params.insert("include_accessibility_tree".into(), json!(true));
        ws_params.insert("timeout_ms".into(), json!(SET_VALUE_DRIVER_TIMEOUT_MS));

        let readback = tokio::time::timeout(
            std::time::Duration::from_millis(SET_VALUE_READBACK_TIMEOUT_MS),
            self.call_tool("get_window_state", Value::Object(ws_params)),
        )
        .await;

        match readback {
            Ok(Ok(state_res)) => {
                let observed =
                    extract_observed_element_value(&state_res, element_token, expected_value);
                enrich_set_value_response(original_res, expected_value, observed, None)
            }
            Ok(Err(err)) => enrich_set_value_response(
                original_res,
                expected_value,
                None,
                Some(&format!("get_window_state error: {err}")),
            ),
            Err(_) => enrich_set_value_response(
                original_res,
                expected_value,
                None,
                Some("read-back timed out (<1s budget)"),
            ),
        }
    }

    async fn call_tool_with_dialog_fallback(
        &self,
        tool_name: &str,
        params: serde_json::Map<String, Value>,
    ) -> Result<Value> {
        let p_val = Value::Object(params.clone());

        #[cfg(windows)]
        if matches!(tool_name, "click" | "press_key") && is_explicit_win32_dialog_target(&p_val) {
            if let Some(dlg_req) = extract_win_dialog_request(tool_name, &p_val) {
                if let Ok(dlg_res) = act_win_dialog_windows(&dlg_req).await {
                    if dlg_res.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                        return Ok(dlg_res);
                    }
                }
            }
        }

        let res = self.call_tool(tool_name, Value::Object(params)).await;

        #[cfg(windows)]
        if matches!(tool_name, "click" | "press_key") {
            let err_text = match &res {
                Err(e) => Some(e.to_string()),
                Ok(v) if is_mcp_tool_error(v) => Some(extract_mcp_error_text(v)),
                Ok(_) => None,
            };
            if let Some(err_msg) = err_text {
                if should_try_win_dialog_fallback(tool_name, &p_val, &err_msg) {
                    if let Some(dlg_req) = extract_win_dialog_request(tool_name, &p_val) {
                        if let Ok(dlg_res) = act_win_dialog_windows(&dlg_req).await {
                            if dlg_res.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                                return Ok(dlg_res);
                            }
                        }
                    }
                }
            }
        }

        #[cfg(not(windows))]
        let _ = (
            &p_val,
            is_explicit_win32_dialog_target,
            should_try_win_dialog_fallback,
            extract_win_dialog_request,
            act_win_dialog_windows,
        );

        res
    }

    /// Tool: desktop_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if let Some(steps_val) = args.get("steps").filter(|v| !v.is_null()) {
            let raw_steps = steps_val.as_array().ok_or_else(|| {
                anyhow!(
                    "'steps' must be an array of step objects; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
                )
            })?;
            if let Some(top_act) = args.get("action").and_then(|v| v.as_str()) {
                if !is_batch_action_alias(top_act) {
                    return Err(anyhow!(
                        "invalid top-level action '{top_act}' when 'steps' array is provided; omit 'action' or set it to 'batch'/'steps'/'sequence'"
                    ));
                }
            }
            let steps = normalize_and_validate_steps(args, raw_steps)?;
            if steps.is_empty() {
                return Ok(json!({"ok": true, "steps_executed": 0}));
            }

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

            let top_ctx = extract_top_level_context(args);
            let build_clean_run_steps_base = || {
                let mut base = args.as_object().cloned().unwrap_or_default();
                base.remove("confirm_destructive");
                base.remove("action");
                base.remove("window");
                base.remove("hwnd");
                if !base.contains_key("window_id") {
                    if let Some(wid) = top_ctx.get("window_id") {
                        base.insert("window_id".into(), wid.clone());
                    }
                }
                base
            };

            let has_native_step = steps.iter().any(|s| {
                matches!(
                    s.get("action").and_then(|v| v.as_str()),
                    Some("wait_ms" | "select_tab")
                )
            });
            if !has_native_step {
                let mut forward_obj = build_clean_run_steps_base();
                let cleaned_steps: Vec<Value> = steps
                    .into_iter()
                    .map(|mut s| {
                        if let Some(sobj) = s.as_object_mut() {
                            sobj.remove("confirm_destructive");
                        }
                        s
                    })
                    .collect();
                forward_obj.insert("steps".into(), Value::Array(cleaned_steps));
                return self
                    .call_tool("run_steps", Value::Object(forward_obj))
                    .await;
            }
            // Split around native wait_ms / select_tab steps so multi-step GUI workflows stay 1 call.
            let mut base_args = build_clean_run_steps_base();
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

        let normalized = normalize_step(args);
        let action = normalized
            .get("action")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "provide 'action' or 'steps' array; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
                )
            })?;
        if action == "wait_ms" || action == "wait" {
            let ms = normalized
                .get("ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(250)
                .min(MAX_SINGLE_WAIT_MS);
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            return Ok(json!({"action": "wait_ms", "ms": ms, "ok": true}));
        }
        if action == "select_tab" {
            return self.execute_select_tab(&normalized).await;
        }
        let mut p = normalized.as_object().cloned().unwrap_or_default();
        p.remove("action");
        p.remove("confirm_destructive");
        if action == "kill_app" {
            if let Some(reason) = check_kill_app_guard(&normalized, confirm).await {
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
        if tool_name == "set_value" {
            let p_snapshot = Value::Object(p.clone());
            let res = self.call_tool(tool_name, Value::Object(p)).await?;
            return Ok(self.verify_set_value_readback(&p_snapshot, res).await);
        }
        self.call_tool_with_dialog_fallback(tool_name, p).await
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
