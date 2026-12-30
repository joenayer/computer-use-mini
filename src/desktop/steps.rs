use super::window_select::{extract_mcp_error_text, is_mcp_tool_error};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

pub(super) const MAX_SINGLE_WAIT_MS: u64 = 15_000;
pub(super) const MAX_TOTAL_STEPS_WAIT_MS: u64 = 30_000;
pub(super) const SET_VALUE_READBACK_TIMEOUT_MS: u64 = 900;
pub(super) const SET_VALUE_DRIVER_TIMEOUT_MS: u64 = 800;

pub(super) const SUPPORTED_DESKTOP_ACTIONS: &str = "click, double_click, right_click, type_text, press_key, hotkey, scroll, drag, parallel_drag, mouse_down, mouse_drag, mouse_up, move_cursor, set_value, select_tab, invoke_menu, launch_app, kill_app, set_window_frame, bring_to_front, verify_state, wait_ms, resume";

pub(super) fn is_supported_step_action(action: &str) -> bool {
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

pub(super) fn is_batch_action_alias(action: &str) -> bool {
    let trimmed = action.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("batch")
        || trimmed.eq_ignore_ascii_case("steps")
        || trimmed.eq_ignore_ascii_case("sequence")
        || trimmed.eq_ignore_ascii_case("run_steps")
}

pub(super) fn canonicalize_action_name(act: &str) -> Option<&'static str> {
    match act.trim().to_ascii_lowercase().as_str() {
        "type" => Some("type_text"),
        "launch" => Some("launch_app"),
        "wait" | "sleep" => Some("wait_ms"),
        "press" => Some("press_key"),
        "kill" => Some("kill_app"),
        "tab" => Some("select_tab"),
        "dblclick" | "doubleclick" => Some("double_click"),
        "rightclick" | "context_click" => Some("right_click"),
        "focus" | "activate" | "focus_window" => Some("bring_to_front"),
        "shortcut" => Some("hotkey"),
        _ => None,
    }
}

pub(super) fn unsupported_action_hint(action: &str) -> Option<&'static str> {
    match action.trim().to_ascii_lowercase().as_str() {
        "screenshot" | "observe" | "snapshot" | "capture" | "inspect" | "list_windows"
        | "windows" | "apps" | "list_apps" | "read_screen" => Some(
            "hint: use desktop_observe (mode='hybrid'|'window'|'desktop'|'windows'|'apps') to inspect or screenshot the desktop",
        ),
        "copy" | "paste" | "clipboard" | "read_clipboard" | "write_clipboard" => Some(
            "hint: use desktop_clipboard (action='read'|'write') or hotkey ['ctrl', 'c']/['ctrl', 'v']",
        ),
        "run_script" | "script" | "record" | "start_recording" | "stop_recording" => Some(
            "hint: use desktop_advanced for run_script, recording, or session operations",
        ),
        _ => None,
    }
}

fn normalize_key_alias(key: &str) -> String {
    let trimmed = key.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "control" => "ctrl".to_string(),
        "esc" => "Escape".to_string(),
        "return" => "Enter".to_string(),
        "del" => "Delete".to_string(),
        "spacebar" => "Space".to_string(),
        "cmd" | "command" | "meta" | "win" | "windows" => "super".to_string(),
        "opt" | "option" => "alt".to_string(),
        _ => trimmed.to_string(),
    }
}

pub(super) fn normalize_common_fields(out: &mut serde_json::Map<String, Value>) {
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
                    out.insert("key".into(), Value::String(normalize_key_alias(s)));
                } else if let Some(arr) = keys_val.as_array() {
                    if arr.len() == 1 {
                        if let Some(s) = arr[0].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            out.remove("keys");
                            out.insert("key".into(), Value::String(normalize_key_alias(s)));
                        }
                    }
                }
            }
        } else if let Some(s) = out.get("key").and_then(|v| v.as_str()).map(str::to_string) {
            let norm = normalize_key_alias(&s);
            if norm != s {
                out.insert("key".into(), Value::String(norm));
            }
        }
    } else if act == "hotkey" {
        if !out.contains_key("keys") || out.get("keys").is_some_and(Value::is_null) {
            if let Some(key_val) = out.remove("key") {
                if let Some(arr) = key_val.as_array() {
                    let norm: Vec<Value> = arr
                        .iter()
                        .map(|v| {
                            v.as_str()
                                .map(|s| Value::String(normalize_key_alias(s)))
                                .unwrap_or_else(|| v.clone())
                        })
                        .collect();
                    out.insert("keys".into(), Value::Array(norm));
                } else if let Some(s) = key_val.as_str() {
                    let parts: Vec<Value> = s
                        .split('+')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(|p| Value::String(normalize_key_alias(p)))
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
                .map(|p| Value::String(normalize_key_alias(p)))
                .collect();
            if !parts.is_empty() {
                out.insert("keys".into(), Value::Array(parts));
            }
        } else if let Some(arr) = out.get("keys").and_then(|v| v.as_array()).cloned() {
            let norm: Vec<Value> = arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(|s| Value::String(normalize_key_alias(s)))
                        .unwrap_or_else(|| v.clone())
                })
                .collect();
            out.insert("keys".into(), Value::Array(norm));
        }
    }
}

/// Normalize common LLM step shapes into the canonical `desktop_act` / `cua-driver` format:
/// - promotes `op`, `type`, or `cmd` to `action` when `action` is omitted/empty
/// - flattens nested `args` or `params` object fields into the step (without overwriting explicit keys)
/// - canonicalizes common action aliases (`type` -> `type_text`, `launch` -> `launch_app`, `wait` -> `wait_ms`, `press` -> `press_key`)
/// - normalizes `element`/`element_id`/`ref`/`target` -> `element_token`, `hwnd`/`window` -> `window_id`/`window_title`, `text`/`value`, and `key`/`keys`
pub(crate) fn normalize_step(step: &Value) -> Value {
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
        let lower = trimmed.to_ascii_lowercase();
        if let Some(c) = canonicalize_action_name(&lower) {
            out.insert("action".into(), Value::String(c.to_string()));
        } else if is_supported_step_action(&lower) || lower == "resume" {
            if lower != act {
                out.insert("action".into(), Value::String(lower));
            }
        } else if trimmed != act {
            out.insert("action".into(), Value::String(trimmed.to_string()));
        }
    }
    // Strip top-level/per-step guard opt-in flag before forwarding to the desktop driver
    out.remove("allow_browser_desktop");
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

pub(super) fn extract_top_level_context(args: &Value) -> serde_json::Map<String, Value> {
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
pub(super) fn normalize_and_validate_steps(
    args: &Value,
    raw_steps: &[Value],
) -> Result<Vec<Value>> {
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
                    let hint = unsupported_action_hint(act)
                        .map(|h| format!(" ({h})"))
                        .unwrap_or_default();
                    return Err(anyhow!(
                        "steps[{idx}] has invalid action '{act}'{hint}; supported actions: {SUPPORTED_DESKTOP_ACTIONS}"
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
            let reason =
                readback_error.unwrap_or("element value could not be read back from UIA tree");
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

    if let Some(content) = original_res
        .get_mut("content")
        .and_then(|c| c.as_array_mut())
    {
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
