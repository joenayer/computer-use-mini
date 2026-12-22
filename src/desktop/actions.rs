#[cfg(windows)]
use super::win_dialog::{
    act_win_dialog_windows, extract_win_dialog_request, is_explicit_win32_dialog_target,
    should_try_win_dialog_fallback,
};
use super::win_tab::{parse_select_tab_request, select_tab_windows};
#[cfg(windows)]
use super::window_select::extract_mcp_error_text;
use super::window_select::is_mcp_tool_error;
use super::CuaClient;
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use super::steps::*;
use super::takeover::extract_target_cursor_coords;

fn pick_u64(w: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|k| {
        let v = w.get(*k)?;
        v.as_u64().or_else(|| v.as_str()?.trim().parse().ok())
    })
}

fn win_title(w: &Value) -> Option<&str> {
    ["title", "window_title", "name"]
        .iter()
        .find_map(|k| w.get(*k)?.as_str().map(str::trim).filter(|s| !s.is_empty()))
}

fn win_is_active(w: &Value) -> bool {
    w.as_object().is_some_and(|m| {
        m.iter().any(|(k, v)| {
            let k = k.to_ascii_lowercase().replace('_', "");
            let b = k.strip_prefix("is").unwrap_or(&k);
            let s = v.as_str().unwrap_or("").trim();
            (v.as_bool() == Some(true)
                && matches!(b, "active" | "focused" | "frontmost" | "foreground"))
                || (k == "state"
                    && (s.eq_ignore_ascii_case("active")
                        || s.eq_ignore_ascii_case("focused")
                        || s.eq_ignore_ascii_case("frontmost")))
        })
    })
}

fn summarize_available_windows(wins: &[Value]) -> Vec<Value> {
    wins.iter()
        .filter_map(|w| {
            let title = win_title(w);
            let pid = pick_u64(w, &["pid", "process_id", "processId"]);
            let wid = pick_u64(w, &["window_id", "windowId", "id", "hwnd"]);
            if title.is_none() && pid.is_none() && wid.is_none() {
                return None;
            }
            let mut obj = serde_json::Map::new();
            if let Some(t) = title {
                obj.insert("title".into(), json!(t));
            }
            if let Some(p) = pid {
                obj.insert("pid".into(), json!(p));
            }
            if let Some(id) = wid {
                obj.insert("window_id".into(), json!(id));
            }
            Some(Value::Object(obj))
        })
        .take(5)
        .collect()
}

fn mismatch(expected: &str, actual: Option<String>, available_windows: Vec<Value>) -> Value {
    json!({
        "ok": false,
        "window_mismatch": true,
        "expected_title": expected,
        "actual_title": actual,
        "available_windows": available_windows,
        "hint": "Target window title changed or lost focus; pick from available_windows or call desktop_observe(mode='windows') to re-verify"
    })
}

fn extract_windows(p: &Value) -> Option<Vec<Value>> {
    if let Some(a) = p.as_array() {
        return Some(a.clone());
    }
    for k in ["windows", "items", "data"] {
        if let Some(a) = p.get(k).and_then(Value::as_array) {
            return Some(a.clone());
        }
    }
    p.get("structuredContent")
        .and_then(extract_windows)
        .or_else(|| {
            p.get("content")?.as_array()?.iter().find_map(|b| {
                extract_windows(&serde_json::from_str::<Value>(b.get("text")?.as_str()?).ok()?)
            })
        })
}

pub(crate) fn verify_expected_window_title(
    expected_title: &str,
    windows_payload: &Value,
    target_pid: Option<u64>,
    target_window_id: Option<u64>,
) -> Result<(), Value> {
    let exp = expected_title.trim().to_lowercase();
    if exp.is_empty() {
        return Ok(());
    }
    if is_mcp_tool_error(windows_payload) {
        return Err(mismatch(expected_title, None, Vec::new()));
    }
    let Some(mut wins) = extract_windows(windows_payload) else {
        let mut txt = windows_payload.as_str().unwrap_or("").to_string();
        if txt.is_empty() {
            if let Some(a) = windows_payload.get("content").and_then(Value::as_array) {
                for b in a {
                    if let Some(s) = b.get("text").and_then(Value::as_str) {
                        txt.push_str(s);
                        txt.push('\n');
                    }
                }
            }
        }
        let mut lines: Vec<&str> = txt
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if lines.is_empty() {
            return Err(mismatch(expected_title, None, Vec::new()));
        }
        let available: Vec<Value> = lines
            .iter()
            .take(5)
            .map(|l| Value::String((*l).to_string()))
            .collect();
        let is_act = |l: &&str| {
            let lc = l.to_ascii_lowercase();
            lc.contains("active") || lc.contains("frontmost") || lc.contains("focused")
        };
        if let Some(id) = target_window_id.or(target_pid) {
            lines.retain(|l| l.contains(&id.to_string()));
        } else if lines.iter().any(is_act) {
            lines.retain(is_act);
        } else {
            lines.truncate(1);
        }
        if lines.iter().any(|l| l.to_lowercase().contains(&exp)) {
            return Ok(());
        }
        return Err(mismatch(
            expected_title,
            lines.first().map(|s| (*s).to_string()),
            available,
        ));
    };
    let available = summarize_available_windows(&wins);
    let wid_of = |w: &Value| pick_u64(w, &["window_id", "windowId", "id", "hwnd"]);
    let pid_of = |w: &Value| pick_u64(w, &["pid", "process_id", "processId"]);
    if let Some(wid) = target_window_id {
        wins.retain(|w| wid_of(w) == Some(wid));
        if let Some(pid) = target_pid {
            if wins.iter().any(|w| pid_of(w) == Some(pid)) {
                wins.retain(|w| pid_of(w) == Some(pid));
            }
        }
    } else if let Some(pid) = target_pid {
        wins.retain(|w| pid_of(w) == Some(pid));
    } else if let Some(pos) = wins.iter().position(win_is_active) {
        wins = vec![wins.swap_remove(pos)];
    } else {
        wins.truncate(1);
    }
    if wins
        .iter()
        .filter_map(win_title)
        .any(|t| t.to_lowercase().contains(&exp))
    {
        return Ok(());
    }
    let act = wins
        .iter()
        .find(|w| win_is_active(w))
        .or_else(|| wins.first());
    Err(mismatch(
        expected_title,
        act.and_then(win_title).map(str::to_string),
        available,
    ))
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

fn clean_step_for_driver(step: &mut Value) {
    if let Some(sobj) = step.as_object_mut() {
        sobj.remove("confirm_destructive");
        sobj.remove("expected_frame_id");
    }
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
                click_args.remove("expected_frame_id");
                click_args.remove("expected_title");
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

    #[cfg(windows)]
    async fn try_win_dialog(tool_name: &str, p_val: &Value) -> Option<Value> {
        let dlg_req = extract_win_dialog_request(tool_name, p_val)?;
        let dlg_res = act_win_dialog_windows(&dlg_req).await.ok()?;
        (dlg_res.get("ok").and_then(|v| v.as_bool()) == Some(true)).then_some(dlg_res)
    }

    async fn call_tool_with_dialog_fallback(
        &self,
        tool_name: &str,
        params: serde_json::Map<String, Value>,
    ) -> Result<Value> {
        #[cfg(windows)]
        let p_val = Value::Object(params.clone());

        #[cfg(windows)]
        if matches!(tool_name, "click" | "press_key") && is_explicit_win32_dialog_target(&p_val) {
            if let Some(dlg_res) = Self::try_win_dialog(tool_name, &p_val).await {
                return Ok(dlg_res);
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
            if err_text
                .as_deref()
                .is_some_and(|msg| should_try_win_dialog_fallback(tool_name, &p_val, msg))
            {
                if let Some(dlg_res) = Self::try_win_dialog(tool_name, &p_val).await {
                    return Ok(dlg_res);
                }
            }
        }

        res
    }

    async fn check_expected_title(&self, args: &Value) -> Option<Value> {
        let expected = args.get("expected_title")?.as_str()?.trim();
        if expected.is_empty() {
            return None;
        }
        let pid = pick_u64(args, &["pid"]);
        let wid = pick_u64(args, &["window_id", "hwnd", "window"]);
        let mut obs = serde_json::Map::from_iter([("mode".into(), json!("windows"))]);
        if let Some(s) = args.get("session").filter(|v| !v.is_null()) {
            obs.insert("session".into(), s.clone());
        }
        let obs_val = Value::Object(obs);
        let observe_err_payload = |e: anyhow::Error| {
            let mut m = mismatch(expected, None, Vec::new());
            if let Some(obj) = m.as_object_mut() {
                obj.insert("observe_error".into(), json!(e.to_string()));
                obj.insert(
                    "hint".into(),
                    json!(format!(
                        "Could not verify expected_title '{expected}' because desktop_observe failed ({e})."
                    )),
                );
            }
            m
        };
        let first = match self.observe(&obs_val).await {
            Ok(p) => verify_expected_window_title(expected, &p, pid, wid).err(),
            Err(e) => Some(observe_err_payload(e)),
        };
        let first_err = first?;
        if first_err.get("actual_title").is_some_and(|v| !v.is_null()) {
            return Some(first_err);
        }
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        match self.observe(&obs_val).await {
            Ok(p) => verify_expected_window_title(expected, &p, pid, wid).err(),
            Err(e) => Some(observe_err_payload(e)),
        }
    }

    /// Tool: desktop_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let single_action_hint = args
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_non_empty_steps = args
            .get("steps")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if !has_non_empty_steps
            && single_action_hint.is_some_and(|a| a.eq_ignore_ascii_case("resume"))
        {
            return Ok(self.takeover.resume());
        }
        if let Some(paused) = self
            .check_foreground_takeover(args, single_action_hint)
            .await
        {
            return Ok(paused);
        }
        if let Some(stale) = self.check_expected_frame(args).await {
            return Ok(stale);
        }
        if let Some(mismatch) = self.check_expected_title(args).await {
            return Ok(mismatch);
        }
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
                base.remove("expected_title");
                base.remove("expected_frame_id");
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
                for step in &steps {
                    if let Some(stale) = self.check_expected_frame(step).await {
                        return Ok(stale);
                    }
                }
                let base = build_clean_run_steps_base();
                return self.run_steps_chunk(base, steps, None).await;
            }
            // Split around native wait_ms / select_tab steps so multi-step GUI workflows stay 1 call.
            let mut base_args = build_clean_run_steps_base();
            base_args.remove("steps");
            let final_observe = base_args.remove("observe");
            let mut chunk: Vec<Value> = Vec::new();
            let mut last_res = json!({"ok": true, "steps_executed": 0});
            let mut ran_chunk = false;
            let mut waited_total_ms = 0u64;
            let mut need_recheck = false;
            for step in &steps {
                let step_act = step.get("action").and_then(|v| v.as_str());
                if matches!(step_act, Some("wait_ms" | "select_tab")) {
                    if !chunk.is_empty() {
                        if need_recheck {
                            if let Some(paused) = self.check_foreground_takeover(args, None).await {
                                return Ok(paused);
                            }
                            if let Some(stale) = self.check_expected_frame(args).await {
                                return Ok(stale);
                            }
                            need_recheck = false;
                        }
                        last_res = self
                            .run_steps_chunk(base_args.clone(), std::mem::take(&mut chunk), None)
                            .await?;
                        ran_chunk = true;
                        if last_res.get("paused_by_user").and_then(Value::as_bool) == Some(true)
                            || last_res.get("stale_frame").and_then(Value::as_bool) == Some(true)
                            || is_mcp_tool_error(&last_res)
                        {
                            return Ok(last_res);
                        }
                    }
                    if step_act == Some("wait_ms") {
                        let ms = clamp_step_wait_ms(step, waited_total_ms);
                        if ms > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                            waited_total_ms = waited_total_ms.saturating_add(ms);
                            need_recheck = true;
                        }
                    } else {
                        if need_recheck {
                            if let Some(paused) = self.check_foreground_takeover(args, None).await {
                                return Ok(paused);
                            }
                            if let Some(stale) = self.check_expected_frame(args).await {
                                return Ok(stale);
                            }
                        }
                        if let Some(stale) = self.check_expected_frame(step).await {
                            return Ok(stale);
                        }
                        let mut merged = step.as_object().cloned().unwrap_or_default();
                        merged.remove("expected_frame_id");
                        for k in ["pid", "window_id", "window_title", "app", "delivery_mode"] {
                            if !merged.contains_key(k) {
                                if let Some(v) = base_args.get(k).filter(|v| !v.is_null()) {
                                    merged.insert(k.into(), v.clone());
                                }
                            }
                        }
                        last_res = self.execute_select_tab(&Value::Object(merged)).await?;
                        ran_chunk = true;
                        need_recheck = true;
                        if last_res.get("ok").and_then(|v| v.as_bool()) == Some(false)
                            || is_mcp_tool_error(&last_res)
                        {
                            return Ok(last_res);
                        }
                    }
                } else {
                    if let Some(stale) = self.check_expected_frame(step).await {
                        return Ok(stale);
                    }
                    chunk.push(step.clone());
                }
            }
            if !chunk.is_empty() {
                if need_recheck {
                    if let Some(paused) = self.check_foreground_takeover(args, None).await {
                        return Ok(paused);
                    }
                    if let Some(stale) = self.check_expected_frame(args).await {
                        return Ok(stale);
                    }
                }
                last_res = self
                    .run_steps_chunk(base_args, chunk, final_observe)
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
        p.remove("expected_title");
        p.remove("expected_frame_id");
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
                let hint = unsupported_action_hint(other)
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default();
                return Err(anyhow!(
                    "unknown desktop action '{other}'{hint}; supported: {SUPPORTED_DESKTOP_ACTIONS}"
                ));
            }
        };
        self.takeover.track_action_modifiers(tool_name, &normalized);
        let target_coords = extract_target_cursor_coords(&normalized);
        if tool_name == "set_value" {
            let p_snapshot = Value::Object(p.clone());
            let res = self.call_tool(tool_name, Value::Object(p)).await;
            self.takeover.clear_transient_modifiers();
            let res = self.handle_possible_driver_interrupt(res).await?;
            if res.get("paused_by_user").and_then(Value::as_bool) == Some(true) {
                return Ok(res);
            }
            if !is_mcp_tool_error(&res) {
                if let Some((x, y)) = target_coords {
                    self.takeover.record_agent_cursor(x, y);
                }
            }
            return Ok(self.verify_set_value_readback(&p_snapshot, res).await);
        }
        let res = self.call_tool_with_dialog_fallback(tool_name, p).await;
        if !matches!(tool_name, "mouse_button_down") {
            self.takeover.clear_transient_modifiers();
        }
        let res = self.handle_possible_driver_interrupt(res).await?;
        if res.get("paused_by_user").and_then(Value::as_bool) != Some(true)
            && !is_mcp_tool_error(&res)
        {
            if let Some((x, y)) = target_coords {
                self.takeover.record_agent_cursor(x, y);
            }
        }
        Ok(res)
    }

    async fn run_steps_chunk(
        &self,
        mut base_args: serde_json::Map<String, Value>,
        steps: Vec<Value>,
        final_observe: Option<Value>,
    ) -> Result<Value> {
        let mut last_coords: Option<(f64, f64)> = None;
        let mut cleaned_steps: Vec<Value> = Vec::with_capacity(steps.len());
        for mut step in steps {
            if let Some(act_name) = step.get("action").and_then(Value::as_str) {
                self.takeover.track_action_modifiers(act_name, &step);
            }
            if let Some(coords) = extract_target_cursor_coords(&step) {
                last_coords = Some(coords);
            }
            clean_step_for_driver(&mut step);
            cleaned_steps.push(step);
        }
        base_args.insert("steps".into(), Value::Array(cleaned_steps));
        if let Some(obs) = final_observe {
            base_args.insert("observe".into(), obs);
        }
        let res = self.call_tool("run_steps", Value::Object(base_args)).await;
        self.takeover.clear_transient_modifiers();
        let res = self.handle_possible_driver_interrupt(res).await?;
        if res.get("paused_by_user").and_then(Value::as_bool) != Some(true)
            && !is_mcp_tool_error(&res)
        {
            if let Some((x, y)) = last_coords {
                self.takeover.record_agent_cursor(x, y);
            }
        }
        Ok(res)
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
                if self.takeover.is_paused() {
                    return Ok(self.takeover.paused_payload(&[]));
                }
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
            "takeover_status",
            "resume_takeover",
            "trigger_takeover_stop",
        ];
        if !allowed.contains(&op) {
            return Err(anyhow!(
                "unsupported op '{op}'; supported: {}",
                allowed.join(", ")
            ));
        }
        if let Some(handled) = self.handle_takeover_advanced_op(op, &params).await {
            return handled;
        }
        let is_read_only_op = matches!(
            op,
            "parse_visual_regions"
                | "get_recording_state"
                | "get_session"
                | "list_sessions"
                | "get_config"
                | "get_guide"
                | "check_permissions"
                | "check_for_update"
                | "get_agent_cursor_state"
                | "get_screen_size"
                | "get_cursor_position"
                | "health_report"
                | "get_browser_state"
        );
        if !is_read_only_op && self.takeover.is_paused() {
            return Ok(self.takeover.paused_payload(&[]));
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
