#[path = "observe_parse.rs"]
mod parse;

use super::validate;
#[cfg(test)]
pub(super) use super::window_select::annotate_windows_result;
use super::window_select::{
    extract_mcp_error_text, filter_and_annotate_windows_result, format_auto_hybrid_header,
    has_non_null_field, is_mcp_tool_error, is_phantom_popup_only_response, prepend_hybrid_note,
    resolve_missing_hybrid_target, select_auto_hybrid_window, should_fallback_hybrid_to_desktop,
    AutoHybridWindow,
};
use super::CuaClient;
use anyhow::{anyhow, Result};
pub(super) use parse::{annotate_plain_text_windows, filter_apps_result, find_pid_for_window_id};
use serde_json::{json, Value};

pub(super) const MIN_OBSERVE_TIMEOUT_MS: u64 = 100;
pub(super) const MAX_OBSERVE_TIMEOUT_MS: u64 = 55_000;
pub(super) const VALID_OBSERVE_MODES: &str =
    "windows, apps, window, hybrid, desktop, zoom, screen, cursor, health";

pub(super) fn clamp_timeout_ms(val: &Value) -> Option<u64> {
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
    if let Some(f) = val.as_f64().filter(|f| f.is_finite()) {
        let clamped = if f <= MIN_OBSERVE_TIMEOUT_MS as f64 {
            MIN_OBSERVE_TIMEOUT_MS
        } else if f >= MAX_OBSERVE_TIMEOUT_MS as f64 {
            MAX_OBSERVE_TIMEOUT_MS
        } else {
            f.round() as u64
        };
        return Some(clamped);
    }
    None
}

impl CuaClient {
    async fn resolve_pid_for_window_id(
        &self,
        window_id: &Value,
        session: Option<&Value>,
    ) -> Option<u64> {
        let mut lw_params = serde_json::Map::new();
        if let Some(v) = session.filter(|v| !v.is_null()) {
            lw_params.insert("session".into(), v.clone());
        }
        let lw_res = self
            .call_tool("list_windows", Value::Object(lw_params))
            .await
            .ok()?;
        if is_mcp_tool_error(&lw_res) {
            return None;
        }
        find_pid_for_window_id(&lw_res, window_id)
    }

    /// Tool: desktop_observe
    pub async fn observe(&self, args: &Value) -> Result<Value> {
        let mode_owned = match args.get("mode") {
            None | Some(Value::Null) => "windows".to_string(),
            Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
            Some(other) => {
                return Err(anyhow!(
                    "invalid desktop_observe mode {other}; expected a string. Valid modes: {VALID_OBSERVE_MODES}."
                ));
            }
        };
        let mode = mode_owned.as_str();
        let res = self.observe_inner(mode, args).await?;
        Ok(self.record_and_tag_frame(mode, args, res))
    }

    async fn observe_inner(&self, mode: &str, args: &Value) -> Result<Value> {
        match mode {
            "apps" => {
                let filter = validate::opt_str(args, "filter", "desktop_observe")?;
                let limit =
                    validate::opt_u64(args, "limit", 50, "desktop_observe")?.min(10_000) as usize;
                let res = self.call_tool("list_apps", json!({})).await?;
                Ok(filter_apps_result(res, filter, limit))
            }
            "windows" => {
                let app = validate::opt_str(args, "app", "desktop_observe")?;
                let pid = validate::opt_u64_opt(args, "pid", "desktop_observe")?;
                let on_screen_only =
                    validate::opt_bool_opt(args, "on_screen_only", "desktop_observe")?;
                let session = validate::opt_str(args, "session", "desktop_observe")?;
                let filter_raw = validate::opt_str(args, "filter", "desktop_observe")?;
                let query_raw = validate::opt_str(args, "query", "desktop_observe")?;
                let limit = validate::opt_u64_opt(args, "limit", "desktop_observe")?
                    .map(|n| n.min(10_000) as usize);
                let mut p = serde_json::Map::new();
                if let Some(v) = app {
                    p.insert("app".into(), json!(v));
                }
                if let Some(v) = pid {
                    p.insert("pid".into(), json!(v));
                }
                if let Some(v) = on_screen_only {
                    p.insert("on_screen_only".into(), json!(v));
                }
                if let Some(v) = session {
                    p.insert("session".into(), json!(v));
                }
                let filter = filter_raw
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| query_raw.map(str::trim).filter(|s| !s.is_empty()));
                let res = self.call_tool("list_windows", Value::Object(p)).await?;
                Ok(filter_and_annotate_windows_result(res, filter, limit))
            }
            "window" => {
                if !has_non_null_field(args, "pid") && !has_non_null_field(args, "window_id") {
                    return Err(anyhow!(
                        "desktop_observe mode='window' requires 'pid' or 'window_id'. Hint: call desktop_observe(mode='windows') to list targets, or use mode='hybrid' to auto-target the active window. Valid modes: {VALID_OBSERVE_MODES}."
                    ));
                }
                validate::opt_u64_opt(args, "pid", "desktop_observe")?;
                validate::opt_window_id(args, "window_id", "desktop_observe")?;
                validate::opt_u64_opt(args, "max_elements", "desktop_observe")?;
                validate::opt_u64_opt(args, "max_depth", "desktop_observe")?;
                validate::opt_finite_number(args, "timeout_ms", "desktop_observe")?;
                for k in ["max_image_dimension", "max_dim", "max_width"] {
                    validate::opt_u64_opt(args, k, "desktop_observe")?;
                }
                validate::opt_bool_opt(args, "include_screenshot", "desktop_observe")?;
                validate::opt_bool_opt(args, "include_accessibility_tree", "desktop_observe")?;
                for k in ["query", "since", "tree_format", "session"] {
                    validate::opt_str(args, k, "desktop_observe")?;
                }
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
                if !has_non_null_field(args, "pid") {
                    if let Some(wid) = args.get("window_id").filter(|v| !v.is_null()) {
                        if let Some(pid) = self
                            .resolve_pid_for_window_id(wid, args.get("session"))
                            .await
                        {
                            p.insert("pid".into(), json!(pid));
                        }
                    }
                }
                self.call_tool("get_window_state", Value::Object(p)).await
            }
            "hybrid" => {
                validate::opt_u64_opt(args, "pid", "desktop_observe")?;
                validate::opt_window_id(args, "window_id", "desktop_observe")?;
                validate::opt_u64_opt(args, "max_elements", "desktop_observe")?;
                validate::opt_u64_opt(args, "max_depth", "desktop_observe")?;
                validate::opt_finite_number(args, "timeout_ms", "desktop_observe")?;
                for k in ["max_image_dimension", "max_dim", "max_width"] {
                    validate::opt_u64_opt(args, k, "desktop_observe")?;
                }
                for k in [
                    "query",
                    "since",
                    "tree_format",
                    "session",
                    "screenshot_out_file",
                ] {
                    validate::opt_str(args, k, "desktop_observe")?;
                }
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

                if !auto_resolve {
                    resolve_missing_hybrid_target(self, args, &mut p).await;
                }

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
                                    "hybrid auto-target failed ({reason}); desktop fallback failed ({desk_err}). Hint: call desktop_observe(mode='windows') or pass pid/window_id. Valid modes: {VALID_OBSERVE_MODES}."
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
                                    let prefix = if auto_resolve {
                                        "[hybrid auto-target]"
                                    } else {
                                        "[hybrid]"
                                    };
                                    prepend_hybrid_note(
                                        &mut desk_res,
                                        &format!(
                                            "{prefix} Fell back to full desktop screenshot (get_window_state error: {err_msg})."
                                        ),
                                    );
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
                                        "get_window_state failed ({win_err}); desktop fallback failed ({desk_err}). Hint: call desktop_observe(mode='windows') to verify pid/window_id. Valid modes: {VALID_OBSERVE_MODES}."
                                    )
                                })?;
                            let prefix = if auto_resolve {
                                "[hybrid auto-target]"
                            } else {
                                "[hybrid]"
                            };
                            prepend_hybrid_note(
                                &mut desk_res,
                                &format!(
                                    "{prefix} Fell back to full desktop screenshot (get_window_state failed: {win_err})."
                                ),
                            );
                            Ok(desk_res)
                        } else {
                            Err(anyhow!(
                                "desktop_observe mode='hybrid' failed ({win_err}). Hint: call desktop_observe(mode='windows') to verify pid/window_id or try mode='desktop'. Valid modes: {VALID_OBSERVE_MODES}."
                            ))
                        }
                    }
                }
            }
            "desktop" => {
                for k in ["screenshot_out_file", "session"] {
                    validate::opt_str(args, k, "desktop_observe")?;
                }
                for k in ["max_image_dimension", "max_dim", "max_width"] {
                    validate::opt_u64_opt(args, k, "desktop_observe")?;
                }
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
                validate::opt_u64_opt(args, "pid", "desktop_observe")?;
                validate::opt_window_id(args, "window_id", "desktop_observe")?;
                for k in ["x1", "y1", "x2", "y2"] {
                    validate::opt_finite_number(args, k, "desktop_observe")?;
                }
                validate::opt_str(args, "session", "desktop_observe")?;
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
                "unknown desktop_observe mode '{other}'; valid modes: {VALID_OBSERVE_MODES}. Hint: use mode='windows' to list open windows or mode='hybrid' for active-window state + screenshot."
            )),
        }
    }
}

fn effective_max_image_dimension_with_default(args: &Value, default_dim: u64) -> Option<u64> {
    match args
        .get("max_image_dimension")
        .filter(|v| !v.is_null())
        .or_else(|| args.get("max_dim").filter(|v| !v.is_null()))
        .or_else(|| args.get("max_width").filter(|v| !v.is_null()))
    {
        Some(v) => match v.as_u64() {
            Some(0) => None,
            Some(n) => Some(n),
            None => Some(default_dim),
        },
        None => Some(default_dim),
    }
}

pub(super) fn effective_max_image_dimension(args: &Value) -> Option<u64> {
    effective_max_image_dimension_with_default(args, 1440)
}

#[cfg(test)]
#[path = "observe_tests.rs"]
mod tests;
