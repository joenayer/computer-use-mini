use super::validate;
#[cfg(test)]
pub(super) use super::window_select::annotate_windows_result;
use super::window_select::{
    extract_mcp_error_text, extract_windows_array, filter_and_annotate_windows_result,
    format_auto_hybrid_header, has_non_null_field, is_mcp_tool_error,
    is_phantom_popup_only_response, is_window_active, prepend_hybrid_note,
    resolve_missing_hybrid_target, select_auto_hybrid_window, should_fallback_hybrid_to_desktop,
    window_app_name, AutoHybridWindow,
};
use super::CuaClient;
use anyhow::{anyhow, Result};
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

fn normalize_window_id(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn token_matches_after_prefix(line: &str, prefix: &str, target: &str) -> bool {
    let mut rest = line;
    while let Some(idx) = rest.find(prefix) {
        let after = &rest[idx + prefix.len()..];
        if let Some(tail) = after.strip_prefix(target) {
            let next_ok = tail
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
            if next_ok {
                return true;
            }
        }
        rest = after;
    }
    false
}

pub(super) fn find_pid_for_window_id(payload: &Value, target_window_id: &Value) -> Option<u64> {
    let target = normalize_window_id(target_window_id)?;
    if let Some(windows) = extract_windows_array(payload) {
        for win in &windows {
            let wid_match = ["window_id", "windowId", "id", "hwnd"]
                .iter()
                .filter_map(|k| win.get(*k))
                .filter_map(normalize_window_id)
                .any(|cand| cand == target);
            if wid_match {
                let pid = win
                    .get("pid")
                    .or_else(|| win.get("process_id"))
                    .or_else(|| win.get("processId"))
                    .and_then(|v| v.as_u64())
                    .filter(|&p| p > 0);
                if pid.is_some() {
                    return pid;
                }
            }
        }
    }
    if let Some(arr) = payload.get("content").and_then(|c| c.as_array()) {
        for block in arr {
            if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                for line in text.lines() {
                    let matched = token_matches_after_prefix(line, "window_id=", &target)
                        || token_matches_after_prefix(line, "window_id: ", &target);
                    if matched {
                        if let Some(pid) = extract_pid_from_line(line).filter(|&p| p > 0) {
                            return Some(pid);
                        }
                    }
                }
            }
        }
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

fn is_word_boundary_before(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    s[..idx]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
}

fn extract_pid_from_line(line: &str) -> Option<u64> {
    let lower = line.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find("pid") {
        let abs = offset + pos;
        let after = abs + 3;
        if is_word_boundary_before(&lower, abs) {
            let rest = &line[after..];
            let trimmed = rest.trim_start();
            let digits_src = if let Some(r) = trimmed
                .strip_prefix('=')
                .or_else(|| trimmed.strip_prefix(':'))
            {
                r.trim_start()
            } else if rest.starts_with(char::is_whitespace) {
                trimmed
            } else {
                ""
            };
            let digits: String = digits_src
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                if let Ok(pid) = digits.parse::<u64>() {
                    return Some(pid);
                }
            }
        }
        offset = after;
    }
    // Fallback: leading `[1234]` or `1234 |`
    let trimmed = line.trim_start();
    if let Some(inner) = trimmed.strip_prefix('[') {
        let digits: String = inner.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() && inner[digits.len()..].starts_with(']') {
            if let Ok(pid) = digits.parse::<u64>() {
                return Some(pid);
            }
        }
    }
    if let Some((first, _)) = trimmed.split_once('|') {
        let first = first.trim();
        if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(pid) = first.parse::<u64>() {
                return Some(pid);
            }
        }
    }
    None
}

fn parse_kv_value(rest: &str) -> Option<String> {
    let trimmed = rest.trim_start();
    if let Some(after_q) = trimmed.strip_prefix('"') {
        let end = after_q.find('"')?;
        let val = after_q[..end].trim();
        return (!val.is_empty()).then(|| val.to_string());
    }
    if let Some(after_q) = trimmed.strip_prefix('\'') {
        let end = after_q.find('\'')?;
        let val = after_q[..end].trim();
        return (!val.is_empty()).then(|| val.to_string());
    }
    let end = trimmed
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ']' | '|'))
        .unwrap_or(trimmed.len());
    let val = trimmed[..end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn extract_app_from_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for key in [
        "app_name",
        "app",
        "process_name",
        "process",
        "executable",
        "exe",
    ] {
        let mut offset = 0usize;
        while let Some(pos) = lower[offset..].find(key) {
            let abs = offset + pos;
            let after = abs + key.len();
            if is_word_boundary_before(&lower, abs) {
                let rest = &line[after..];
                let rest_trim = rest.trim_start();
                if let Some(val_part) = rest_trim
                    .strip_prefix('=')
                    .or_else(|| rest_trim.strip_prefix(':'))
                {
                    if let Some(val) = parse_kv_value(val_part) {
                        return Some(val);
                    }
                }
            }
            offset = after;
        }
    }

    // Look for an explicit `.exe` token
    for raw_tok in line.split_whitespace() {
        let cleaned = raw_tok.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ':' | ';')
        });
        if cleaned.to_ascii_lowercase().ends_with(".exe") && cleaned.len() > 4 {
            return Some(cleaned.to_string());
        }
    }

    // Pipe-delimited format: e.g. `1001 | notepad | Draft 1 | active`
    let cols: Vec<&str> = line.split('|').map(str::trim).collect();
    if cols.len() >= 3 {
        let cand = cols[1].trim_matches(|c: char| matches!(c, '"' | '\''));
        if !cand.is_empty() && !cand.chars().all(|c| c.is_ascii_digit()) && !cand.contains('=') {
            return Some(cand.to_string());
        }
    }

    // Prefix before `(pid` or `[pid`, e.g. `- notepad (pid 1001): "Draft 1"`
    if let Some(idx) = lower.find("(pid").or_else(|| lower.find("[pid")) {
        let prefix = line[..idx]
            .trim()
            .trim_start_matches(['-', '*', '•'])
            .trim();
        if !prefix.is_empty() && !prefix.contains('=') {
            return Some(prefix.to_string());
        }
    }

    None
}

fn line_looks_active(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if [
        "[frontmost]",
        "[active]",
        "[focused]",
        "[foreground]",
        "(frontmost)",
        "(active)",
        "(focused)",
        "(foreground)",
        "active=true",
        "is_active=true",
        "focused=true",
        "is_focused=true",
        "frontmost=true",
        "is_frontmost=true",
        "foreground=true",
        "active: true",
        "focused: true",
        "frontmost: true",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return true;
    }
    for seg in lower.split('|') {
        if matches!(
            seg.trim(),
            "active" | "focused" | "frontmost" | "foreground"
        ) {
            return true;
        }
    }
    false
}

pub(super) fn annotate_plain_text_windows(text: &str, structured: Option<&Value>) -> String {
    let mut active_pids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut pid_to_app: std::collections::HashMap<u64, String> = std::collections::HashMap::new();

    if let Some(s) = structured {
        if let Some(wins) = extract_windows_array(s) {
            for win in &wins {
                let pid = win.get("pid").and_then(|v| v.as_u64());
                let app = window_app_name(win);
                let is_active = is_window_active(win);
                if let Some(p) = pid {
                    if is_active {
                        active_pids.insert(p);
                    }
                    if let Some(a) = app {
                        pid_to_app.entry(p).or_insert_with(|| a.to_string());
                    }
                }
            }
        }
    }

    // Track (display_app_name, window_count, distinct_pids) per lowercase app name.
    let mut app_instances: std::collections::BTreeMap<String, (String, usize, Vec<u64>)> =
        std::collections::BTreeMap::new();
    let mut out_lines: Vec<String> = Vec::new();
    let mut already_has_hint = false;

    for line in text.lines() {
        if line.trim_start().starts_with("multi_instance_hint:") {
            already_has_hint = true;
            out_lines.push(line.to_string());
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out_lines.push(line.to_string());
            continue;
        }

        let pid = extract_pid_from_line(line);
        let app =
            extract_app_from_line(line).or_else(|| pid.and_then(|p| pid_to_app.get(&p).cloned()));
        let is_active = line_looks_active(line) || pid.is_some_and(|p| active_pids.contains(&p));

        if let Some(app_name) = app {
            let entry = app_instances
                .entry(app_name.to_ascii_lowercase())
                .or_insert_with(|| (app_name.clone(), 0, Vec::new()));
            entry.1 += 1;
            if let Some(p) = pid {
                if !entry.2.contains(&p) {
                    entry.2.push(p);
                }
            }
        }

        if is_active && !line.contains("[FRONTMOST]") {
            out_lines.push(format!("{line} [FRONTMOST]"));
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !already_has_hint {
        for (_lc, (display_app, count, pids)) in app_instances {
            if count > 1 || pids.len() > 1 {
                if pids.is_empty() {
                    out_lines.push(format!(
                        "multi_instance_hint: multiple windows share app '{display_app}' — pass pid or window_id to target the intended window."
                    ));
                } else {
                    let pid_list = pids
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    out_lines.push(format!(
                        "multi_instance_hint: multiple windows share app '{display_app}' (pids: {pid_list}) — pass pid or window_id to target the intended window."
                    ));
                }
            }
        }
    }

    out_lines.join("\n")
}

pub(super) fn filter_apps_result(mut res: Value, filter: Option<&str>, limit: usize) -> Value {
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
#[path = "observe_tests.rs"]
mod tests;
