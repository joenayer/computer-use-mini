#[cfg(test)]
pub(super) use super::window_select::annotate_windows_result;
use super::window_select::{
    extract_mcp_error_text, extract_windows_array, filter_and_annotate_windows_result,
    format_auto_hybrid_header, has_non_null_field, is_mcp_tool_error,
    is_phantom_popup_only_response, is_window_active, prepend_hybrid_note,
    select_auto_hybrid_window, should_fallback_hybrid_to_desktop, window_app_name,
    AutoHybridWindow,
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
        let mode = match args.get("mode") {
            None | Some(Value::Null) => "windows",
            Some(Value::String(s)) => s.as_str(),
            Some(other) => {
                return Err(anyhow!(
                    "invalid desktop_observe mode {other}; expected a string. Valid modes: {VALID_OBSERVE_MODES}."
                ));
            }
        };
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
                let filter = args
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        args.get("query")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    });
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                let res = self.call_tool("list_windows", Value::Object(p)).await?;
                Ok(filter_and_annotate_windows_result(res, filter, limit))
            }
            "window" => {
                if !has_non_null_field(args, "pid") && !has_non_null_field(args, "window_id") {
                    return Err(anyhow!(
                        "desktop_observe mode='window' requires 'pid' or 'window_id'. Hint: call desktop_observe(mode='windows') to list targets, or use mode='hybrid' to auto-target the active window. Valid modes: {VALID_OBSERVE_MODES}."
                    ));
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

                if !auto_resolve && !has_non_null_field(args, "pid") {
                    if let Some(wid) = args.get("window_id").filter(|v| !v.is_null()) {
                        if let Some(pid) = self
                            .resolve_pid_for_window_id(wid, args.get("session"))
                            .await
                        {
                            p.insert("pid".into(), json!(pid));
                        }
                    }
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
mod tests {
    use super::*;

    fn wrap_windows_json(payload: Value) -> Value {
        json!({
            "content": [{"type": "text", "text": payload.to_string()}],
            "isError": false
        })
    }

    fn parse_text_json(res: &Value) -> Value {
        serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn windows_filter_matches_title_app_and_process_case_insensitive() {
        let raw = wrap_windows_json(json!({
            "windows": [
                {"pid": 10, "window_id": 1, "app": "Firefox", "title": "Docs — Mozilla", "active": true},
                {"pid": 20, "window_id": 2, "app": "Code", "process_name": "code-insiders", "title": "observe.rs"},
                {"pid": 30, "window_id": 3, "app": "Konsole", "title": "bash — ~/work"}
            ]
        }));
        let by_title = parse_text_json(&filter_and_annotate_windows_result(
            raw.clone(),
            Some("OBSERVE.RS"),
            None,
        ));
        assert_eq!(by_title["total_windows"], json!(3));
        assert_eq!(by_title["returned_windows"], json!(1));
        assert_eq!(by_title["filtered"], json!(true));
        assert!(by_title.get("truncated").is_none());
        assert_eq!(by_title["windows"][0]["pid"], json!(20));

        let by_app = parse_text_json(&filter_and_annotate_windows_result(
            raw.clone(),
            Some("firefox"),
            None,
        ));
        assert_eq!(by_app["total_windows"], json!(3));
        assert_eq!(by_app["returned_windows"], json!(1));
        assert_eq!(by_app["filtered"], json!(true));
        assert_eq!(by_app["windows"][0]["app"], json!("Firefox"));

        let by_proc = parse_text_json(&filter_and_annotate_windows_result(
            raw,
            Some("INSIDERS"),
            None,
        ));
        assert_eq!(by_proc["returned_windows"], json!(1));
        assert_eq!(by_proc["windows"][0]["pid"], json!(20));
    }

    #[test]
    fn windows_limit_truncation_default_explicit_and_unlimited() {
        let wins: Vec<Value> = (1..=62)
            .map(|i| json!({"pid": i, "window_id": i * 10, "app": "App", "title": format!("Win {i}")}))
            .collect();
        let raw = wrap_windows_json(json!(wins));

        let default_capped =
            parse_text_json(&filter_and_annotate_windows_result(raw.clone(), None, None));
        assert_eq!(default_capped["total_windows"], json!(62));
        assert_eq!(default_capped["returned_windows"], json!(50));
        assert_eq!(default_capped["truncated"], json!(true));
        assert!(default_capped.get("filtered").is_none());
        assert_eq!(default_capped["windows"].as_array().unwrap().len(), 50);

        let custom_capped = parse_text_json(&filter_and_annotate_windows_result(
            raw.clone(),
            Some("win 1"),
            Some(3),
        ));
        assert_eq!(custom_capped["total_windows"], json!(62));
        assert_eq!(custom_capped["returned_windows"], json!(3));
        assert_eq!(custom_capped["filtered"], json!(true));
        assert_eq!(custom_capped["truncated"], json!(true));

        let unlimited = parse_text_json(&filter_and_annotate_windows_result(raw, None, Some(0)));
        assert_eq!(unlimited["windows"].as_array().unwrap().len(), 62);
        assert!(unlimited.get("total_windows").is_none());
        assert!(unlimited.get("truncated").is_none());
    }

    #[test]
    fn windows_unfiltered_under_limit_passthrough_preserves_exact_output() {
        let raw = wrap_windows_json(json!({
            "windows": [
                {"pid": 100, "window_id": 1, "app": "Code", "title": "main.rs", "active": true},
                {"pid": 200, "window_id": 2, "app": "Firefox", "title": "Home"}
            ]
        }));
        let out = parse_text_json(&filter_and_annotate_windows_result(raw, None, None));
        assert_eq!(out["windows"].as_array().unwrap().len(), 2);
        assert!(out.get("total_windows").is_none());
        assert!(out.get("returned_windows").is_none());
        assert!(out.get("filtered").is_none());
        assert!(out.get("truncated").is_none());

        let plain = json!({
            "content": [{"type": "text", "text": "pid=100 app=code title=\"main.rs\"\npid=200 app=firefox title=\"Home\""}]
        });
        let plain_out = filter_and_annotate_windows_result(plain.clone(), None, None);
        assert_eq!(plain_out["content"][0]["text"], plain["content"][0]["text"]);
    }

    #[tokio::test]
    async fn observe_error_hints_list_valid_modes() {
        let client = CuaClient::with_url("http://127.0.0.1:9/mcp".to_string());
        for bad_args in [
            json!({"mode": "bogus"}),
            json!({"mode": 42}),
            json!({"mode": "window"}),
        ] {
            let err = client.observe(&bad_args).await.unwrap_err().to_string();
            assert!(
                err.contains(VALID_OBSERVE_MODES),
                "missing valid modes list for {bad_args}: {err}"
            );
        }
    }

    #[test]
    fn find_pid_for_window_id_resolves_json_and_plain_text_formats() {
        let json_payload = wrap_windows_json(json!({
            "windows": [
                {"pid": 100, "window_id": 12, "app": "Code", "title": "A"},
                {"pid": 200, "window_id": 123, "app": "Firefox", "title": "B"},
                {"pid": 300, "hwnd": "0x2a", "app": "Notepad", "title": "C"}
            ]
        }));
        assert_eq!(find_pid_for_window_id(&json_payload, &json!(12)), Some(100));
        assert_eq!(
            find_pid_for_window_id(&json_payload, &json!("123")),
            Some(200)
        );
        assert_eq!(
            find_pid_for_window_id(&json_payload, &json!("0x2a")),
            Some(300)
        );
        assert_eq!(find_pid_for_window_id(&json_payload, &json!(999)), None);

        let linux_plain = json!({
            "content": [{
                "type": "text",
                "text": "Found 2 windows:\n  window_id=1234 pid=5678 \"Docs\" 800x600+0+0 app=firefox\n  window_id=123 pid=9999 \"Term\" 800x600+0+0 app=konsole"
            }]
        });
        assert_eq!(
            find_pid_for_window_id(&linux_plain, &json!(123)),
            Some(9999)
        );
        assert_eq!(
            find_pid_for_window_id(&linux_plain, &json!(1234)),
            Some(5678)
        );
        assert_eq!(find_pid_for_window_id(&linux_plain, &json!(12)), None);

        let win_plain = json!({
            "content": [{
                "type": "text",
                "text": "Found 2 window(s):\n- Gemini.exe (pid 39608) \"Gemini\" [window_id: 40764794]\n- chrome.exe (pid 97108) \"Docs\" [window_id: 2097822]"
            }]
        });
        assert_eq!(
            find_pid_for_window_id(&win_plain, &json!(40764794)),
            Some(39608)
        );
        assert_eq!(
            find_pid_for_window_id(&win_plain, &json!("2097822")),
            Some(97108)
        );
        assert_eq!(find_pid_for_window_id(&win_plain, &json!(209782)), None);

        // Ensure `appid=999` is not misparsed as `pid=999`
        let word_boundary_plain = json!({
            "content": [{
                "type": "text",
                "text": "window_id=777 appid=999 pid=4321 \"App\""
            }]
        });
        assert_eq!(
            find_pid_for_window_id(&word_boundary_plain, &json!(777)),
            Some(4321)
        );
    }

    #[test]
    fn observe_null_max_image_dimension_and_float_timeout_handled() {
        assert_eq!(
            effective_max_image_dimension(&json!({"max_image_dimension": null})),
            Some(1440)
        );
        assert_eq!(
            effective_max_image_dimension(&json!({"max_image_dimension": 0})),
            None
        );
        assert_eq!(clamp_timeout_ms(&json!(1500.4)), Some(1500));
        assert_eq!(clamp_timeout_ms(&json!(50.0)), Some(MIN_OBSERVE_TIMEOUT_MS));
    }
}
