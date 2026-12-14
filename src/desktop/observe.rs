use super::window_select::{
    extract_mcp_error_text, format_auto_hybrid_header, has_non_null_field, is_mcp_tool_error,
    is_phantom_popup_only_response, prepend_hybrid_note, select_auto_hybrid_window,
    should_fallback_hybrid_to_desktop, AutoHybridWindow,
};
use super::CuaClient;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

pub(super) const MIN_OBSERVE_TIMEOUT_MS: u64 = 100;
pub(super) const MAX_OBSERVE_TIMEOUT_MS: u64 = 55_000;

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
    None
}

impl CuaClient {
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
                let res = self.call_tool("list_windows", Value::Object(p)).await?;
                Ok(annotate_windows_result(res))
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

fn annotate_plain_text_windows(text: &str, structured: Option<&Value>) -> String {
    let mut active_pids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut pid_to_app: std::collections::HashMap<u64, String> = std::collections::HashMap::new();

    if let Some(s) = structured {
        let arr = s
            .as_array()
            .or_else(|| s.get("windows").and_then(|w| w.as_array()));
        if let Some(wins) = arr {
            for win in wins {
                let pid = win.get("pid").and_then(|v| v.as_u64());
                let app = win
                    .get("app")
                    .or_else(|| win.get("app_name"))
                    .or_else(|| win.get("process"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let is_active = ["active", "is_active", "focused", "is_focused", "frontmost"]
                    .iter()
                    .any(|k| win.get(*k).and_then(|v| v.as_bool()) == Some(true));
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
                        "multi_instance_hint: multiple windows share app '{display_app}' — pass pid or title to target the intended window."
                    ));
                } else {
                    let pid_list = pids
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    out_lines.push(format!(
                        "multi_instance_hint: multiple windows share app '{display_app}' (pids: {pid_list}) — pass pid or title to target the intended window."
                    ));
                }
            }
        }
    }

    out_lines.join("\n")
}

pub(super) fn annotate_windows_result(mut res: Value) -> Value {
    let structured_snapshot = res.get("structuredContent").cloned();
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
        let Ok(mut parsed) = serde_json::from_str::<Value>(text) else {
            let annotated = annotate_plain_text_windows(text, structured_snapshot.as_ref());
            if annotated != text {
                block["text"] = Value::String(annotated);
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
            }
            return res;
        };
        let is_top_array = parsed.is_array();
        let windows_slice: Option<&mut Vec<Value>> = if is_top_array {
            parsed.as_array_mut()
        } else {
            parsed.get_mut("windows").and_then(|w| w.as_array_mut())
        };
        let Some(windows) = windows_slice else {
            return res;
        };

        // Track distinct PIDs per app name (case-insensitive) for multi-instance disambiguation.
        let mut app_pids: std::collections::BTreeMap<String, Vec<u64>> =
            std::collections::BTreeMap::new();
        for win in windows.iter() {
            let app = win
                .get("app")
                .or_else(|| win.get("app_name"))
                .or_else(|| win.get("process"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let pid = win.get("pid").and_then(|v| v.as_u64());
            if let (Some(app_name), Some(p)) = (app, pid) {
                let entry = app_pids.entry(app_name.to_lowercase()).or_default();
                if !entry.contains(&p) {
                    entry.push(p);
                }
            }
        }

        let mut frontmost_summary: Option<Value> = None;
        for win in windows.iter_mut() {
            let Some(obj) = win.as_object_mut() else {
                continue;
            };
            let is_active = ["active", "is_active", "focused", "is_focused", "frontmost"]
                .iter()
                .any(|k| obj.get(*k).and_then(|v| v.as_bool()) == Some(true));
            if is_active {
                obj.insert("frontmost".into(), json!(true));
                if frontmost_summary.is_none() {
                    frontmost_summary = Some(json!({
                        "pid": obj.get("pid").cloned().unwrap_or(Value::Null),
                        "window_id": obj.get("window_id").cloned().unwrap_or(Value::Null),
                        "app": obj.get("app").or_else(|| obj.get("app_name")).cloned().unwrap_or(Value::Null),
                        "title": obj.get("title").cloned().unwrap_or(Value::Null),
                    }));
                }
            }
            let app_opt = obj
                .get("app")
                .or_else(|| obj.get("app_name"))
                .or_else(|| obj.get("process"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let pid_opt = obj.get("pid").and_then(|v| v.as_u64());
            if let (Some(app_name), Some(pid)) = (app_opt, pid_opt) {
                if app_pids
                    .get(&app_name.to_lowercase())
                    .is_some_and(|pids| pids.len() > 1)
                {
                    obj.insert(
                        "multi_instance_hint".into(),
                        json!(format!(
                            "multiple instances of '{app_name}' running; target by pid={pid}"
                        )),
                    );
                }
            }
        }

        let multi_apps: serde_json::Map<String, Value> = app_pids
            .into_iter()
            .filter(|(_, pids)| pids.len() > 1)
            .map(|(app, pids)| (app, json!(pids)))
            .collect();

        if is_top_array {
            let mut wrapper = serde_json::Map::new();
            wrapper.insert("windows".into(), parsed);
            if let Some(fm) = frontmost_summary {
                wrapper.insert("frontmost_window".into(), fm);
            }
            if !multi_apps.is_empty() {
                wrapper.insert("multi_instance_apps".into(), Value::Object(multi_apps));
            }
            block["text"] = Value::String(Value::Object(wrapper).to_string());
        } else {
            if let Some(obj) = parsed.as_object_mut() {
                if let Some(fm) = frontmost_summary {
                    obj.insert("frontmost_window".into(), fm);
                }
                if !multi_apps.is_empty() {
                    obj.insert("multi_instance_apps".into(), Value::Object(multi_apps));
                }
            }
            block["text"] = Value::String(parsed.to_string());
        }
        if let Some(obj) = res.as_object_mut() {
            obj.remove("structuredContent");
        }
        return res;
    }
    res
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
