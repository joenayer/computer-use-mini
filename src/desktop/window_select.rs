use serde_json::{json, Value};

const DEFAULT_WINDOWS_LIMIT: usize = 50;

fn window_matches_filter(win: &Value, needle_lc: &str) -> bool {
    if let Some(obj) = win.as_object() {
        return [
            "title",
            "name",
            "window_title",
            "app",
            "app_name",
            "appName",
            "application",
            "process_name",
            "processName",
            "process",
            "wm_class",
            "wmClass",
            "class_name",
            "className",
            "executable",
            "exe",
            "bundle_id",
        ]
        .iter()
        .any(|key| {
            obj.get(*key)
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.to_lowercase().contains(needle_lc))
        });
    }
    win.as_str()
        .is_some_and(|s| s.to_lowercase().contains(needle_lc))
}

fn is_plain_text_windows_header(trimmed: &str) -> bool {
    let s = trimmed
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .trim_start();
    if let Some(rest) = s.strip_prefix("Found ") {
        let digits_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(0);
        if digits_end > 0 {
            let after = rest[digits_end..].trim_start();
            return after.starts_with("window");
        }
    }
    false
}

fn filter_and_truncate_plain_text_windows(
    annotated: &str,
    filter_lc: Option<&str>,
    limit: usize,
) -> Option<String> {
    let mut header_lines: Vec<&str> = Vec::new();
    let mut window_lines: Vec<&str> = Vec::new();
    let mut hint_lines: Vec<&str> = Vec::new();
    for line in annotated.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("multi_instance_hint:") {
            hint_lines.push(line);
        } else if window_lines.is_empty() && is_plain_text_windows_header(trimmed) {
            header_lines.push(line);
        } else {
            window_lines.push(line);
        }
    }

    let total_windows = window_lines.len();
    let is_filtered = filter_lc.is_some();
    if let Some(needle) = filter_lc {
        window_lines.retain(|line| line.to_lowercase().contains(needle));
    }
    let is_truncated = limit > 0 && window_lines.len() > limit;
    if is_truncated {
        window_lines.truncate(limit);
    }
    if !is_filtered && !is_truncated {
        return None;
    }

    let returned_windows = window_lines.len();
    let mut out: Vec<String> = Vec::new();
    if !is_filtered {
        for h in header_lines {
            out.push(h.to_string());
        }
    }
    out.extend(window_lines.into_iter().map(str::to_string));
    if !is_filtered {
        for h in hint_lines {
            out.push(h.to_string());
        }
    }
    let mut meta = vec![
        format!("total_windows={total_windows}"),
        format!("returned_windows={returned_windows}"),
    ];
    if is_filtered {
        meta.push("filtered=true".to_string());
    }
    if is_truncated {
        meta.push("truncated=true".to_string());
    }
    let suffix = if is_truncated {
        " — pass filter/query or higher limit"
    } else {
        ""
    };
    out.push(format!("[windows: {}{suffix}]", meta.join(", ")));
    Some(out.join("\n"))
}

pub(super) fn is_mcp_tool_error(val: &Value) -> bool {
    val.get("isError").and_then(|v| v.as_bool()) == Some(true)
}

/// Detects when `get_window_state` returns no image/screenshot and only warns about
/// tiny phantom X11 stub popups (e.g. `3x3` or `56x56` invisible tray/tooltip windows).
pub(super) fn is_phantom_popup_only_response(val: &Value) -> bool {
    let Some(arr) = val.get("content").and_then(|c| c.as_array()) else {
        return false;
    };
    if arr
        .iter()
        .any(|b| b.get("type").and_then(|t| t.as_str()) == Some("image"))
    {
        return false;
    }
    let text = extract_mcp_error_text(val);
    let lower = text.to_ascii_lowercase();
    if !lower.contains("popup (window_id ") || !lower.contains("bounds ") {
        return false;
    }
    let mut found_bounds = 0usize;
    let mut rest = lower.as_str();
    while let Some(idx) = rest.find("bounds ") {
        rest = &rest[idx + 7..];
        let seg = rest.split(')').next().unwrap_or("");
        // Look for `<w>x<h>` token inside `bounds x=0 y=0 56x56`
        let mut parsed_wh = None;
        for tok in seg.split_whitespace() {
            if let Some((w_str, h_str)) = tok.split_once('x') {
                if let (Ok(w), Ok(h)) = (w_str.parse::<u32>(), h_str.parse::<u32>()) {
                    parsed_wh = Some((w, h));
                }
            }
        }
        match parsed_wh {
            Some((w, h)) if w <= 64 && h <= 64 => found_bounds += 1,
            _ => return false,
        }
    }
    found_bounds > 0
}

pub(super) fn extract_mcp_error_text(val: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(arr) = val.get("content").and_then(|c| c.as_array()) {
        for block in arr {
            if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                if !text.trim().is_empty() {
                    parts.push(text.trim());
                }
            }
        }
    }
    if parts.is_empty() {
        val.to_string()
    } else {
        parts.join(" | ")
    }
}

pub(super) fn has_non_null_field(args: &Value, key: &str) -> bool {
    matches!(args.get(key), Some(v) if !v.is_null())
}

pub(super) fn find_window_id_for_pid(payload: &Value, target_pid: u64) -> Option<Value> {
    if target_pid == 0 {
        return None;
    }
    if let Some(windows) = extract_windows_array(payload) {
        for win in &windows {
            let pid_match = ["pid", "process_id", "processId"]
                .iter()
                .filter_map(|k| win.get(*k).and_then(|v| v.as_u64()))
                .any(|p| p == target_pid);
            if pid_match {
                for key in ["window_id", "windowId", "id", "hwnd"] {
                    if let Some(val) = win.get(key).filter(|v| !v.is_null()) {
                        return Some(val.clone());
                    }
                }
            }
        }
    }
    if let Some(arr) = payload.get("content").and_then(|c| c.as_array()) {
        let needle_eq = format!("pid={target_pid}");
        let needle_sp = format!("(pid {target_pid})");
        for block in arr {
            if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                for line in text.lines() {
                    if line.contains(&needle_eq) || line.contains(&needle_sp) {
                        for marker in ["window_id: ", "window_id="] {
                            if let Some(pos) = line.find(marker) {
                                let digits: String = line[pos + marker.len()..]
                                    .chars()
                                    .take_while(|c| c.is_ascii_digit())
                                    .collect();
                                if let Ok(wid) = digits.parse::<u64>() {
                                    return Some(json!(wid));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

pub(super) async fn resolve_missing_hybrid_target(
    client: &super::CuaClient,
    args: &Value,
    params: &mut serde_json::Map<String, Value>,
) {
    let has_pid = has_non_null_field(args, "pid");
    let has_wid = has_non_null_field(args, "window_id");
    if has_pid == has_wid {
        return;
    }
    let mut lp = serde_json::Map::new();
    if let Some(s) = args.get("session").filter(|v| !v.is_null()) {
        lp.insert("session".into(), s.clone());
    }
    let Ok(lw) = client.call_tool("list_windows", Value::Object(lp)).await else {
        return;
    };
    if is_mcp_tool_error(&lw) {
        return;
    }
    if !has_pid {
        if let Some(wid) = args.get("window_id").filter(|v| !v.is_null()) {
            if let Some(pid) = super::observe::find_pid_for_window_id(&lw, wid) {
                params.insert("pid".into(), json!(pid));
            }
        }
    } else if let Some(pid) = args.get("pid").and_then(|v| v.as_u64()).filter(|&n| n > 0) {
        if let Some(wid) = find_window_id_for_pid(&lw, pid) {
            params.insert("window_id".into(), wid);
        }
    }
}

pub(super) fn should_fallback_hybrid_to_desktop(args: &Value, err_msg: &str) -> bool {
    if !has_non_null_field(args, "pid") && !has_non_null_field(args, "window_id") {
        return true;
    }
    let lower = err_msg.to_ascii_lowercase();
    [
        "not found",
        "no window",
        "no active window",
        "no focused window",
        "no matching window",
        "window closed",
        "disappeared",
        "invalid window",
        "no such window",
        "does not exist",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct AutoHybridWindow {
    pub(super) pid: Option<u64>,
    pub(super) window_id: Option<Value>,
    pub(super) title: Option<String>,
    pub(super) app: Option<String>,
    pub(super) is_active: bool,
}

pub(super) fn extract_windows_array(payload: &Value) -> Option<Vec<Value>> {
    if is_mcp_tool_error(payload) {
        return None;
    }
    if let Some(arr) = payload.as_array() {
        return Some(arr.clone());
    }
    for key in ["windows", "items", "data"] {
        if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
            return Some(arr.clone());
        }
    }
    if let Some(structured) = payload.get("structuredContent") {
        if let Some(arr) = extract_windows_array(structured) {
            return Some(arr);
        }
    }
    if let Some(content) = payload.get("content").and_then(|v| v.as_array()) {
        for block in content {
            if let Some(text) = block.get("text").and_then(|v| v.as_str()) {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if let Some(arr) = extract_windows_array(&parsed) {
                        return Some(arr);
                    }
                }
            }
        }
    }
    None
}

pub(super) fn window_app_name(obj: &Value) -> Option<&str> {
    get_non_empty_str(obj, &["app", "app_name", "process"])
}

fn get_non_empty_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn is_window_minimized_or_hidden(obj: &Value) -> bool {
    for key in [
        "minimized",
        "is_minimized",
        "isMinimized",
        "iconic",
        "is_iconic",
        "hidden",
        "is_hidden",
        "isHidden",
    ] {
        if obj.get(key).and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
    }
    for key in [
        "visible",
        "is_visible",
        "isVisible",
        "on_screen",
        "onScreen",
        "is_on_screen",
    ] {
        if obj.get(key).and_then(|v| v.as_bool()) == Some(false) {
            return true;
        }
    }
    if let Some(state) = obj.get("state").and_then(|v| v.as_str()) {
        let lower = state.to_ascii_lowercase();
        if ["minimized", "iconic", "hidden", "withdrawn"]
            .iter()
            .any(|s| lower.contains(s))
        {
            return true;
        }
    }
    if let Some(states) = obj.get("states").and_then(|v| v.as_array()) {
        for st in states {
            if let Some(s) = st.as_str() {
                let lower = s.to_ascii_lowercase();
                if ["minimized", "iconic", "hidden", "withdrawn"]
                    .iter()
                    .any(|bad| lower.contains(bad))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn check_rect_dimensions(rect: &Value) -> Option<bool> {
    let w = rect
        .get("width")
        .or_else(|| rect.get("w"))
        .and_then(|v| v.as_f64());
    let h = rect
        .get("height")
        .or_else(|| rect.get("h"))
        .and_then(|v| v.as_f64());
    if let (Some(w), Some(h)) = (w, h) {
        return Some(w > 0.0 && h > 0.0);
    }
    if let Some(w) = w {
        if w <= 0.0 {
            return Some(false);
        }
    }
    if let Some(h) = h {
        if h <= 0.0 {
            return Some(false);
        }
    }
    let left = rect.get("left").and_then(|v| v.as_f64());
    let right = rect.get("right").and_then(|v| v.as_f64());
    let top = rect.get("top").and_then(|v| v.as_f64());
    let bottom = rect.get("bottom").and_then(|v| v.as_f64());
    if let (Some(l), Some(r), Some(t), Some(b)) = (left, right, top, bottom) {
        return Some((r - l) > 0.0 && (b - t) > 0.0);
    }
    None
}

fn has_valid_window_geometry(obj: &Value) -> bool {
    if let Some(valid) = check_rect_dimensions(obj) {
        return valid;
    }
    for key in ["bounds", "frame", "rect", "geometry", "size"] {
        if let Some(nested) = obj.get(key) {
            if let Some(valid) = check_rect_dimensions(nested) {
                return valid;
            }
        }
    }
    true
}

fn is_desktop_shell_chrome(obj: &Value) -> bool {
    for key in ["window_type", "windowType", "type", "role", "layer"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            let lower = s.trim().to_ascii_lowercase();
            if [
                "desktop",
                "dock",
                "panel",
                "wallpaper",
                "notification",
                "splash",
                "tooltip",
                "toolbar",
                "popup",
                "overlay",
                "background",
            ]
            .iter()
            .any(|needle| lower.contains(needle))
            {
                return true;
            }
        }
    }

    for key in [
        "app",
        "app_name",
        "appName",
        "application",
        "process",
        "process_name",
        "processName",
        "wm_class",
        "wmClass",
        "class",
        "class_name",
        "className",
        "executable",
        "bundle_id",
    ] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            let lower = s.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "dock"
                    | "panel"
                    | "desktop"
                    | "wallpaper"
                    | "plasma"
                    | "kwin"
                    | "kwin_x11"
                    | "kwin_wayland"
                    | "plank"
                    | "tint2"
                    | "dunst"
                    | "mako"
                    | "waybar"
                    | "polybar"
                    | "krunner"
                    | "plasmashell"
                    | "kded5"
                    | "kded6"
                    | "ksmserver"
                    | "ksplashqml"
                    | "progman"
            ) {
                return true;
            }
            if [
                "plasmashell",
                "krunner",
                "latte-dock",
                "cairo-dock",
                "xfce4-panel",
                "gnome-shell",
                "shellexperiencehost",
                "searchhost",
                "wallpaper",
                "ksplash",
            ]
            .iter()
            .any(|needle| lower.contains(needle))
            {
                return true;
            }
        }
    }

    if let Some(title) = get_non_empty_str(obj, &["title", "name", "window_title"]) {
        let lower = title.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "desktop"
                | "plasma"
                | "desktop — plasma"
                | "desktop - plasma"
                | "panel"
                | "dock"
                | "wallpaper"
                | "krunner"
                | "program manager"
                | "taskbar"
                | "system tray"
                | "top bar"
        ) {
            return true;
        }
        if [
            "plasmashell",
            "desktop — plasma",
            "desktop - plasma",
            "wallpaper",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
        {
            return true;
        }
    }

    false
}

pub(super) fn is_window_active(obj: &Value) -> bool {
    for key in [
        "active",
        "is_active",
        "isActive",
        "focused",
        "is_focused",
        "isFocused",
        "frontmost",
        "is_frontmost",
        "isFrontmost",
        "has_focus",
        "hasFocus",
        "foreground",
        "is_foreground",
    ] {
        if obj.get(key).and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
    }
    if let Some(state) = obj.get("state").and_then(|v| v.as_str()) {
        let lower = state.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "active" | "focused" | "frontmost") {
            return true;
        }
    }
    false
}

pub(super) fn select_auto_hybrid_window(payload: &Value) -> Option<AutoHybridWindow> {
    let windows = extract_windows_array(payload)?;
    let mut first_visible: Option<AutoHybridWindow> = None;

    for win in &windows {
        if !win.is_object() {
            continue;
        }
        let pid = win
            .get("pid")
            .or_else(|| win.get("process_id"))
            .or_else(|| win.get("processId"))
            .and_then(|v| v.as_u64())
            .filter(|&p| p > 0);
        let window_id = win
            .get("window_id")
            .or_else(|| win.get("windowId"))
            .or_else(|| win.get("id"))
            .or_else(|| win.get("hwnd"))
            .filter(|v| !v.is_null())
            .cloned();
        if pid.is_none() && window_id.is_none() {
            continue;
        }
        if is_window_minimized_or_hidden(win)
            || !has_valid_window_geometry(win)
            || is_desktop_shell_chrome(win)
        {
            continue;
        }

        let is_active = is_window_active(win);
        let candidate = AutoHybridWindow {
            pid,
            window_id,
            title: get_non_empty_str(win, &["title", "name", "window_title"]).map(str::to_string),
            app: get_non_empty_str(
                win,
                &[
                    "app",
                    "app_name",
                    "appName",
                    "application",
                    "process",
                    "process_name",
                    "wm_class",
                ],
            )
            .map(str::to_string),
            is_active,
        };

        if is_active {
            return Some(candidate);
        }
        if first_visible.is_none() {
            first_visible = Some(candidate);
        }
    }

    first_visible
}

pub(super) fn format_auto_hybrid_header(target: &AutoHybridWindow) -> String {
    let mut parts = Vec::new();
    if let Some(ref title) = target.title {
        parts.push(format!("title={title:?}"));
    }
    if let Some(ref app) = target.app {
        parts.push(format!("app={app:?}"));
    }
    if let Some(pid) = target.pid {
        parts.push(format!("pid={pid}"));
    }
    if let Some(ref wid) = target.window_id {
        match wid {
            Value::String(s) => parts.push(format!("window_id={s}")),
            other => parts.push(format!("window_id={other}")),
        }
    }
    let selection = if target.is_active {
        "active"
    } else {
        "first_visible"
    };
    parts.push(format!("selection={selection}"));
    format!("[hybrid auto-target] {}", parts.join(" | "))
}

pub(super) fn prepend_hybrid_note(res: &mut Value, note: &str) {
    if let Some(arr) = res.get_mut("content").and_then(|c| c.as_array_mut()) {
        for block in arr.iter_mut() {
            if block.get("type").and_then(|t| t.as_str()) == Some("text") {
                if let Some(existing) = block.get("text").and_then(|t| t.as_str()) {
                    let updated = if existing.is_empty() {
                        note.to_string()
                    } else {
                        format!("{note}\n{existing}")
                    };
                    block["text"] = Value::String(updated);
                    return;
                }
            }
        }
        arr.insert(0, json!({"type": "text", "text": note}));
        return;
    }
    if let Some(obj) = res.as_object_mut() {
        obj.insert("hybrid_note".into(), Value::String(note.to_string()));
    }
}

fn insert_windows_metadata(
    target: &mut serde_json::Map<String, Value>,
    frontmost_summary: Option<Value>,
    multi_apps: serde_json::Map<String, Value>,
    total_windows: usize,
    returned_windows: usize,
    is_filtered: bool,
    is_truncated: bool,
) {
    if let Some(fm) = frontmost_summary {
        target.insert("frontmost_window".into(), fm);
    }
    if !multi_apps.is_empty() {
        target.insert("multi_instance_apps".into(), Value::Object(multi_apps));
    }
    if is_filtered || is_truncated {
        target.insert("total_windows".into(), json!(total_windows));
        target.insert("returned_windows".into(), json!(returned_windows));
        if is_filtered {
            target.insert("filtered".into(), json!(true));
        }
        if is_truncated {
            target.insert("truncated".into(), json!(true));
        }
    }
}

#[cfg(test)]
pub(super) fn annotate_windows_result(res: Value) -> Value {
    filter_and_annotate_windows_result(res, None, None)
}

pub(super) fn filter_and_annotate_windows_result(
    mut res: Value,
    filter: Option<&str>,
    limit: Option<usize>,
) -> Value {
    if is_mcp_tool_error(&res) {
        return res;
    }
    let filter_lc = filter
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let effective_limit = limit.unwrap_or(DEFAULT_WINDOWS_LIMIT);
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
            let annotated =
                super::observe::annotate_plain_text_windows(text, structured_snapshot.as_ref());
            let final_text = filter_and_truncate_plain_text_windows(
                &annotated,
                filter_lc.as_deref(),
                effective_limit,
            )
            .unwrap_or(annotated);
            if final_text != text {
                block["text"] = Value::String(final_text);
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

        let total_windows = windows.len();

        // Track distinct PIDs per app name (case-insensitive) for multi-instance disambiguation.
        let mut app_pids: std::collections::BTreeMap<String, Vec<u64>> =
            std::collections::BTreeMap::new();
        for win in windows.iter() {
            let app = window_app_name(win);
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
            let is_active = is_window_active(win);
            let app_opt = window_app_name(win).map(str::to_string);
            let Some(obj) = win.as_object_mut() else {
                continue;
            };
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

        let is_filtered = filter_lc.is_some();
        if let Some(ref f) = filter_lc {
            windows.retain(|win| window_matches_filter(win, f));
        }
        let is_truncated = effective_limit > 0 && windows.len() > effective_limit;
        if is_truncated {
            windows.truncate(effective_limit);
        }
        let returned_windows = windows.len();

        let multi_apps: serde_json::Map<String, Value> = app_pids
            .into_iter()
            .filter(|(_, pids)| pids.len() > 1)
            .map(|(app, pids)| (app, json!(pids)))
            .collect();

        if is_top_array {
            let mut wrapper = serde_json::Map::new();
            wrapper.insert("windows".into(), parsed);
            insert_windows_metadata(
                &mut wrapper,
                frontmost_summary,
                multi_apps,
                total_windows,
                returned_windows,
                is_filtered,
                is_truncated,
            );
            block["text"] = Value::String(Value::Object(wrapper).to_string());
        } else {
            if let Some(obj) = parsed.as_object_mut() {
                insert_windows_metadata(
                    obj,
                    frontmost_summary,
                    multi_apps,
                    total_windows,
                    returned_windows,
                    is_filtered,
                    is_truncated,
                );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_windows_filter_and_truncate_metadata() {
        let text = "pid=1 app=Firefox title=\"Docs\"\npid=2 app=Code title=\"observe.rs\"\npid=3 app=Code title=\"tests.rs\"";
        assert!(filter_and_truncate_plain_text_windows(text, None, 50).is_none());

        let filtered = filter_and_truncate_plain_text_windows(text, Some("code"), 1).unwrap();
        assert!(filtered.contains("observe.rs"));
        assert!(!filtered.contains("Docs"));
        assert!(!filtered.contains("tests.rs"));
        assert!(filtered.contains("total_windows=3"));
        assert!(filtered.contains("returned_windows=1"));
        assert!(filtered.contains("filtered=true"));
        assert!(filtered.contains("truncated=true"));
    }

    #[test]
    fn plain_text_windows_excludes_linux_and_windows_summary_headers_from_count_and_limit() {
        let linux_out = concat!(
            "Found 8 windows:\n",
            "  window_id=39845917 pid=6498 \"Desktop — Plasma\" 3440x1440+0+0 app=plasmashell\n",
            "  window_id=73400332 pid=7193 \"LINUX — Dolphin\" 1140x960+1340+437 app=dolphin\n",
            "  window_id=14680076 pid=8436 \"Quick Settings\" 1530x1050+955+238 app=systemsettings\n",
            "multi_instance_hint: multiple windows share app 'plasmashell' (pids: 6498)"
        );
        let lim1 = filter_and_truncate_plain_text_windows(linux_out, None, 1).unwrap();
        assert!(lim1.contains("Found 8 windows:"));
        assert!(lim1.contains("window_id=39845917"));
        assert!(!lim1.contains("window_id=73400332"));
        assert!(lim1.contains("total_windows=3"));
        assert!(lim1.contains("returned_windows=1"));
        assert!(lim1.contains("truncated=true"));

        let win_out = concat!(
            "✅ Found 34 window(s) across 23 app(s); 27 on-screen. (SkyLight Space SPIs unavailable — on_current_space / space_ids omitted.)\n",
            "- Gemini.exe (pid 39608) \"Gemini\" [window_id: 40764794]\n",
            "- chrome.exe (pid 97108) \"Docs - Google Chrome\" [window_id: 2097822]\n",
            "- chrome.exe (pid 97108) \"Ads - Google Chrome\" [window_id: 77479676]\n",
            "multi_instance_hint: multiple windows share app 'chrome.exe' (pids: 97108)"
        );
        let win_lim1 = filter_and_truncate_plain_text_windows(win_out, None, 1).unwrap();
        assert!(win_lim1.contains("Gemini.exe"));
        assert!(!win_lim1.contains("chrome.exe (pid 97108)"));
        assert!(win_lim1.contains("total_windows=3"));
        assert!(win_lim1.contains("returned_windows=1"));
        assert!(win_lim1.contains("truncated=true"));

        let win_flt = filter_and_truncate_plain_text_windows(win_out, Some("chrome"), 5).unwrap();
        assert!(!win_flt.contains("Found 34 window(s)"));
        assert!(win_flt.contains("total_windows=3"));
        assert!(win_flt.contains("returned_windows=2"));
        assert!(win_flt.contains("filtered=true"));
    }

    #[test]
    fn find_window_id_for_pid_handles_json_and_text_formats() {
        let json_payload = json!({
            "windows": [
                {"pid": 1234, "window_id": 99001},
                {"process_id": 5678, "hwnd": 44556}
            ]
        });
        assert_eq!(
            find_window_id_for_pid(&json_payload, 1234),
            Some(json!(99001))
        );
        assert_eq!(
            find_window_id_for_pid(&json_payload, 5678),
            Some(json!(44556))
        );
        assert_eq!(find_window_id_for_pid(&json_payload, 9999), None);
        let text_payload = json!({
            "content": [{"type": "text", "text": "- chrome.exe (pid 28872) \"Docs\" [window_id: 330550]\n  window_id=73400332 pid=7193 \"Dolphin\""}]
        });
        assert_eq!(
            find_window_id_for_pid(&text_payload, 28872),
            Some(json!(330550))
        );
        assert_eq!(
            find_window_id_for_pid(&text_payload, 7193),
            Some(json!(73400332))
        );
        assert_eq!(find_window_id_for_pid(&text_payload, 0), None);
    }
}
