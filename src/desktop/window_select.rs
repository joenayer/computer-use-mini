use serde_json::{json, Value};

#[path = "window_filter.rs"]
mod filter;

pub(super) use filter::filter_and_annotate_windows_result;
#[cfg(test)]
pub(super) use filter::{annotate_windows_result, filter_and_truncate_plain_text_windows};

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
    get_non_empty_str(
        obj,
        &[
            "app",
            "app_name",
            "appName",
            "application",
            "process_name",
            "processName",
            "process",
        ],
    )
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

#[cfg(test)]
#[path = "window_select_tests.rs"]
mod tests;
