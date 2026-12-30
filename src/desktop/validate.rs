use anyhow::{anyhow, Result};
use serde_json::{json, Value};

pub(super) fn opt_bool(args: &Value, key: &str, default: bool, tool: &str) -> Result<bool> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a boolean")),
    }
}

pub(super) fn opt_bool_opt(args: &Value, key: &str, tool: &str) -> Result<Option<bool>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a boolean")),
    }
}

pub(super) fn opt_u64(args: &Value, key: &str, default: u64, tool: &str) -> Result<u64> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| anyhow!("{tool} '{key}' must be a non-negative integer")),
    }
}

pub(super) fn opt_u64_opt(args: &Value, key: &str, tool: &str) -> Result<Option<u64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow!("{tool} '{key}' must be a non-negative integer")),
    }
}

pub(super) fn opt_str<'a>(args: &'a Value, key: &str, tool: &str) -> Result<Option<&'a str>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a string")),
    }
}

pub(super) fn opt_nonempty_str<'a>(
    args: &'a Value,
    key: &str,
    tool: &str,
) -> Result<Option<&'a str>> {
    match opt_str(args, key, tool)? {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Err(anyhow!("{tool} '{key}' must be a non-empty string")),
        Some(s) => Ok(Some(s)),
    }
}

pub(super) fn req_nonempty_str<'a>(args: &'a Value, key: &str, tool: &str) -> Result<&'a str> {
    match args.get(key) {
        None | Some(Value::Null) => Err(anyhow!("missing '{key}'")),
        Some(Value::String(s)) if s.trim().is_empty() => {
            Err(anyhow!("{tool} '{key}' must be a non-empty string"))
        }
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a string")),
    }
}

pub(super) fn opt_object(args: &Value, key: &str, tool: &str) -> Result<Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Value::Object(serde_json::Map::new())),
        Some(v @ Value::Object(_)) => Ok(v.clone()),
        Some(_) => Err(anyhow!("{tool} '{key}' must be an object")),
    }
}

pub(super) fn opt_finite_number(args: &Value, key: &str, tool: &str) -> Result<Option<f64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_f64()
            .filter(|f| f.is_finite())
            .map(Some)
            .ok_or_else(|| anyhow!("{tool} '{key}' must be a finite number")),
    }
}

pub(super) fn opt_window_id(args: &Value, key: &str, tool: &str) -> Result<()> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(()),
        Some(v) if v.as_u64().is_some() => Ok(()),
        Some(_) => Err(anyhow!(
            "{tool} '{key}' must be a non-empty string or non-negative integer"
        )),
    }
}

fn is_browser_app_name(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&trimmed)
        .trim_end_matches(".exe")
        .trim_end_matches(".app");
    matches!(
        base,
        "chrome"
            | "google chrome"
            | "google-chrome"
            | "google-chrome-stable"
            | "google-chrome-beta"
            | "google-chrome-unstable"
            | "chromium"
            | "chromium-browser"
            | "msedge"
            | "microsoft edge"
            | "microsoft-edge"
            | "firefox"
            | "mozilla firefox"
            | "brave"
            | "brave-browser"
            | "brave browser"
            | "vivaldi"
            | "opera"
            | "safari"
            | "arc"
    )
}

fn is_browser_window_title(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if is_browser_app_name(&lower) {
        return true;
    }
    const TITLE_MARKERS: &[&str] = &[
        "google chrome",
        "chromium",
        "microsoft edge",
        "mozilla firefox",
        "brave browser",
        "- chrome",
        "— chrome",
        "- edge",
        "— edge",
        "- firefox",
        "— firefox",
        "- brave",
        "— brave",
        "- vivaldi",
        "— vivaldi",
        "- opera",
        "— opera",
        "- safari",
        "— safari",
    ];
    TITLE_MARKERS.iter().any(|m| lower.contains(m))
        || lower.ends_with("- arc")
        || lower.ends_with("— arc")
}

fn find_browser_target_in_obj(obj: &serde_json::Map<String, Value>) -> Option<String> {
    for key in ["app", "name", "process"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            if is_browser_app_name(s) {
                return Some(s.trim().to_string());
            }
        }
    }
    for key in ["window_title", "expected_title"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            if is_browser_window_title(s) {
                return Some(s.trim().to_string());
            }
        }
    }
    None
}

/// Prevent `desktop_act` from taking over the user's screen to click/type inside a web browser.
/// Agents should use `browser_tabs`/`browser_snapshot`/`browser_act`/`browser_eval`/`browser_inspect`.
/// Callers needing OS-level interaction with a native file picker/dialog can set `allow_browser_desktop=true`.
pub(super) fn check_browser_window_guard(
    args: &Value,
    allow_browser_desktop: bool,
) -> Option<Value> {
    if allow_browser_desktop {
        return None;
    }
    let obj = args.as_object()?;
    let matched = find_browser_target_in_obj(obj).or_else(|| {
        obj.get("steps")
            .and_then(Value::as_array)?
            .iter()
            .find_map(|step| {
                let s_obj = step.as_object()?;
                if s_obj.get("allow_browser_desktop").and_then(Value::as_bool) == Some(true) {
                    return None;
                }
                find_browser_target_in_obj(s_obj)
            })
    })?;
    Some(json!({
        "blocked": true,
        "browser_guard": true,
        "matched_target": matched,
        "reason": format!(
            "Blocked desktop_act on browser window/app '{matched}' to prevent taking over the user's screen."
        ),
        "hint": "Use browser_tabs, browser_snapshot, browser_act, browser_eval, or browser_inspect instead (runs silently in background without stealing focus). Pass allow_browser_desktop=true only for OS-level native file pickers or browser dialogs."
    }))
}
