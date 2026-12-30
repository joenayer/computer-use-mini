use super::super::window_select::is_mcp_tool_error;
use crate::guard;
use serde_json::{json, Value};

pub(super) fn pick_u64(w: &Value, keys: &[&str]) -> Option<u64> {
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

pub(super) fn mismatch(
    expected: &str,
    actual: Option<String>,
    available_windows: Vec<Value>,
) -> Value {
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

pub(super) async fn check_kill_app_guard(obj: &Value, confirm: bool) -> Option<String> {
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

pub(super) fn clean_step_for_driver(step: &mut Value) {
    if let Some(sobj) = step.as_object_mut() {
        sobj.remove("confirm_destructive");
        sobj.remove("expected_frame_id");
    }
}
