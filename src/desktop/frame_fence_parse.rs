use serde_json::Value;

use super::super::window_select::{extract_windows_array, is_mcp_tool_error, is_window_active};
use super::{truncate_chars, FrameSignature, WindowGeometry, MAX_TITLE_CHARS};

pub(super) const MAX_GEOMETRY_JSON_DEPTH: usize = 8;
pub(super) const MAX_GEOMETRY_JSON_VISITS: usize = 64;

fn parse_u64_val(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        let s = v.as_str()?.trim();
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()
        } else {
            s.parse::<u64>().ok()
        }
    })
}

fn parse_i64_val(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
        .or_else(|| {
            v.as_f64()
                .filter(|f| f.is_finite())
                .map(|f| f.round() as i64)
        })
        .or_else(|| v.as_str()?.trim().parse::<i64>().ok())
}

pub(super) fn pick_u64_field(obj: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(parse_u64_val))
}

fn pick_str_field(obj: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        obj.get(*k)?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

fn extract_geometry_from_json_depth(
    obj: &Value,
    depth: usize,
    visits: &mut usize,
) -> Option<WindowGeometry> {
    if depth >= MAX_GEOMETRY_JSON_DEPTH || *visits >= MAX_GEOMETRY_JSON_VISITS {
        return None;
    }
    *visits += 1;
    for nested_key in ["bounds", "frame", "rect", "geometry", "window_bounds"] {
        if let Some(sub) = obj.get(nested_key) {
            if let Some(g) = extract_geometry_from_json_depth(sub, depth + 1, visits) {
                return Some(g);
            }
        }
    }
    let width = obj
        .get("width")
        .or_else(|| obj.get("w"))
        .and_then(parse_i64_val);
    let height = obj
        .get("height")
        .or_else(|| obj.get("h"))
        .and_then(parse_i64_val);
    let x = obj
        .get("x")
        .or_else(|| obj.get("left"))
        .and_then(parse_i64_val);
    let y = obj
        .get("y")
        .or_else(|| obj.get("top"))
        .and_then(parse_i64_val);

    if let (Some(w), Some(h)) = (width, height) {
        if w > 0 && h > 0 {
            return Some(WindowGeometry {
                x: x.unwrap_or(0),
                y: y.unwrap_or(0),
                width: w,
                height: h,
            });
        }
    }
    if let (Some(l), Some(t), Some(r), Some(b)) = (
        obj.get("left").and_then(parse_i64_val),
        obj.get("top").and_then(parse_i64_val),
        obj.get("right").and_then(parse_i64_val),
        obj.get("bottom").and_then(parse_i64_val),
    ) {
        let w = r.saturating_sub(l);
        let h = b.saturating_sub(t);
        if w > 0 && h > 0 {
            return Some(WindowGeometry {
                x: l,
                y: t,
                width: w,
                height: h,
            });
        }
    }
    None
}

pub(crate) fn extract_geometry_from_json(obj: &Value) -> Option<WindowGeometry> {
    let mut visits = 0;
    extract_geometry_from_json_depth(obj, 0, &mut visits)
}

/// Parses X11/cua-driver compact geometry tokens like `800x600+10+20` or `1280x720-5+0`.
pub(crate) fn parse_geometry_from_text(text: &str) -> Option<WindowGeometry> {
    for token in text.split_whitespace() {
        let cleaned =
            token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '-');
        let Some((w_str, rest)) = cleaned.split_once('x') else {
            continue;
        };
        let Ok(width) = w_str.parse::<i64>() else {
            continue;
        };
        if width <= 0 {
            continue;
        }
        let Some(pos_x) = rest.find(['+', '-']) else {
            continue;
        };
        let Ok(height) = rest[..pos_x].parse::<i64>() else {
            continue;
        };
        if height <= 0 {
            continue;
        }
        let tail = &rest[pos_x..];
        let Some(pos_y_rel) = tail[1..].find(['+', '-']) else {
            continue;
        };
        let pos_y = pos_y_rel + 1;
        let Ok(x) = tail[..pos_y].parse::<i64>() else {
            continue;
        };
        let Ok(y) = tail[pos_y..].parse::<i64>() else {
            continue;
        };
        return Some(WindowGeometry {
            x,
            y,
            width,
            height,
        });
    }
    None
}

fn parse_quoted_title(line: &str) -> Option<String> {
    let start = line.find('"')?;
    let rest = &line[start + 1..];
    let end = rest.find('"')?;
    let title = rest[..end].trim();
    if title.is_empty() {
        None
    } else {
        Some(truncate_chars(title, MAX_TITLE_CHARS))
    }
}

fn parse_numeric_after_prefix(line: &str, prefix: &str) -> Option<u64> {
    let idx = line.find(prefix)?;
    let rest = &line[idx + prefix.len()..];
    if let Some(hex_rest) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        let hex: String = hex_rest
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        return if hex.is_empty() {
            None
        } else {
            u64::from_str_radix(&hex, 16).ok()
        };
    }
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn collect_payload_text(payload: &Value) -> String {
    if let Some(s) = payload.as_str() {
        return s.to_string();
    }
    let mut out = String::new();
    if let Some(arr) = payload.get("content").and_then(Value::as_array) {
        for block in arr {
            if let Some(t) = block.get("text").and_then(Value::as_str) {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(t);
            }
        }
    }
    out
}

fn signature_from_window_obj(win: &Value, mode: &str) -> FrameSignature {
    FrameSignature {
        pid: pick_u64_field(win, &["pid", "process_id", "processId"]),
        window_id: pick_u64_field(win, &["window_id", "windowId", "id", "hwnd"]),
        title: pick_str_field(win, &["title", "window_title", "name"])
            .map(|t| truncate_chars(&t, MAX_TITLE_CHARS)),
        geometry: extract_geometry_from_json(win),
        mode: mode.to_string(),
    }
}

fn signature_from_text_line(line: &str, mode: &str) -> FrameSignature {
    let wid = parse_numeric_after_prefix(line, "window_id=")
        .or_else(|| parse_numeric_after_prefix(line, "window_id: "));
    let pid = parse_numeric_after_prefix(line, "pid=")
        .or_else(|| parse_numeric_after_prefix(line, "(pid "));
    let title = parse_quoted_title(line);
    let geometry = parse_geometry_from_text(line);
    FrameSignature {
        pid,
        window_id: wid,
        title,
        geometry,
        mode: mode.to_string(),
    }
}

pub(super) fn select_target_window_signature(
    windows_payload: &Value,
    target_pid: Option<u64>,
    target_window_id: Option<u64>,
    mode: &str,
) -> Option<FrameSignature> {
    if let Some(mut wins) = extract_windows_array(windows_payload) {
        if let Some(wid) = target_window_id {
            wins.retain(|w| {
                pick_u64_field(w, &["window_id", "windowId", "id", "hwnd"]) == Some(wid)
            });
            if let Some(pid) = target_pid {
                wins.retain(|w| {
                    pick_u64_field(w, &["pid", "process_id", "processId"]) == Some(pid)
                });
            }
        } else if let Some(pid) = target_pid {
            wins.retain(|w| pick_u64_field(w, &["pid", "process_id", "processId"]) == Some(pid));
            if let Some(pos) = wins.iter().position(is_window_active) {
                return Some(signature_from_window_obj(&wins[pos], mode));
            }
        } else if let Some(pos) = wins.iter().position(is_window_active) {
            return Some(signature_from_window_obj(&wins[pos], mode));
        }
        return wins.first().map(|w| signature_from_window_obj(w, mode));
    }

    let text = collect_payload_text(windows_payload);
    let mut lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("Found ")
                && !l.starts_with("multi_instance_hint:")
                && !l.starts_with("[frame_id:")
        })
        .collect();
    if lines.is_empty() {
        return None;
    }
    let is_active_line = |l: &&&str| {
        let lc = l.to_ascii_lowercase();
        lc.contains("frontmost") || lc.contains("active") || lc.contains("focused")
    };
    if let Some(wid) = target_window_id {
        lines.retain(|l| {
            parse_numeric_after_prefix(l, "window_id=") == Some(wid)
                || parse_numeric_after_prefix(l, "window_id: ") == Some(wid)
        });
        if let Some(pid) = target_pid {
            lines.retain(|l| {
                parse_numeric_after_prefix(l, "pid=") == Some(pid)
                    || parse_numeric_after_prefix(l, "(pid ") == Some(pid)
            });
        }
    } else if let Some(pid) = target_pid {
        lines.retain(|l| {
            parse_numeric_after_prefix(l, "pid=") == Some(pid)
                || parse_numeric_after_prefix(l, "(pid ") == Some(pid)
        });
        if let Some(active) = lines.iter().find(is_active_line) {
            return Some(signature_from_text_line(active, mode));
        }
    } else if let Some(active) = lines.iter().find(is_active_line) {
        return Some(signature_from_text_line(active, mode));
    }
    lines.first().map(|l| signature_from_text_line(l, mode))
}

/// Extracts a canonical window/frame signature from a `desktop_observe` response.
pub(crate) fn extract_frame_signature(
    mode: &str,
    args: &Value,
    payload: &Value,
) -> Option<FrameSignature> {
    if is_mcp_tool_error(payload) {
        return None;
    }
    let arg_pid = pick_u64_field(args, &["pid"]);
    let arg_wid = pick_u64_field(args, &["window_id", "hwnd"]);

    if mode == "windows" {
        return select_target_window_signature(payload, arg_pid, arg_wid, mode);
    }

    // Try structured JSON first (either structuredContent or parsed first text block)
    let json_candidate = payload
        .get("structuredContent")
        .filter(|v| v.is_object())
        .cloned()
        .or_else(|| {
            let txt = collect_payload_text(payload);
            let trimmed = txt.trim();
            if trimmed.starts_with('{') {
                serde_json::from_str::<Value>(trimmed).ok()
            } else {
                None
            }
        });

    if let Some(ref obj) = json_candidate {
        let target_obj = obj.get("window").filter(|v| v.is_object()).unwrap_or(obj);
        let sig = FrameSignature {
            pid: pick_u64_field(target_obj, &["pid", "process_id", "processId"]).or(arg_pid),
            window_id: pick_u64_field(target_obj, &["window_id", "windowId", "id", "hwnd"])
                .or(arg_wid),
            title: pick_str_field(target_obj, &["title", "window_title", "name"])
                .map(|t| truncate_chars(&t, MAX_TITLE_CHARS)),
            geometry: extract_geometry_from_json(target_obj)
                .or_else(|| extract_geometry_from_json(obj)),
            mode: mode.to_string(),
        };
        return Some(sig);
    }

    let text = collect_payload_text(payload);
    let mut sig = FrameSignature {
        pid: arg_pid,
        window_id: arg_wid,
        title: None,
        geometry: None,
        mode: mode.to_string(),
    };
    for line in text.lines().take(8) {
        if sig.window_id.is_none() {
            sig.window_id = parse_numeric_after_prefix(line, "window_id=")
                .or_else(|| parse_numeric_after_prefix(line, "window_id: "));
        }
        if sig.pid.is_none() {
            sig.pid = parse_numeric_after_prefix(line, "pid=")
                .or_else(|| parse_numeric_after_prefix(line, "(pid "));
        }
        if sig.title.is_none() {
            sig.title = parse_quoted_title(line);
        }
        if sig.geometry.is_none() {
            sig.geometry = parse_geometry_from_text(line);
        }
    }
    Some(sig)
}
