use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::takeover::now_epoch_ms;
use super::window_select::{extract_windows_array, is_mcp_tool_error, is_window_active};
use super::CuaClient;

const MAX_STORED_FRAMES: usize = 64;
const MAX_TITLE_CHARS: usize = 256;
const MAX_ECHOED_FRAME_ID_CHARS: usize = 64;
const FRAME_VERIFY_TIMEOUT_MS: u64 = 500;
const FNV1A_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV1A_PRIME: u64 = 0x100000001b3;

fn is_valid_frame_id(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("frm_") else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WindowGeometry {
    pub x: i64,
    pub y: i64,
    pub width: i64,
    pub height: i64,
}

impl WindowGeometry {
    pub fn format_compact(self) -> String {
        let sx = if self.x >= 0 {
            format!("+{}", self.x)
        } else {
            self.x.to_string()
        };
        let sy = if self.y >= 0 {
            format!("+{}", self.y)
        } else {
            self.y.to_string()
        };
        format!("{}x{}{}{}", self.width, self.height, sx, sy)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrameSignature {
    pub pid: Option<u64>,
    pub window_id: Option<u64>,
    pub title: Option<String>,
    pub geometry: Option<WindowGeometry>,
    pub mode: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ObservedFrame {
    pub frame_id: String,
    pub signature: FrameSignature,
    pub captured_at_ms: u64,
}

#[derive(Clone, Default)]
pub(crate) struct FrameFenceStore {
    inner: Arc<Mutex<VecDeque<ObservedFrame>>>,
}

impl FrameFenceStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STORED_FRAMES))),
        }
    }

    pub fn record(&self, signature: FrameSignature) -> ObservedFrame {
        let frame_id = compute_frame_id(&signature);
        let entry = ObservedFrame {
            frame_id,
            signature,
            captured_at_ms: now_epoch_ms(),
        };
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|f| f.frame_id != entry.frame_id);
        if guard.len() >= MAX_STORED_FRAMES {
            guard.pop_front();
        }
        guard.push_back(entry.clone());
        entry
    }

    pub fn get(&self, frame_id: &str) -> Option<ObservedFrame> {
        let key = frame_id.trim();
        if key.is_empty() {
            return None;
        }
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.iter().rev().find(|f| f.frame_id == key).cloned()
    }
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn fnv1a_field(hash: u64, tag: &str, val: &str) -> u64 {
    let h = fnv1a_update(hash, tag.as_bytes());
    let h = fnv1a_update(h, b"=");
    let h = fnv1a_update(h, val.as_bytes());
    fnv1a_update(h, b"\n")
}

/// Deterministic, zero-dependency 64-bit FNV-1a digest of window identity + geometry.
pub(crate) fn compute_frame_id(sig: &FrameSignature) -> String {
    let mut h = FNV1A_OFFSET_BASIS;
    if let Some(wid) = sig.window_id {
        h = fnv1a_field(h, "wid", &wid.to_string());
    }
    if let Some(pid) = sig.pid {
        h = fnv1a_field(h, "pid", &pid.to_string());
    }
    if let Some(ref title) = sig.title {
        let norm = title.trim().to_lowercase();
        if !norm.is_empty() {
            h = fnv1a_field(h, "title", &norm);
        }
    }
    if let Some(g) = sig.geometry {
        h = fnv1a_field(h, "geom", &g.format_compact());
    }
    if sig.window_id.is_none() && sig.pid.is_none() && sig.title.is_none() && sig.geometry.is_none()
    {
        h = fnv1a_field(h, "mode", &sig.mode);
    }
    format!("frm_{h:016x}")
}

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

fn pick_u64_field(obj: &Value, keys: &[&str]) -> Option<u64> {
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

pub(crate) fn extract_geometry_from_json(obj: &Value) -> Option<WindowGeometry> {
    for nested_key in ["bounds", "frame", "rect", "geometry", "window_bounds"] {
        if let Some(sub) = obj.get(nested_key) {
            if let Some(g) = extract_geometry_from_json(sub) {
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

fn select_target_window_signature(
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

/// Attaches `frame_id` to top-level JSON, `structuredContent` (if object), JSON-object
/// text blocks, and plain-text blocks (`[frame_id: frm_...]`) so all MCP callers see it.
pub(crate) fn attach_frame_id(payload: &mut Value, frame_id: &str, prepend_text_tag: bool) {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("frame_id".into(), json!(frame_id));
        if let Some(sc) = obj
            .get_mut("structuredContent")
            .and_then(Value::as_object_mut)
        {
            sc.insert("frame_id".into(), json!(frame_id));
        }
    }
    let tag = format!("[frame_id: {frame_id}]");
    if let Some(arr) = payload.get_mut("content").and_then(Value::as_array_mut) {
        if let Some(first_text) = arr.iter_mut().find(|b| {
            b.get("type").and_then(Value::as_str) == Some("text")
                && b.get("text").and_then(Value::as_str).is_some()
        }) {
            if let Some(existing) = first_text.get("text").and_then(Value::as_str) {
                let trimmed = existing.trim();
                if trimmed.starts_with('{') {
                    if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
                        if let Some(obj) = parsed.as_object_mut() {
                            obj.insert("frame_id".into(), json!(frame_id));
                            if let Ok(serialized) = serde_json::to_string(&parsed) {
                                first_text["text"] = Value::String(serialized);
                            }
                        }
                    }
                } else if prepend_text_tag
                    && !existing.contains("[frame_id:")
                    && !trimmed.starts_with('[')
                {
                    first_text["text"] = Value::String(format!("{tag}\n{existing}"));
                }
            }
        }
    }
}

fn stale_frame_error(
    expected_frame_id: &str,
    current_frame_id: Option<&str>,
    reason: String,
    expected_geometry: Option<WindowGeometry>,
    current_geometry: Option<WindowGeometry>,
    frame_age_ms: Option<u64>,
) -> Value {
    let safe_expected = truncate_chars(expected_frame_id, MAX_ECHOED_FRAME_ID_CHARS);
    let mut obj = serde_json::Map::new();
    obj.insert("ok".into(), json!(false));
    obj.insert("stale_frame".into(), json!(true));
    obj.insert("expected_frame_id".into(), json!(safe_expected));
    if let Some(cur) = current_frame_id {
        obj.insert("current_frame_id".into(), json!(cur));
    }
    obj.insert("reason".into(), json!(reason));
    if let Some(eg) = expected_geometry {
        obj.insert("expected_geometry".into(), json!(eg.format_compact()));
    }
    if let Some(cg) = current_geometry {
        obj.insert("current_geometry".into(), json!(cg.format_compact()));
    }
    if let Some(age) = frame_age_ms {
        obj.insert("frame_age_ms".into(), json!(age));
    }
    obj.insert(
        "hint".into(),
        json!("Target window moved, resized, or changed since observation. Call desktop_observe(mode='hybrid') to obtain a fresh frame_id."),
    );
    Value::Object(obj)
}

/// Verifies an `expected_frame_id` action envelope against live `list_windows` state.
/// Fails closed on malformed IDs, observe errors, missing target window, missing live geometry/title,
/// or changed geometry/title/window_id.
pub(crate) fn verify_expected_frame(
    expected_frame_id: &str,
    stored: Option<&ObservedFrame>,
    windows_payload: &Value,
    target_pid: Option<u64>,
    target_window_id: Option<u64>,
) -> Result<(), Value> {
    let expected = expected_frame_id.trim();
    if !is_valid_frame_id(expected) {
        return Err(stale_frame_error(
            expected,
            None,
            "invalid expected_frame_id format (expected frm_<16-hex> from desktop_observe)"
                .to_string(),
            None,
            None,
            None,
        ));
    }
    let stored_age = stored.map(|s| now_epoch_ms().saturating_sub(s.captured_at_ms));
    if is_mcp_tool_error(windows_payload) {
        return Err(stale_frame_error(
            expected,
            None,
            "could not verify live window state (list_windows returned an error)".to_string(),
            stored.and_then(|s| s.signature.geometry),
            None,
            stored_age,
        ));
    }

    let eff_wid = target_window_id.or_else(|| stored.and_then(|s| s.signature.window_id));
    let eff_pid = target_pid.or_else(|| stored.and_then(|s| s.signature.pid));

    let Some(live_sig) =
        select_target_window_signature(windows_payload, eff_pid, eff_wid, "windows")
    else {
        return Err(stale_frame_error(
            expected,
            None,
            "target window no longer exists in live window list".to_string(),
            stored.and_then(|s| s.signature.geometry),
            None,
            stored_age,
        ));
    };

    let current_id = compute_frame_id(&live_sig);
    if current_id == expected {
        return Ok(());
    }

    if let Some(base) = stored {
        let mut drift_reasons: Vec<String> = Vec::new();
        let mut matched_fields: usize = 0;

        match (base.signature.window_id, live_sig.window_id) {
            (Some(ew), Some(cw)) if ew != cw => {
                drift_reasons.push(format!("window_id changed from {ew} to {cw}"));
            }
            (Some(_), Some(_)) => matched_fields += 1,
            _ => {}
        }
        match (base.signature.pid, live_sig.pid) {
            (Some(ep), Some(cp)) if ep != cp => {
                drift_reasons.push(format!("pid changed from {ep} to {cp}"));
            }
            (Some(_), Some(_)) => matched_fields += 1,
            _ => {}
        }
        match (&base.signature.title, &live_sig.title) {
            (Some(et), Some(ct)) if !et.trim().eq_ignore_ascii_case(ct.trim()) => {
                drift_reasons.push(format!("window title changed from '{et}' to '{ct}'"));
            }
            (Some(_), Some(_)) => matched_fields += 1,
            (Some(_), None) => {
                drift_reasons.push("live window title missing during verification".to_string());
            }
            _ => {}
        }
        match (base.signature.geometry, live_sig.geometry) {
            (Some(eg), Some(cg)) if eg != cg => {
                drift_reasons.push(format!(
                    "window geometry changed from {} to {}",
                    eg.format_compact(),
                    cg.format_compact()
                ));
            }
            (Some(_), Some(_)) => matched_fields += 1,
            (Some(_), None) => {
                drift_reasons.push("live window geometry missing during verification".to_string());
            }
            _ => {}
        }
        if drift_reasons.is_empty() && matched_fields > 0 {
            // Baseline observation lacked a field (e.g., geometry omitted in get_window_state)
            // while every field present in the baseline was also verified present & equal live.
            return Ok(());
        }
        let reason = if drift_reasons.is_empty() {
            format!("frame_id mismatch (expected {expected}, live {current_id})")
        } else {
            drift_reasons.join("; ")
        };
        return Err(stale_frame_error(
            expected,
            Some(&current_id),
            reason,
            base.signature.geometry,
            live_sig.geometry,
            stored_age,
        ));
    }

    Err(stale_frame_error(
        expected,
        Some(&current_id),
        format!("frame_id mismatch (expected {expected}, live {current_id})"),
        None,
        live_sig.geometry,
        None,
    ))
}

impl CuaClient {
    pub(super) fn record_and_tag_frame(&self, mode: &str, args: &Value, mut res: Value) -> Value {
        if !matches!(mode, "windows" | "window" | "hybrid" | "desktop") {
            return res;
        }
        if let Some(sig) = extract_frame_signature(mode, args, &res) {
            let entry = self.frame_fence.record(sig);
            attach_frame_id(&mut res, &entry.frame_id, true);
        }
        res
    }

    pub(super) async fn check_expected_frame(&self, args: &Value) -> Option<Value> {
        let raw_val = args.get("expected_frame_id")?;
        if raw_val.is_null() {
            return None;
        }
        let Some(raw_str) = raw_val.as_str() else {
            return Some(stale_frame_error(
                "",
                None,
                "expected_frame_id must be a string (frm_<16-hex> from desktop_observe)"
                    .to_string(),
                None,
                None,
                None,
            ));
        };
        let expected = raw_str.trim();
        if !is_valid_frame_id(expected) {
            return Some(stale_frame_error(
                expected,
                None,
                "invalid expected_frame_id format (expected frm_<16-hex> from desktop_observe)"
                    .to_string(),
                None,
                None,
                None,
            ));
        }
        let stored = self.frame_fence.get(expected);
        let target_pid = pick_u64_field(args, &["pid"]);
        let target_wid = pick_u64_field(args, &["window_id", "hwnd", "window"]);
        let mut p = serde_json::Map::new();
        if let Some(s) = args.get("session").filter(|v| !v.is_null()) {
            p.insert("session".into(), s.clone());
        }
        let probe = tokio::time::timeout(
            Duration::from_millis(FRAME_VERIFY_TIMEOUT_MS),
            self.call_tool("list_windows", Value::Object(p)),
        )
        .await;
        match probe {
            Ok(Ok(windows_payload)) => verify_expected_frame(
                expected,
                stored.as_ref(),
                &windows_payload,
                target_pid,
                target_wid,
            )
            .err(),
            Ok(Err(err)) => Some(stale_frame_error(
                expected,
                None,
                format!("could not verify expected_frame_id '{expected}' because list_windows failed ({err})"),
                stored.as_ref().and_then(|s| s.signature.geometry),
                None,
                stored.as_ref().map(|s| now_epoch_ms().saturating_sub(s.captured_at_ms)),
            )),
            Err(_) => Some(stale_frame_error(
                expected,
                None,
                format!(
                    "could not verify expected_frame_id '{expected}' (list_windows timed out after {FRAME_VERIFY_TIMEOUT_MS}ms)"
                ),
                stored.as_ref().and_then(|s| s.signature.geometry),
                None,
                stored.as_ref().map(|s| now_epoch_ms().saturating_sub(s.captured_at_ms)),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_frame_id_changes_when_window_moves_or_resizes() {
        let base = FrameSignature {
            pid: Some(1234),
            window_id: Some(9001),
            title: Some("Editor".to_string()),
            geometry: Some(WindowGeometry {
                x: 100,
                y: 200,
                width: 800,
                height: 600,
            }),
            mode: "hybrid".to_string(),
        };
        let same = base.clone();
        let moved = FrameSignature {
            geometry: Some(WindowGeometry {
                x: 140,
                y: 200,
                width: 800,
                height: 600,
            }),
            ..base.clone()
        };
        let id1 = compute_frame_id(&base);
        let id2 = compute_frame_id(&same);
        let id3 = compute_frame_id(&moved);
        assert!(id1.starts_with("frm_"));
        assert_eq!(id1.len(), 20);
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
    }

    #[test]
    fn parses_x11_and_json_window_geometry() {
        assert_eq!(
            parse_geometry_from_text("window_id=42 pid=99 \"Docs\" 1280x720+10-20 app=chrome"),
            Some(WindowGeometry {
                x: 10,
                y: -20,
                width: 1280,
                height: 720,
            })
        );
        assert_eq!(
            extract_geometry_from_json(&json!({
                "bounds": {"x": 50, "y": 60, "width": 1000, "height": 500}
            })),
            Some(WindowGeometry {
                x: 50,
                y: 60,
                width: 1000,
                height: 500,
            })
        );
    }

    #[test]
    fn verify_expected_frame_passes_on_unchanged_window_and_rejects_shifted_window() {
        let store = FrameFenceStore::new();
        let obs_payload = json!({
            "content": [{
                "type": "text",
                "text": "window_id=501 pid=42 \"Settings\" 800x600+0+0"
            }]
        });
        let sig = extract_frame_signature(
            "hybrid",
            &json!({"pid": 42, "window_id": 501}),
            &obs_payload,
        )
        .expect("signature");
        let recorded = store.record(sig);

        let same_windows = json!({
            "content": [{
                "type": "text",
                "text": json!({"windows": [{"pid": 42, "window_id": 501, "title": "Settings", "bounds": {"x": 0, "y": 0, "width": 800, "height": 600}}]}).to_string()
            }]
        });
        assert!(verify_expected_frame(
            &recorded.frame_id,
            store.get(&recorded.frame_id).as_ref(),
            &same_windows,
            Some(42),
            Some(501)
        )
        .is_ok());

        let moved_windows = json!({
            "content": [{
                "type": "text",
                "text": json!({"windows": [{"pid": 42, "window_id": 501, "title": "Settings", "bounds": {"x": 120, "y": 40, "width": 800, "height": 600}}]}).to_string()
            }]
        });
        let err = verify_expected_frame(
            &recorded.frame_id,
            store.get(&recorded.frame_id).as_ref(),
            &moved_windows,
            Some(42),
            Some(501),
        )
        .expect_err("shifted window must fail closed");
        assert_eq!(err["ok"], json!(false));
        assert_eq!(err["stale_frame"], json!(true));
        assert_eq!(err["expected_geometry"], json!("800x600+0+0"));
        assert_eq!(err["current_geometry"], json!("800x600+120+40"));
    }

    #[test]
    fn verify_expected_frame_fails_closed_on_unknown_frame_or_missing_window() {
        let windows = json!({
            "content": [{
                "type": "text",
                "text": json!({"windows": [{"pid": 42, "window_id": 501, "title": "Settings", "bounds": {"x": 0, "y": 0, "width": 800, "height": 600}}]}).to_string()
            }]
        });
        let err =
            verify_expected_frame("frm_0000000000000000", None, &windows, Some(42), Some(501))
                .expect_err("unknown frame_id must fail closed");
        assert_eq!(err["stale_frame"], json!(true));

        let empty = json!({"content": [{"type": "text", "text": "{\"windows\": []}"}]});
        let missing =
            verify_expected_frame("frm_0000000000000000", None, &empty, Some(42), Some(501))
                .expect_err("missing window must fail closed");
        assert_eq!(missing["stale_frame"], json!(true));
    }
}
