use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::takeover::now_epoch_ms;
use super::window_select::is_mcp_tool_error;
use super::CuaClient;

#[path = "frame_fence_parse.rs"]
mod frame_fence_parse;

#[cfg(test)]
#[path = "frame_fence_tests.rs"]
mod tests;

pub(crate) use frame_fence_parse::extract_frame_signature;
#[cfg(test)]
pub(crate) use frame_fence_parse::{extract_geometry_from_json, parse_geometry_from_text};
use frame_fence_parse::{pick_u64_field, select_target_window_signature};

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
    let mut has_title = false;
    if let Some(wid) = sig.window_id {
        h = fnv1a_field(h, "wid", &wid.to_string());
    }
    if let Some(pid) = sig.pid {
        h = fnv1a_field(h, "pid", &pid.to_string());
    }
    if let Some(ref title) = sig.title {
        let norm = title.trim().to_lowercase();
        if !norm.is_empty() {
            has_title = true;
            h = fnv1a_field(h, "title", &norm);
        }
    }
    if let Some(g) = sig.geometry {
        h = fnv1a_field(h, "geom", &g.format_compact());
    }
    if sig.window_id.is_none() && sig.pid.is_none() && !has_title && sig.geometry.is_none() {
        h = fnv1a_field(h, "mode", &sig.mode);
    }
    format!("frm_{h:016x}")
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
