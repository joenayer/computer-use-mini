use super::super::act_cdp_classify::{
    ensure_frame_cdp_not_dialog_blocked, format_frame_dialog_blocked_error, is_dialog_opened,
};
use super::super::cdp::{is_cdp_timeout_error, ActiveProfile, TabSession};
use super::super::snapshot::extract_cross_origin_cdp_frames;
use super::super::{dom_js, BrowserEngine};
use super::StepCtx;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;

const MICRO_STATE_JS: &str = "(() => ({ url: location.href, title: document.title, dom_len: (document.body ? (document.body.textContent || '').length : 0) + document.getElementsByTagName('*').length }))()";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::browser) struct MicroState {
    pub url: String,
    pub title: String,
    pub dom_len: Option<u64>,
}

pub(in crate::browser) fn is_mutating_action(action: &str) -> bool {
    matches!(
        action,
        "click"
            | "double_click"
            | "right_click"
            | "fill"
            | "type"
            | "press_key"
            | "select"
            | "submit"
            | "drag"
            | "upload"
            | "navigate"
            | "dialog"
    )
}

pub(in crate::browser) fn steps_are_mutating(steps: &[Value]) -> bool {
    steps.iter().any(|s| {
        s.get("action")
            .and_then(|v| v.as_str())
            .is_some_and(is_mutating_action)
    })
}

pub(in crate::browser) fn compute_micro_delta(
    before: &MicroState,
    after: &MicroState,
    dialog: Option<&Value>,
) -> Value {
    let url_changed = !before.url.is_empty() && !after.url.is_empty() && before.url != after.url;
    let title_changed = before.title != after.title;
    let dom_delta = match (before.dom_len, after.dom_len) {
        (Some(b), Some(a)) if a != b => Some(a as i128 - b as i128),
        _ => None,
    };

    let mut obj = serde_json::Map::new();
    let mut parts: Vec<String> = Vec::new();
    let mut changed = false;

    if url_changed {
        changed = true;
        obj.insert("url_changed".into(), json!(true));
        obj.insert("new_url".into(), json!(after.url));
        parts.push(format!("url->{}", after.url));
    }
    if title_changed {
        changed = true;
        obj.insert("title_changed".into(), json!(true));
        obj.insert("new_title".into(), json!(after.title));
        parts.push("title changed".to_string());
    }
    if let Some(diff) = dom_delta {
        changed = true;
        let clamped = diff.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        obj.insert("dom_changed".into(), json!(true));
        obj.insert("dom_delta".into(), json!(clamped));
        if clamped >= 0 {
            parts.push(format!("dom +{clamped}"));
        } else {
            parts.push(format!("dom {clamped}"));
        }
    }
    if let Some(dlg) = dialog {
        changed = true;
        let dlg_type = dlg
            .get("type")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let dlg_msg: String = dlg
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(120)
            .collect();
        obj.insert(
            "dialog".into(),
            json!({"type": dlg_type, "message": dlg_msg}),
        );
        parts.push(format!("dialog({dlg_type}): {dlg_msg}"));
    }

    obj.insert("changed".into(), json!(changed));
    let summary = if parts.is_empty() {
        "no_change".to_string()
    } else {
        parts.join("; ")
    };
    obj.insert("summary".into(), json!(summary));
    Value::Object(obj)
}

pub(in crate::browser) fn parse_cdp_frame_ref(raw_ref: &str) -> (Option<usize>, String) {
    let trimmed = raw_ref.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim();
    if let Some(rest) = inner.strip_prefix('f').or_else(|| inner.strip_prefix('F')) {
        if let Some((fid_str, local)) = rest.split_once(':') {
            let local_trimmed = local.trim();
            if !fid_str.is_empty()
                && fid_str.bytes().all(|b| b.is_ascii_digit())
                && !local_trimmed.is_empty()
            {
                if let Ok(fid) = fid_str.parse::<usize>() {
                    return (
                        if fid > 0 { Some(fid) } else { None },
                        local_trimmed.to_string(),
                    );
                }
            }
        }
    }
    (None, inner.to_string())
}

pub(in crate::browser) fn resolve_step_target_js(step: &Value) -> Result<(Option<usize>, String)> {
    if let Some(raw_ref) = step.get("ref").and_then(|v| v.as_str()) {
        let (frame_idx, local_ref) = parse_cdp_frame_ref(raw_ref);
        if let Ok(num) = local_ref.parse::<u64>() {
            let mut local_step = step.clone();
            local_step["ref"] = json!(num);
            return Ok((frame_idx, dom_js::target_entry_js(&local_step)?));
        }
        if frame_idx.is_some() {
            anyhow::bail!("invalid frame-scoped ref '{raw_ref}': expected f<frame>:<number>");
        }
        return Ok((None, dom_js::target_entry_js(step)?));
    }
    Ok((None, dom_js::target_entry_js(step)?))
}

impl BrowserEngine {
    pub(in crate::browser) async fn capture_micro_state(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
    ) -> Option<MicroState> {
        if sess
            .pending_dialog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return None;
        }
        let res = self
            .call_tab_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                "Runtime.evaluate",
                json!({"expression": MICRO_STATE_JS, "returnByValue": true}),
            )
            .await
            .ok()?;
        if is_dialog_opened(&res) {
            return None;
        }
        let val = res.pointer("/result/value")?;
        Some(MicroState {
            url: val["url"].as_str().unwrap_or("").to_string(),
            title: val["title"].as_str().unwrap_or("").to_string(),
            dom_len: val["dom_len"].as_u64(),
        })
    }

    async fn call_frame_cdp_dialog_aware(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        frame_idx: usize,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Err(format_frame_dialog_blocked_error(frame_idx, Some(&dlg)));
        }
        let res = match self
            .call_tab_cdp_dialog_aware(profile, tab_id, sess, method, params)
            .await
        {
            Ok(v) => v,
            Err(e) if is_cdp_timeout_error(&e) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Err(format_frame_dialog_blocked_error(frame_idx, Some(&dlg)));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let live = is_dialog_opened(&res)
            .then(|| sess.pending_dialog_snapshot())
            .flatten();
        ensure_frame_cdp_not_dialog_blocked(frame_idx, &res, live.as_ref())?;
        Ok(res)
    }

    pub(in crate::browser) async fn resolve_cdp_frame_context(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        frame_idx: usize,
    ) -> Result<(i64, (f64, f64))> {
        let tree = self
            .call_frame_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                frame_idx,
                "Page.getFrameTree",
                json!({}),
            )
            .await
            .map_err(|e| match e.to_string().starts_with("dialog_blocked:") {
                true => e,
                false => {
                    anyhow!("frame_lookup_failed: Page.getFrameTree failed for f{frame_idx}: {e}")
                }
            })?;
        let frames = extract_cross_origin_cdp_frames(&tree, "");
        let Some((fid, _)) = frames.get(frame_idx.saturating_sub(1)) else {
            return Err(anyhow!(
                "frame_not_found: cross-origin frame f{frame_idx} is no longer available (active: {})",
                frames.len()
            ));
        };
        let world = self
            .call_frame_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                frame_idx,
                "Page.createIsolatedWorld",
                json!({"frameId": fid, "worldName": "mini_mcp_snap"}),
            )
            .await
            .map_err(|e| match e.to_string().starts_with("dialog_blocked:") {
                true => e,
                false => anyhow!("frame_world_error: frame f{frame_idx} ({fid}): {e}"),
            })?;
        let cid = world["executionContextId"].as_i64().ok_or_else(|| {
            anyhow!("frame_world_error: missing executionContextId for f{frame_idx}")
        })?;
        let offset = self
            .resolve_frame_offset(profile, tab_id, sess, fid)
            .await
            .unwrap_or((0.0, 0.0));
        Ok((cid, offset))
    }

    async fn resolve_frame_offset(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        fid: &str,
    ) -> Option<(f64, f64)> {
        if sess.pending_dialog_snapshot().is_some() {
            return None;
        }
        let owner = self
            .call_tab_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                "DOM.getFrameOwner",
                json!({"frameId": fid}),
            )
            .await
            .ok()
            .filter(|v| !is_dialog_opened(v))?;
        let bnid = owner["backendNodeId"].as_i64()?;
        let quads = self
            .call_tab_cdp_dialog_aware(
                profile,
                tab_id,
                sess,
                "DOM.getContentQuads",
                json!({"backendNodeId": bnid}),
            )
            .await
            .ok()
            .filter(|v| !is_dialog_opened(v))?;
        let q = quads.pointer("/quads/0")?.as_array()?;
        Some((q.first()?.as_f64()?, q.get(1)?.as_f64()?))
    }

    pub(super) async fn format_wait_for_timeout_error(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        timeout_ms: u64,
        condition_desc: &str,
    ) -> anyhow::Error {
        let diag = self
            .eval_in_ctx(ctx, sess, dom_js::READY_STATE_JS)
            .await
            .ok()
            .and_then(|r| r.pointer("/result/value").cloned());
        let cur_url = diag
            .as_ref()
            .and_then(|d| d.get("url"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let cur_title = diag
            .as_ref()
            .and_then(|d| d.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ready_state = diag
            .as_ref()
            .and_then(|d| d.get("readyState"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let status = if ready_state == "complete" {
            "complete"
        } else if ready_state == "unknown" {
            "unknown"
        } else {
            "loading"
        };
        anyhow!(
            "wait_for timed out after {timeout_ms}ms waiting for {condition_desc} (url={cur_url}, title={cur_title:?}, status={status}, ready_state={ready_state})"
        )
    }
}
