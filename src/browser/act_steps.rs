use super::act_cdp_ops::{
    build_wait_for_probe_js, classify_locate_result, classify_select_result,
    classify_text_focus_result, LocateOutcome, SelectOutcome, TextFocusOutcome,
    BLOCKER_CLEAR_POLL_MS,
};
use super::autowait::{format_step_error, selector_autowait_timeout_ms, SELECTOR_AUTOWAIT_POLL_MS};
use super::cdp::{ActiveProfile, TabSession};
use super::snapshot::extract_cross_origin_cdp_frames;
use super::{dom_js, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const MICRO_STATE_JS: &str = "(() => ({ url: location.href, title: document.title, dom_len: (document.body ? (document.body.textContent || '').length : 0) + document.getElementsByTagName('*').length }))()";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MicroState {
    pub url: String,
    pub title: String,
    pub dom_len: Option<u64>,
}

pub(super) fn is_mutating_action(action: &str) -> bool {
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

pub(super) fn steps_are_mutating(steps: &[Value]) -> bool {
    steps.iter().any(|s| {
        s.get("action")
            .and_then(|v| v.as_str())
            .is_some_and(is_mutating_action)
    })
}

pub(super) fn compute_micro_delta(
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
        obj.insert("dom_changed".into(), json!(true));
        obj.insert("dom_delta".into(), json!(diff as i64));
        if diff >= 0 {
            parts.push(format!("dom +{diff}"));
        } else {
            parts.push(format!("dom {diff}"));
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

const SUPPORTED_BROWSER_ACTIONS: &str = "click, double_click, right_click, hover, drag, fill, type, press_key, select, upload, dialog, scroll, wait_ms, navigate, wait_for, emulate, block_urls";

pub(super) fn is_retryable_actionability_block(blocked: &Value) -> bool {
    blocked.get("ok").and_then(|v| v.as_bool()) == Some(false)
        && (blocked.get("disabled").and_then(|v| v.as_bool()) == Some(true)
            || blocked.get("occluded").and_then(|v| v.as_bool()) == Some(true))
}

pub(super) fn parse_cdp_frame_ref(raw_ref: &str) -> (Option<usize>, String) {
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

pub(super) fn resolve_step_target_js(step: &Value) -> Result<(Option<usize>, String)> {
    if let Some(raw_ref) = step.get("ref").and_then(|v| v.as_str()) {
        let (frame_idx, local_ref) = parse_cdp_frame_ref(raw_ref);
        if let Ok(num) = local_ref.parse::<u64>() {
            let mut local_step = step.clone();
            local_step["ref"] = json!(num);
            return Ok((frame_idx, dom_js::target_entry_js(&local_step)?));
        }
        return Ok((frame_idx, dom_js::target_entry_js(step)?));
    }
    Ok((None, dom_js::target_entry_js(step)?))
}

pub(super) struct StepCtx<'a> {
    pub(super) profile: &'a ActiveProfile,
    pub(super) tab_id: &'a str,
    pub(super) step: &'a Value,
    pub(super) idx: usize,
    pub(super) total_steps: usize,
    pub(super) target_entry_js: String,
    pub(super) autowait_ms: Option<u64>,
    pub(super) frame_context_id: Option<i64>,
    pub(super) frame_offset: (f64, f64),
}

impl<'a> StepCtx<'a> {
    pub(super) fn autowait_deadline(&self) -> Option<tokio::time::Instant> {
        self.autowait_ms
            .filter(|&ms| ms > 0)
            .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms))
    }

    pub(super) fn err(&self, action: &str, err: anyhow::Error) -> anyhow::Error {
        format_step_error(self.idx, self.total_steps, action, self.step, err)
    }
}

impl BrowserEngine {
    pub(super) async fn capture_micro_state(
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
        if res.get("dialog_opened").is_some() {
            return None;
        }
        let val = res.pointer("/result/value")?;
        Some(MicroState {
            url: val["url"].as_str().unwrap_or("").to_string(),
            title: val["title"].as_str().unwrap_or("").to_string(),
            dom_len: val["dom_len"].as_u64(),
        })
    }

    pub(super) async fn resolve_cdp_frame_context(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        frame_idx: usize,
    ) -> Result<(i64, (f64, f64))> {
        let tree = self
            .call_tab_cdp(profile, tab_id, sess, "Page.getFrameTree", json!({}))
            .await
            .map_err(|e| {
                anyhow!("frame_lookup_failed: Page.getFrameTree failed for f{frame_idx}: {e}")
            })?;
        let frames = extract_cross_origin_cdp_frames(&tree, "");
        let Some((fid, _)) = frames.get(frame_idx.saturating_sub(1)) else {
            return Err(anyhow!(
                "frame_not_found: cross-origin frame f{frame_idx} is no longer available (active: {})",
                frames.len()
            ));
        };
        let world = self
            .call_tab_cdp(
                profile,
                tab_id,
                sess,
                "Page.createIsolatedWorld",
                json!({"frameId": fid, "worldName": "mini_mcp_snap"}),
            )
            .await
            .map_err(|e| anyhow!("frame_world_error: frame f{frame_idx} ({fid}): {e}"))?;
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
        let owner = self
            .call_tab_cdp(
                profile,
                tab_id,
                sess,
                "DOM.getFrameOwner",
                json!({"frameId": fid}),
            )
            .await
            .ok()?;
        let bnid = owner["backendNodeId"].as_i64()?;
        let quads = self
            .call_tab_cdp(
                profile,
                tab_id,
                sess,
                "DOM.getContentQuads",
                json!({"backendNodeId": bnid}),
            )
            .await
            .ok()?;
        let q = quads.pointer("/quads/0")?.as_array()?;
        Some((q.first()?.as_f64()?, q.get(1)?.as_f64()?))
    }

    pub(super) async fn eval_in_ctx(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        expression: &str,
    ) -> Result<Value> {
        if let Some(cid) = ctx.frame_context_id {
            let p = json!({"expression": expression, "contextId": cid, "returnByValue": true});
            self.call_tab_cdp_dialog_aware(ctx.profile, ctx.tab_id, sess, "Runtime.evaluate", p)
                .await
        } else {
            self.eval_dialog_aware(ctx, sess, expression, true).await
        }
    }

    pub(super) async fn execute_cdp_step(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        step: &Value,
        args: &Value,
        step_pos: (usize, usize),
    ) -> Result<Value> {
        let action = step
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("step missing 'action'"))?;
        let (frame_idx, target_entry_js) = resolve_step_target_js(step)?;
        let (frame_context_id, frame_offset) = if let Some(fidx) = frame_idx {
            let (cid, off) = self
                .resolve_cdp_frame_context(profile, tab_id, sess, fidx)
                .await
                .map_err(|e| format_step_error(step_pos.0, step_pos.1, action, step, e))?;
            (Some(cid), off)
        } else {
            (None, (0.0, 0.0))
        };
        let ctx = StepCtx {
            profile,
            tab_id,
            step,
            idx: step_pos.0,
            total_steps: step_pos.1,
            target_entry_js,
            autowait_ms: selector_autowait_timeout_ms(action, step, args),
            frame_context_id,
            frame_offset,
        };

        match action {
            "click" | "double_click" | "right_click" | "hover" => {
                self.step_pointer(&ctx, sess, action).await
            }
            "drag" => self.step_drag(&ctx, sess).await,
            "fill" | "type" => self.step_text_input(&ctx, sess, action).await,
            "press_key" => self.step_press_key(&ctx, sess).await,
            "select" => self.step_select(&ctx, sess).await,
            "upload" => self.step_upload(&ctx, sess).await,
            "dialog" => self.step_dialog(&ctx, sess).await,
            "scroll" => self.step_scroll(&ctx, sess).await,
            "wait_ms" => self.step_wait_ms(step).await,
            "navigate" => self.step_navigate(&ctx, sess).await,
            "wait_for" => self.step_wait_for(&ctx, sess).await,
            "emulate" => self.step_emulate(&ctx, sess).await,
            "block_urls" => self.step_block_urls(&ctx, sess).await,
            other => Err(anyhow!(
                "unknown browser action '{other}'; supported: {SUPPORTED_BROWSER_ACTIONS}"
            )),
        }
    }

    async fn step_pointer(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        action: &str,
    ) -> Result<Value> {
        let force = action == "hover"
            || ctx
                .step
                .get("force")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        let coords: Option<(f64, f64)> = if let (Some(x), Some(y)) = (
            ctx.step.get("x").and_then(|v| v.as_f64()),
            ctx.step.get("y").and_then(|v| v.as_f64()),
        ) {
            Some((x, y))
        } else {
            let locate_js = dom_js::locate_element_center_js(&ctx.target_entry_js, force);
            let deadline = ctx.autowait_deadline();
            loop {
                let res = self.eval_in_ctx(ctx, sess, &locate_js).await?;
                if res.get("dialog_opened").is_some() {
                    break None;
                }
                if let Some(exc) = res.get("exceptionDetails") {
                    return Err(ctx.err(action, anyhow!("locate failed: {exc}")));
                }
                if let Some(pt) = res.pointer("/result/value").filter(|v| !v.is_null()) {
                    match classify_locate_result(action, pt, ctx.frame_offset)
                        .map_err(|e| ctx.err(action, e))?
                    {
                        LocateOutcome::Blocked(blocked) => {
                            if is_retryable_actionability_block(&blocked)
                                && deadline.is_some_and(|dl| tokio::time::Instant::now() < dl)
                            {
                                tokio::time::sleep(Duration::from_millis(
                                    SELECTOR_AUTOWAIT_POLL_MS,
                                ))
                                .await;
                                continue;
                            }
                            return Ok(blocked);
                        }
                        LocateOutcome::Point(x, y) => break Some((x, y)),
                    }
                }
                match deadline {
                    Some(dl) if tokio::time::Instant::now() < dl => {
                        tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS)).await;
                    }
                    _ => {
                        return Err(
                            ctx.err(action, anyhow!("target element not found for {action}"))
                        );
                    }
                }
            }
        };

        let Some((cx, cy)) = coords else {
            return Ok(json!({"action": action, "ok": false, "blocked_by_dialog": true}));
        };

        self.dispatch_mouse(ctx, sess, json!({"type": "mouseMoved", "x": cx, "y": cy}))
            .await?;

        match action {
            "hover" => {}
            "right_click" => {
                self.dispatch_mouse_click(ctx, sess, cx, cy, "right", 1)
                    .await?;
            }
            "double_click" => {
                for count in [1, 2] {
                    self.dispatch_mouse_click(ctx, sess, cx, cy, "left", count)
                        .await?;
                }
            }
            _ => {
                self.dispatch_mouse_click(ctx, sess, cx, cy, "left", 1)
                    .await?;
            }
        }
        Ok(json!({"action": action, "ok": true, "x": cx, "y": cy}))
    }

    async fn step_text_input(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        action: &str,
    ) -> Result<Value> {
        let text = ctx
            .step
            .get("text")
            .or_else(|| ctx.step.get("value"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'text' or 'value' for {action}"))?;
        let submit = ctx
            .step
            .get("submit")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let force = ctx
            .step
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut blocked_before_insert = false;
        let mut handled_in_js = false;
        let mut checkbox_meta: Option<Value> = None;
        if ctx.target_entry_js != "null" {
            let fill_val = if action == "fill" { Some(text) } else { None };
            let focus_js = dom_js::focus_and_clear_js(
                &ctx.target_entry_js,
                action == "fill",
                fill_val,
                force,
            )?;
            let deadline = ctx.autowait_deadline();
            loop {
                let res = self.eval_in_ctx(ctx, sess, &focus_js).await?;
                if res.get("dialog_opened").is_some() {
                    blocked_before_insert = true;
                    break;
                }
                if let Some(exc) = res.get("exceptionDetails") {
                    return Err(ctx.err(action, anyhow!("focus failed for {action}: {exc}")));
                }
                if let Some(val) = res.pointer("/result/value") {
                    match classify_text_focus_result(action, val) {
                        TextFocusOutcome::Blocked(blocked) => {
                            if is_retryable_actionability_block(&blocked)
                                && deadline.is_some_and(|dl| tokio::time::Instant::now() < dl)
                            {
                                tokio::time::sleep(Duration::from_millis(
                                    SELECTOR_AUTOWAIT_POLL_MS,
                                ))
                                .await;
                                continue;
                            }
                            return Ok(blocked);
                        }
                        TextFocusOutcome::Ready {
                            handled_in_js: handled,
                            checkbox_meta: meta,
                        } => {
                            handled_in_js = handled;
                            checkbox_meta = meta;
                            break;
                        }
                        TextFocusOutcome::NotFound => {}
                    }
                }
                match deadline {
                    Some(dl) if tokio::time::Instant::now() < dl => {
                        tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS)).await;
                    }
                    _ => {
                        return Err(
                            ctx.err(action, anyhow!("target element not found for {action}"))
                        );
                    }
                }
            }
        }
        if blocked_before_insert {
            return Ok(json!({"action": action, "ok": false, "blocked_by_dialog": true}));
        }
        if !handled_in_js {
            self.call_tab_cdp_dialog_aware(
                ctx.profile,
                ctx.tab_id,
                sess,
                "Input.insertText",
                json!({"text": text}),
            )
            .await?;
        }
        if submit {
            for event_type in ["keyDown", "keyUp"] {
                self.call_tab_cdp_dialog_aware(
                    ctx.profile,
                    ctx.tab_id,
                    sess,
                    "Input.dispatchKeyEvent",
                    json!({"type": event_type, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13}),
                )
                .await?;
            }
        }
        let mut out = json!({"action": action, "ok": true, "chars": text.len(), "submit": submit});
        if let Some(meta) = checkbox_meta {
            out["verified"] = meta["verified"].clone();
            out["checked"] = meta["checked"].clone();
            out["toggled"] = meta["toggled"].clone();
        }
        Ok(out)
    }

    async fn step_select(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
        let value = ctx
            .step
            .get("value")
            .or_else(|| ctx.step.get("text"))
            .or_else(|| ctx.step.get("label"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'value' for select"))?;
        let force = ctx
            .step
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let sel_js = dom_js::select_option_js(&ctx.target_entry_js, value, force)?;
        let deadline = ctx.autowait_deadline();
        loop {
            let res = self.eval_in_ctx(ctx, sess, &sel_js).await?;
            if res.get("dialog_opened").is_some() {
                return Ok(json!({"action": "select", "ok": true}));
            }
            if let Some(exc) = res.get("exceptionDetails") {
                return Err(ctx.err("select", anyhow!("select failed: {exc}")));
            }
            let out_v = res
                .pointer("/result/value")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match classify_select_result(&out_v) {
                SelectOutcome::Selected(payload) => return Ok(payload),
                SelectOutcome::Blocked(blocked) => {
                    if is_retryable_actionability_block(&blocked)
                        && deadline.is_some_and(|dl| tokio::time::Instant::now() < dl)
                    {
                        tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS)).await;
                        continue;
                    }
                    return Ok(blocked);
                }
                SelectOutcome::NotFound => {
                    if let Some(dl) = deadline {
                        if tokio::time::Instant::now() < dl {
                            tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS))
                                .await;
                            continue;
                        }
                    }
                    return Err(ctx.err("select", anyhow!("select failed: element not found")));
                }
                SelectOutcome::Failed(reason) => {
                    return Err(ctx.err("select", anyhow!("select failed: {reason}")));
                }
            }
        }
    }

    async fn step_scroll(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
        let dx = ctx
            .step
            .get("delta_x")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let dy = ctx
            .step
            .get("delta_y")
            .and_then(|v| v.as_i64())
            .unwrap_or(500);
        let js = dom_js::scroll_by_js(dx, dy);
        let res = self.eval_in_ctx(ctx, sess, &js).await?;
        Ok(json!({"action": "scroll", "scrollY": res.pointer("/result/value"), "ok": true}))
    }

    async fn step_wait_ms(&self, step: &Value) -> Result<Value> {
        let ms = step
            .get("ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(500)
            .min(15_000);
        tokio::time::sleep(Duration::from_millis(ms)).await;
        Ok(json!({"action": "wait_ms", "ms": ms, "ok": true}))
    }

    async fn step_wait_for(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
        let sel = ctx.step.get("selector").and_then(|v| v.as_str());
        let text = ctx.step.get("text").and_then(|v| v.as_str());
        let url_contains = ctx.step.get("url_contains").and_then(|v| v.as_str());
        let url_not_contains = ctx
            .step
            .get("url_not_contains")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let blocker_cleared = ctx
            .step
            .get("blocker_cleared")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let max_timeout = if blocker_cleared || url_not_contains.is_some() {
            120_000
        } else {
            20_000
        };
        let timeout_ms = ctx
            .step
            .get("ms")
            .or_else(|| ctx.step.get("timeout_ms"))
            .and_then(|v| v.as_u64())
            .unwrap_or(5000)
            .min(max_timeout);

        let mut awaited_parts: Vec<String> = Vec::new();
        if let Some(s) = sel {
            awaited_parts.push(format!("selector={s:?}"));
        }
        if let Some(t) = text {
            awaited_parts.push(format!("text={t:?}"));
        }
        if let Some(u) = url_contains {
            awaited_parts.push(format!("url_contains={u:?}"));
        }
        if let Some(u_not) = url_not_contains {
            awaited_parts.push(format!("url_not_contains={u_not:?}"));
        }
        if blocker_cleared {
            awaited_parts.push("blocker_cleared=true".to_string());
        }
        let condition_desc = awaited_parts.join(" && ");

        let check_js =
            build_wait_for_probe_js(sel, text, url_contains, url_not_contains, blocker_cleared)?;
        let poll_ms = if blocker_cleared {
            BLOCKER_CLEAR_POLL_MS
        } else {
            80
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut found = false;
        let mut saw_dialog = false;
        let mut matched_url = String::new();
        while tokio::time::Instant::now() < deadline {
            if let Ok(r) = self.eval_in_ctx(ctx, sess, &check_js).await {
                if r.get("dialog_opened").is_some() {
                    saw_dialog = true;
                    break;
                }
                if let Some(val) = r.pointer("/result/value") {
                    if val.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                        matched_url = val
                            .get("url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        found = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
        }
        if saw_dialog {
            Ok(json!({"action": "wait_for", "ok": false, "blocked_by_dialog": true}))
        } else if !found {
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
            Err(anyhow!(
                "wait_for timed out after {timeout_ms}ms waiting for {condition_desc} (url={cur_url}, title={cur_title:?}, status={status}, ready_state={ready_state})"
            ))
        } else if blocker_cleared {
            Ok(
                json!({"action": "wait_for", "ok": true, "blocker_cleared": true, "url": matched_url}),
            )
        } else if url_not_contains.is_some() {
            Ok(json!({"action": "wait_for", "ok": true, "url": matched_url}))
        } else {
            Ok(json!({"action": "wait_for", "ok": true}))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutating_action_and_steps_classification() {
        for action in [
            "click",
            "double_click",
            "right_click",
            "fill",
            "type",
            "press_key",
            "select",
            "submit",
            "drag",
            "upload",
            "navigate",
            "dialog",
        ] {
            assert!(is_mutating_action(action), "expected mutating: {action}");
        }
        for action in [
            "hover",
            "scroll",
            "wait_ms",
            "wait_for",
            "emulate",
            "block_urls",
        ] {
            assert!(
                !is_mutating_action(action),
                "expected non-mutating: {action}"
            );
        }

        assert!(steps_are_mutating(&[
            json!({"action": "scroll", "delta_y": 200}),
            json!({"action": "click", "ref": 1}),
        ]));
        assert!(!steps_are_mutating(&[
            json!({"action": "scroll", "delta_y": 200}),
            json!({"action": "wait_ms", "ms": 50}),
        ]));
    }

    #[test]
    fn compute_micro_delta_reports_no_change_compactly() {
        let state = MicroState {
            url: "https://example.com/form".to_string(),
            title: "Form".to_string(),
            dom_len: Some(420),
        };
        let delta = compute_micro_delta(&state, &state, None);
        assert_eq!(delta["changed"], false);
        assert_eq!(delta["summary"], "no_change");
        assert!(delta.get("url_changed").is_none());
        assert!(delta.get("title_changed").is_none());
        assert!(delta.get("dom_changed").is_none());
        assert!(delta.get("dialog").is_none());
    }

    #[test]
    fn compute_micro_delta_reports_url_title_dom_and_dialog_changes() {
        let before = MicroState {
            url: "https://example.com/step1".to_string(),
            title: "Step 1".to_string(),
            dom_len: Some(500),
        };
        let after = MicroState {
            url: "https://example.com/step2".to_string(),
            title: "Step 2".to_string(),
            dom_len: Some(642),
        };
        let dlg = json!({"type": "confirm", "message": "Submit order?"});
        let delta = compute_micro_delta(&before, &after, Some(&dlg));
        assert_eq!(delta["changed"], true);
        assert_eq!(delta["url_changed"], true);
        assert_eq!(delta["new_url"], "https://example.com/step2");
        assert_eq!(delta["title_changed"], true);
        assert_eq!(delta["new_title"], "Step 2");
        assert_eq!(delta["dom_changed"], true);
        assert_eq!(delta["dom_delta"], 142);
        assert_eq!(delta["dialog"]["type"], "confirm");
        assert_eq!(delta["dialog"]["message"], "Submit order?");
        assert_eq!(
            delta["summary"],
            "url->https://example.com/step2; title changed; dom +142; dialog(confirm): Submit order?"
        );
    }

    #[test]
    fn parse_cdp_frame_ref_and_target_js_route_scoped_and_plain_refs() {
        assert_eq!(parse_cdp_frame_ref("12"), (None, "12".to_string()));
        assert_eq!(parse_cdp_frame_ref("[12]"), (None, "12".to_string()));
        assert_eq!(parse_cdp_frame_ref("f1:7"), (Some(1), "7".to_string()));
        assert_eq!(parse_cdp_frame_ref("[f2:14]"), (Some(2), "14".to_string()));
        assert_eq!(parse_cdp_frame_ref(" [F8:3] "), (Some(8), "3".to_string()));
        assert_eq!(parse_cdp_frame_ref("f0:5"), (None, "5".to_string()));
        assert_eq!(parse_cdp_frame_ref("f1:"), (None, "f1:".to_string()));

        let (fidx, js) =
            resolve_step_target_js(&json!({"action": "click", "ref": "f2:9"})).unwrap();
        assert_eq!(fidx, Some(2));
        assert!(js.contains("__mcpRefMap[9]"));
    }

    #[test]
    fn is_retryable_actionability_block_covers_disabled_and_occluded() {
        assert!(is_retryable_actionability_block(
            &json!({"action": "click", "ok": false, "disabled": true})
        ));
        assert!(is_retryable_actionability_block(
            &json!({"action": "click", "ok": false, "occluded": true})
        ));
        assert!(!is_retryable_actionability_block(
            &json!({"action": "click", "ok": false, "error": "other"})
        ));
        assert!(!is_retryable_actionability_block(
            &json!({"action": "click", "ok": true})
        ));
    }
}
