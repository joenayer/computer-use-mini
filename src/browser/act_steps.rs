use super::act_cdp_ops::{
    build_wait_for_probe_js, classify_locate_result, classify_select_result,
    classify_text_focus_result, is_dialog_opened, parse_pointer_coords, parse_select_value,
    parse_text_input_value, parse_wait_for_spec, parse_wait_ms, LocateOutcome, SelectOutcome,
    TextFocusOutcome, BLOCKER_CLEAR_POLL_MS,
};
use super::autowait::{format_step_error, selector_autowait_timeout_ms, SELECTOR_AUTOWAIT_POLL_MS};
use super::cdp::{ActiveProfile, TabSession};
use super::{dom_js, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

#[path = "act_steps_state.rs"]
mod state;
#[cfg(test)]
pub(super) use super::act_cdp_classify::ensure_frame_cdp_not_dialog_blocked;
pub(super) use state::{compute_micro_delta, resolve_step_target_js, steps_are_mutating};
#[cfg(test)]
pub(super) use state::{is_mutating_action, parse_cdp_frame_ref, MicroState};

const SUPPORTED_BROWSER_ACTIONS: &str = "click, double_click, right_click, hover, drag, fill, type, press_key, select, upload, dialog, scroll, wait_ms, navigate, wait_for, emulate, block_urls";

pub(super) fn is_retryable_actionability_block(blocked: &Value) -> bool {
    blocked.get("ok").and_then(|v| v.as_bool()) == Some(false)
        && (blocked.get("disabled").and_then(|v| v.as_bool()) == Some(true)
            || blocked.get("occluded").and_then(|v| v.as_bool()) == Some(true))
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
        let coords: Option<(f64, f64)> = if let Some((x, y)) =
            parse_pointer_coords(ctx.step, action).map_err(|e| ctx.err(action, e))?
        {
            Some((x, y))
        } else {
            let locate_js = dom_js::locate_element_center_js_with_options(
                &ctx.target_entry_js,
                force,
                action == "hover",
            );
            let deadline = ctx.autowait_deadline();
            loop {
                let res = self.eval_in_ctx(ctx, sess, &locate_js).await?;
                if is_dialog_opened(&res) {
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

        if self
            .dispatch_mouse(ctx, sess, json!({"type": "mouseMoved", "x": cx, "y": cy}))
            .await?
        {
            return Ok(json!({"action": action, "ok": false, "blocked_by_dialog": true}));
        }

        let opened_dialog = match action {
            "hover" => false,
            "right_click" => {
                self.dispatch_mouse_click(ctx, sess, cx, cy, "right", 1)
                    .await?
            }
            "double_click" => {
                let mut opened = false;
                for count in [1, 2] {
                    if self
                        .dispatch_mouse_click(ctx, sess, cx, cy, "left", count)
                        .await?
                    {
                        opened = true;
                        break;
                    }
                }
                opened
            }
            _ => {
                self.dispatch_mouse_click(ctx, sess, cx, cy, "left", 1)
                    .await?
            }
        };
        if opened_dialog {
            return Ok(json!({"action": action, "ok": false, "blocked_by_dialog": true}));
        }
        Ok(json!({"action": action, "ok": true, "x": cx, "y": cy}))
    }

    async fn step_text_input(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        action: &str,
    ) -> Result<Value> {
        let text = parse_text_input_value(ctx.step, action)?;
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
                if is_dialog_opened(&res) {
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
            if let Some(blocked) = self
                .call_step_cdp_dialog_aware(
                    ctx,
                    sess,
                    "Input.insertText",
                    json!({"text": text}),
                    action,
                )
                .await?
            {
                return Ok(blocked);
            }
        }
        if submit {
            for event_type in ["keyDown", "keyUp"] {
                if let Some(blocked) = self
                    .call_step_cdp_dialog_aware(
                        ctx,
                        sess,
                        "Input.dispatchKeyEvent",
                        json!({"type": event_type, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13}),
                        action,
                    )
                    .await?
                {
                    return Ok(blocked);
                }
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
        let value = parse_select_value(ctx.step)?;
        let force = ctx
            .step
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let sel_js = dom_js::select_option_js(&ctx.target_entry_js, value, force)?;
        let deadline = ctx.autowait_deadline();
        loop {
            let res = self.eval_in_ctx(ctx, sess, &sel_js).await?;
            if is_dialog_opened(&res) {
                return Ok(json!({"action": "select", "ok": false, "blocked_by_dialog": true}));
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
        let spec = parse_scroll_spec(ctx.step).map_err(|e| ctx.err("scroll", e))?;
        let target_opt = if spec.has_target {
            Some(ctx.target_entry_js.as_str())
        } else {
            None
        };
        let js = dom_js::scroll_js(target_opt, spec.dx, spec.dy, spec.to.as_deref())
            .map_err(|e| ctx.err("scroll", e))?;
        let deadline = if spec.has_target {
            ctx.autowait_deadline()
        } else {
            None
        };
        loop {
            let res = self.eval_in_ctx(ctx, sess, &js).await?;
            if is_dialog_opened(&res) {
                return Ok(json!({"action": "scroll", "ok": false, "blocked_by_dialog": true}));
            }
            if let Some(exc) = res.get("exceptionDetails") {
                return Err(ctx.err("scroll", anyhow!("scroll eval failed: {exc}")));
            }
            if let Some(val) = res.pointer("/result/value") {
                if val.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                    let mut out = json!({
                        "action": "scroll",
                        "scrollX": val.get("scrollX").cloned().unwrap_or_else(|| json!(0)),
                        "scrollY": val.get("scrollY").cloned().unwrap_or_else(|| json!(0)),
                        "ok": true
                    });
                    if val.get("scrolled_container").and_then(|v| v.as_bool()) == Some(true) {
                        out["scrolled_container"] = json!(true);
                    }
                    if val.get("into_view").and_then(|v| v.as_bool()) == Some(true) {
                        out["into_view"] = json!(true);
                    }
                    return Ok(out);
                }
                if val.get("not_found").and_then(|v| v.as_bool()) == Some(true) {
                    if let Some(dl) = deadline {
                        if tokio::time::Instant::now() < dl {
                            tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS))
                                .await;
                            continue;
                        }
                    }
                }
                let msg = val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("scroll failed");
                return Err(ctx.err("scroll", anyhow!("{msg}")));
            }
            return Err(ctx.err("scroll", anyhow!("scroll returned empty result")));
        }
    }

    async fn step_wait_ms(&self, step: &Value) -> Result<Value> {
        let ms = parse_wait_ms(step);
        tokio::time::sleep(Duration::from_millis(ms)).await;
        Ok(json!({"action": "wait_ms", "ms": ms, "ok": true}))
    }

    async fn step_wait_for(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
        let spec = parse_wait_for_spec(ctx.step)?;
        let timeout_ms = spec.timeout_ms;
        let condition_desc = &spec.condition_desc;

        let check_js = build_wait_for_probe_js(
            spec.selector.as_deref(),
            spec.text.as_deref(),
            spec.url_contains.as_deref(),
            spec.url_not_contains.as_deref(),
            spec.blocker_cleared,
        )?;
        let poll_ms = if spec.blocker_cleared {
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
                if is_dialog_opened(&r) {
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
            Err(self
                .format_wait_for_timeout_error(ctx, sess, timeout_ms, condition_desc)
                .await)
        } else if spec.blocker_cleared {
            Ok(
                json!({"action": "wait_for", "ok": true, "blocker_cleared": true, "url": matched_url}),
            )
        } else if spec.url_not_contains.is_some() {
            Ok(json!({"action": "wait_for", "ok": true, "url": matched_url}))
        } else {
            Ok(json!({"action": "wait_for", "ok": true}))
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ScrollSpec {
    pub(super) dx: f64,
    pub(super) dy: f64,
    pub(super) to: Option<String>,
    pub(super) has_target: bool,
}

fn parse_optional_finite_num(step: &Value, keys: &[&str]) -> Result<Option<f64>> {
    let mut found = None;
    for key in keys {
        if let Some(v) = step.get(*key).filter(|v| !v.is_null()) {
            let n = v
                .as_f64()
                .filter(|x| x.is_finite())
                .ok_or_else(|| anyhow!("scroll '{key}' must be a finite number"))?;
            found.get_or_insert(n);
        }
    }
    Ok(found)
}

fn parse_optional_trimmed_str(step: &Value, key: &str) -> Result<Option<String>> {
    let Some(v) = step.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let raw = v
        .as_str()
        .ok_or_else(|| anyhow!("scroll '{key}' must be a string"))?
        .trim();
    Ok((!raw.is_empty()).then(|| raw.to_ascii_lowercase()))
}

pub(super) fn parse_scroll_spec(step: &Value) -> Result<ScrollSpec> {
    let has_ref = match step.get("ref").filter(|v| !v.is_null()) {
        None => false,
        Some(v) if v.as_u64().is_some() || v.as_str().is_some_and(|s| !s.trim().is_empty()) => true,
        Some(_) => anyhow::bail!("scroll 'ref' must be a non-negative integer or non-empty string"),
    };
    let has_target = has_ref || parse_optional_trimmed_str(step, "selector")?.is_some();

    let to = parse_optional_trimmed_str(step, "to")?;
    match to.as_deref() {
        None | Some("top") | Some("bottom") => {}
        Some("into_view") if has_target => {}
        Some("into_view") => anyhow::bail!("scroll to='into_view' requires 'ref' or 'selector'"),
        Some(raw) => anyhow::bail!(
            "invalid scroll 'to' value '{raw}'; expected 'top', 'bottom', or 'into_view'"
        ),
    }

    let amount = parse_optional_finite_num(step, &["amount"])?.unwrap_or(500.0);
    let mut dx = parse_optional_finite_num(step, &["delta_x", "dx"])?.unwrap_or(0.0);
    let mut dy = parse_optional_finite_num(step, &["delta_y", "dy"])?.unwrap_or(0.0);
    let dir = parse_optional_trimmed_str(step, "direction")?;
    if let Some(d) = dir.as_deref() {
        if !matches!(d, "up" | "down" | "left" | "right") {
            anyhow::bail!(
                "invalid scroll 'direction' value '{d}'; expected 'up', 'down', 'left', or 'right'"
            );
        }
    }
    if dx == 0.0 && dy == 0.0 {
        match dir.as_deref() {
            Some("up") => dy = -amount,
            Some("down") => dy = amount,
            Some("left") => dx = -amount,
            Some("right") => dx = amount,
            None if to.is_none() => dy = amount,
            _ => {}
        }
    }
    Ok(ScrollSpec {
        dx,
        dy,
        to,
        has_target,
    })
}

#[cfg(test)]
#[path = "act_steps_tests.rs"]
mod tests;
