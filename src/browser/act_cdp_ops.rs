use super::act_steps::{is_retryable_actionability_block, resolve_step_target_js, StepCtx};
use super::autowait::{
    SettleConfig, SELECTOR_AUTOWAIT_POLL_MS, SPA_SETTLE_POLL_MS, SPA_SETTLE_QUIET_MS,
};
use super::cdp::{is_cdp_timeout_error, TabSession};
use super::transport::parse_key_chord;
use super::{build_dialog_blocked_payload, dom_js, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const ALPHA_KEY_CODES: [&str; 26] = [
    "KeyA", "KeyB", "KeyC", "KeyD", "KeyE", "KeyF", "KeyG", "KeyH", "KeyI", "KeyJ", "KeyK", "KeyL",
    "KeyM", "KeyN", "KeyO", "KeyP", "KeyQ", "KeyR", "KeyS", "KeyT", "KeyU", "KeyV", "KeyW", "KeyX",
    "KeyY", "KeyZ",
];

const DIGIT_KEY_CODES: [&str; 10] = [
    "Digit0", "Digit1", "Digit2", "Digit3", "Digit4", "Digit5", "Digit6", "Digit7", "Digit8",
    "Digit9",
];

pub(super) const BLOCKER_CLEAR_POLL_MS: u64 = 400;

/// JS expression that evaluates to `true` when no visible CAPTCHA iframe
/// (recaptcha/hcaptcha/turnstile/arkose), no visible password login input,
/// and no visible full-screen modal backdrop remain in the document (or open shadow roots).
pub(super) const BLOCKER_CLEARED_JS: &str = r#"(() => {
  const CAPTCHA_RE = /recaptcha|hcaptcha|turnstile|arkose|challenges\.cloudflare\.com/i;
  const MODAL_RE = /modal|backdrop|overlay|dialog|paywall|interstitial|blocker/i;
  const vw = window.innerWidth || 0;
  const vh = window.innerHeight || 0;
  function isVis(el) {
    if (!el || !el.isConnected) return null;
    const r = el.getBoundingClientRect();
    if (!(r.width > 0 && r.height > 0)) return null;
    const view = (el.ownerDocument && el.ownerDocument.defaultView) || window;
    const st = view.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return null;
    return { rect: r, style: st };
  }
  function hasBlocker(root) {
    for (const f of root.querySelectorAll('iframe')) {
      const src = (f.getAttribute('src') || f.src || '') + ' ' + (f.getAttribute('title') || '');
      if (!src.includes('chrome-extension://') && CAPTCHA_RE.test(src) && isVis(f)) return true;
    }
    for (const inp of root.querySelectorAll('input[type="password"]')) {
      if (isVis(inp)) return true;
    }
    for (const m of root.querySelectorAll('[aria-modal="true"], dialog[open]')) {
      if (isVis(m)) return true;
    }
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot && hasBlocker(el.shadowRoot)) return true;
      const tag = (el.tagName || '').toUpperCase();
      if (tag === 'HTML' || tag === 'BODY' || el.id === '__mcp_som_overlay__' || el.id === '__mini_mcp_ind__') continue;
      const marker = `${el.id || ''} ${typeof el.className === 'string' ? el.className : ''} ${el.getAttribute('role') || ''}`;
      if (!MODAL_RE.test(marker)) continue;
      const vis = isVis(el);
      if (vis && vis.style.position === 'fixed' && vis.style.pointerEvents !== 'none' && vw > 0 && vh > 0 && vis.rect.width >= vw * 0.8 && vis.rect.height >= vh * 0.8) {
        return true;
      }
    }
    return false;
  }
  return !hasBlocker(document);
})()"#;

pub(super) fn wait_for_url_not_contains_js(substr: &str) -> Result<String> {
    let encoded = serde_json::to_string(substr)?;
    Ok(format!("!String(location.href || '').includes({encoded})"))
}

pub(super) fn build_wait_for_probe_js(
    sel: Option<&str>,
    text: Option<&str>,
    url_contains: Option<&str>,
    url_not_contains: Option<&str>,
    blocker_cleared: bool,
) -> Result<String> {
    let mut checks: Vec<String> = Vec::new();
    if let Some(s) = sel {
        checks.push(dom_js::wait_for_selector_js(s)?);
    }
    if let Some(t) = text {
        checks.push(dom_js::wait_for_text_js(t)?);
    }
    if let Some(u) = url_contains {
        checks.push(dom_js::wait_for_url_contains_js(u)?);
    }
    if let Some(u_not) = url_not_contains {
        checks.push(wait_for_url_not_contains_js(u_not)?);
    }
    if blocker_cleared {
        checks.push(BLOCKER_CLEARED_JS.to_string());
    }
    if checks.is_empty() {
        return Err(anyhow!(
            "wait_for requires 'selector', 'text', 'url_contains', 'url_not_contains', or 'blocker_cleared'"
        ));
    }
    let cond = if checks.len() == 1 {
        format!("Boolean({})", checks.remove(0))
    } else {
        checks
            .iter()
            .map(|c| format!("Boolean({c})"))
            .collect::<Vec<_>>()
            .join(" && ")
    };
    Ok(format!(
        "(() => ({{ ok: ({cond}), url: String(location.href || '') }}))()"
    ))
}

impl BrowserEngine {
    pub(super) fn key_info(key: &str) -> (i64, &'static str) {
        match key {
            "Enter" => (13, "Enter"),
            "Tab" => (9, "Tab"),
            "Escape" => (27, "Escape"),
            "Backspace" => (8, "Backspace"),
            "Delete" => (46, "Delete"),
            "ArrowUp" => (38, "ArrowUp"),
            "ArrowDown" => (40, "ArrowDown"),
            "ArrowLeft" => (37, "ArrowLeft"),
            "ArrowRight" => (39, "ArrowRight"),
            "Home" => (36, "Home"),
            "End" => (35, "End"),
            "PageUp" => (33, "PageUp"),
            "PageDown" => (34, "PageDown"),
            "Space" | " " => (32, "Space"),
            s if s.len() == 1 => {
                let b = s.as_bytes()[0];
                if b.is_ascii_alphabetic() {
                    let upper = b.to_ascii_uppercase();
                    (i64::from(upper), ALPHA_KEY_CODES[(upper - b'A') as usize])
                } else if b.is_ascii_digit() {
                    (i64::from(b), DIGIT_KEY_CODES[(b - b'0') as usize])
                } else {
                    (0, "")
                }
            }
            _ => (0, ""),
        }
    }

    pub(super) async fn eval_dialog_aware(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        expression: &str,
        return_by_value: bool,
    ) -> Result<Value> {
        let params = if return_by_value {
            json!({"expression": expression, "returnByValue": true})
        } else {
            json!({"expression": expression})
        };
        self.call_tab_cdp_dialog_aware(ctx.profile, ctx.tab_id, sess, "Runtime.evaluate", params)
            .await
    }

    pub(super) async fn dispatch_mouse_dialog_aware(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        params: Value,
    ) -> Result<Value> {
        self.call_tab_cdp_dialog_aware(
            ctx.profile,
            ctx.tab_id,
            sess,
            "Input.dispatchMouseEvent",
            params,
        )
        .await
    }

    pub(super) async fn dispatch_mouse(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        params: Value,
    ) -> Result<bool> {
        let res = self.dispatch_mouse_dialog_aware(ctx, sess, params).await?;
        Ok(is_dialog_opened(&res))
    }

    pub(super) async fn dispatch_mouse_click(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        x: f64,
        y: f64,
        button: &str,
        click_count: i64,
    ) -> Result<bool> {
        if self
            .dispatch_mouse(
                ctx,
                sess,
                json!({"type": "mousePressed", "x": x, "y": y, "button": button, "clickCount": click_count}),
            )
            .await?
        {
            return Ok(true);
        }
        self.dispatch_mouse(
            ctx,
            sess,
            json!({"type": "mouseReleased", "x": x, "y": y, "button": button, "clickCount": click_count}),
        )
        .await
    }

    async fn resolve_drag_endpoint_xy(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        endpoint: &DragEndpoint,
        label: &str,
        force: bool,
    ) -> Result<Option<(f64, f64)>> {
        match endpoint {
            DragEndpoint::Coords(x, y) => Ok(Some((*x, *y))),
            DragEndpoint::Target(target_step) => {
                let (frame_idx, target_js) = resolve_step_target_js(target_step)?;
                let (frame_cid, (fox, foy)) = if let Some(fidx) = frame_idx {
                    let (cid, off) = self
                        .resolve_cdp_frame_context(ctx.profile, ctx.tab_id, sess, fidx)
                        .await
                        .map_err(|e| ctx.err("drag", e))?;
                    (Some(cid), off)
                } else {
                    (None, (0.0, 0.0))
                };
                let locate_js = dom_js::locate_element_center_js(&target_js, force);
                let deadline = ctx.autowait_deadline();
                loop {
                    let loc = if let Some(cid) = frame_cid {
                        let p = json!({"expression": locate_js, "contextId": cid, "returnByValue": true});
                        self.call_tab_cdp_dialog_aware(
                            ctx.profile,
                            ctx.tab_id,
                            sess,
                            "Runtime.evaluate",
                            p,
                        )
                        .await?
                    } else {
                        self.eval_dialog_aware(ctx, sess, &locate_js, true).await?
                    };
                    if is_dialog_opened(&loc) {
                        return Ok(None);
                    }
                    if let Some(exc) = loc.get("exceptionDetails") {
                        return Err(ctx.err("drag", anyhow!("drag {label} locate failed: {exc}")));
                    }
                    let val = loc.pointer("/result/value");
                    if let Some(v) = val {
                        if v.get("ok").and_then(|b| b.as_bool()) == Some(false) {
                            let retryable = is_retryable_actionability_block(v);
                            if retryable {
                                if let Some(dl) = deadline {
                                    if tokio::time::Instant::now() < dl {
                                        tokio::time::sleep(Duration::from_millis(
                                            SELECTOR_AUTOWAIT_POLL_MS,
                                        ))
                                        .await;
                                        continue;
                                    }
                                }
                            }
                            let msg = v
                                .get("error")
                                .and_then(|e| e.as_str())
                                .unwrap_or("drag target is not actionable");
                            return Err(ctx.err("drag", anyhow!("drag {label}: {msg}")));
                        }
                        if let (Some(x), Some(y)) = (
                            v.get("x").and_then(|n| n.as_f64()),
                            v.get("y").and_then(|n| n.as_f64()),
                        ) {
                            if x.is_finite() && y.is_finite() {
                                return Ok(Some((x + fox, y + foy)));
                            }
                        }
                    }
                    match deadline {
                        Some(dl) if tokio::time::Instant::now() < dl => {
                            tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS))
                                .await;
                        }
                        _ => {
                            return Err(ctx.err(
                                "drag",
                                anyhow!("drag {label} element not found or not visible"),
                            ));
                        }
                    }
                }
            }
        }
    }

    pub(super) async fn step_drag(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let spec = resolve_drag_step_spec(ctx.step).map_err(|e| ctx.err("drag", e))?;
        let force = ctx
            .step
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let Some((from_x, from_y)) = self
            .resolve_drag_endpoint_xy(ctx, sess, &spec.from, "source", force)
            .await?
        else {
            return Ok(json!({"action": "drag", "ok": false, "blocked_by_dialog": true}));
        };
        let Some((to_x, to_y)) = self
            .resolve_drag_endpoint_xy(ctx, sess, &spec.to, "target", force)
            .await?
        else {
            return Ok(json!({"action": "drag", "ok": false, "blocked_by_dialog": true}));
        };
        let mv0 = self
            .dispatch_mouse_dialog_aware(
                ctx,
                sess,
                json!({"type": "mouseMoved", "x": from_x, "y": from_y}),
            )
            .await?;
        if is_dialog_opened(&mv0) {
            return Ok(json!({"action": "drag", "ok": false, "blocked_by_dialog": true}));
        }
        let press = self
            .dispatch_mouse_dialog_aware(
                ctx,
                sess,
                json!({"type": "mousePressed", "x": from_x, "y": from_y, "button": "left", "clickCount": 1}),
            )
            .await?;
        if is_dialog_opened(&press) {
            let _ = self
                .dispatch_mouse(
                    ctx,
                    sess,
                    json!({"type": "mouseReleased", "x": from_x, "y": from_y, "button": "left", "clickCount": 1}),
                )
                .await;
            return Ok(json!({"action": "drag", "ok": false, "blocked_by_dialog": true}));
        }
        const DRAG_MOVE_STEPS: usize = 5;
        let mut last_x = from_x;
        let mut last_y = from_y;
        for k in 1..=DRAG_MOVE_STEPS {
            let frac = (k as f64) / (DRAG_MOVE_STEPS as f64);
            let cx = from_x + (to_x - from_x) * frac;
            let cy = from_y + (to_y - from_y) * frac;
            match self
                .dispatch_mouse_dialog_aware(
                    ctx,
                    sess,
                    json!({"type": "mouseMoved", "x": cx, "y": cy, "buttons": 1}),
                )
                .await
            {
                Ok(mv) => {
                    last_x = cx;
                    last_y = cy;
                    if is_dialog_opened(&mv) {
                        let _ = self
                            .dispatch_mouse(
                                ctx,
                                sess,
                                json!({"type": "mouseReleased", "x": last_x, "y": last_y, "button": "left", "clickCount": 1}),
                            )
                            .await;
                        return Ok(
                            json!({"action": "drag", "ok": false, "blocked_by_dialog": true}),
                        );
                    }
                }
                Err(e) => {
                    let _ = self
                        .dispatch_mouse(
                            ctx,
                            sess,
                            json!({"type": "mouseReleased", "x": last_x, "y": last_y, "button": "left", "clickCount": 1}),
                        )
                        .await;
                    return Err(e);
                }
            }
        }
        let rel = self
            .dispatch_mouse_dialog_aware(
                ctx,
                sess,
                json!({"type": "mouseReleased", "x": to_x, "y": to_y, "button": "left", "clickCount": 1}),
            )
            .await?;
        if is_dialog_opened(&rel) {
            return Ok(json!({"action": "drag", "ok": false, "blocked_by_dialog": true}));
        }
        Ok(json!({"action": "drag", "ok": true}))
    }

    pub(super) async fn step_press_key(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let raw_key = match ctx.step.get("key") {
            None | Some(Value::Null) => return Err(ctx.err("press_key", anyhow!("missing 'key'"))),
            Some(v) => v
                .as_str()
                .ok_or_else(|| ctx.err("press_key", anyhow!("press_key 'key' must be a string")))?,
        };
        let chord = parse_key_chord(raw_key, ctx.step).map_err(|e| ctx.err("press_key", e))?;
        let force = ctx
            .step
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if ctx.target_entry_js != "null" {
            let focus_js = dom_js::focus_and_clear_js(&ctx.target_entry_js, false, None, force)?;
            let deadline = ctx.autowait_deadline();
            loop {
                let res = self.eval_in_ctx(ctx, sess, &focus_js).await?;
                if is_dialog_opened(&res) {
                    return Ok(
                        json!({"action": "press_key", "ok": false, "blocked_by_dialog": true}),
                    );
                }
                if let Some(exc) = res.get("exceptionDetails") {
                    return Err(ctx.err("press_key", anyhow!("focus failed for press_key: {exc}")));
                }
                if let Some(val) = res.pointer("/result/value") {
                    match classify_text_focus_result("press_key", val) {
                        TextFocusOutcome::Blocked(blocked) => {
                            if blocked.get("disabled").and_then(|v| v.as_bool()) == Some(true)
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
                        TextFocusOutcome::Ready { .. } => break,
                        TextFocusOutcome::NotFound => {}
                    }
                }
                if deadline.is_some_and(|dl| tokio::time::Instant::now() < dl) {
                    tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS)).await;
                    continue;
                }
                return Err(ctx.err("press_key", anyhow!("press_key failed: element not found")));
            }
        }
        let (vk, default_code) = Self::key_info(&chord.key);
        let effective_code = chord.code.as_deref().unwrap_or(default_code);
        for event_type in ["keyDown", "keyUp"] {
            let mut payload = json!({
                "type": event_type,
                "key": chord.key,
                "windowsVirtualKeyCode": vk,
                "modifiers": chord.modifiers
            });
            if !effective_code.is_empty() {
                payload["code"] = json!(effective_code);
            }
            if event_type == "keyDown" {
                if let Some(ref txt) = chord.text {
                    payload["text"] = json!(txt);
                }
            }
            let res = self
                .call_tab_cdp_dialog_aware(
                    ctx.profile,
                    ctx.tab_id,
                    sess,
                    "Input.dispatchKeyEvent",
                    payload,
                )
                .await?;
            if is_dialog_opened(&res) {
                return Ok(json!({"action": "press_key", "ok": false, "blocked_by_dialog": true}));
            }
        }
        Ok(
            json!({"action": "press_key", "key": chord.key, "modifiers": chord.modifiers, "ok": true}),
        )
    }

    pub(super) async fn step_upload(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let files = parse_upload_files(ctx.step).map_err(|e| ctx.err("upload", e))?;
        if ctx.target_entry_js == "null" {
            return Err(ctx.err(
                "upload",
                anyhow!("upload requires 'ref' or 'selector' targeting an <input type=\"file\">"),
            ));
        }
        let force = ctx
            .step
            .get("force")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let check_js = dom_js::upload_check_js(&ctx.target_entry_js, force);
        let resolve_js = dom_js::resolve_element_js(&ctx.target_entry_js);
        let deadline = ctx.autowait_deadline();
        let resolved_obj_id: Option<String> = loop {
            let chk = self.eval_in_ctx(ctx, sess, &check_js).await?;
            if is_dialog_opened(&chk) {
                break None;
            }
            if let Some(exc) = chk.get("exceptionDetails") {
                return Err(ctx.err("upload", anyhow!("upload check failed: {exc}")));
            }
            if let Some(v) = chk.pointer("/result/value") {
                if v.get("ok").and_then(|b| b.as_bool()) == Some(false) {
                    if is_retryable_actionability_block(v) {
                        if let Some(dl) = deadline {
                            if tokio::time::Instant::now() < dl {
                                tokio::time::sleep(Duration::from_millis(
                                    SELECTOR_AUTOWAIT_POLL_MS,
                                ))
                                .await;
                                continue;
                            }
                        }
                    }
                    let msg = v
                        .get("error")
                        .and_then(|e| e.as_str())
                        .unwrap_or("file input is not actionable");
                    return Err(ctx.err("upload", anyhow!("{msg}")));
                }
                if v.get("ok").and_then(|b| b.as_bool()) == Some(true) {
                    let eval_obj = if let Some(cid) = ctx.frame_context_id {
                        let p = json!({
                            "expression": resolve_js,
                            "contextId": cid,
                            "returnByValue": false
                        });
                        self.call_tab_cdp_dialog_aware(
                            ctx.profile,
                            ctx.tab_id,
                            sess,
                            "Runtime.evaluate",
                            p,
                        )
                        .await?
                    } else {
                        self.eval_dialog_aware(ctx, sess, &resolve_js, false)
                            .await?
                    };
                    if is_dialog_opened(&eval_obj) {
                        break None;
                    }
                    if let Some(exc) = eval_obj.get("exceptionDetails") {
                        return Err(ctx.err("upload", anyhow!("upload locate failed: {exc}")));
                    }
                    if let Some(oid) = eval_obj
                        .pointer("/result/objectId")
                        .and_then(|v| v.as_str())
                    {
                        break Some(oid.to_string());
                    }
                }
            }
            match deadline {
                Some(dl) if tokio::time::Instant::now() < dl => {
                    tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS)).await;
                }
                _ => {
                    return Err(
                        ctx.err("upload", anyhow!("file input element not found for upload"))
                    );
                }
            }
        };
        if let Some(obj_id) = resolved_obj_id {
            if let Some(dlg) = sess.pending_dialog_snapshot() {
                return Ok(upload_dialog_blocked_step(Some(&dlg)));
            }
            let res = match self
                .call_tab_cdp_dialog_aware(
                    ctx.profile,
                    ctx.tab_id,
                    sess,
                    "DOM.setFileInputFiles",
                    json!({"objectId": obj_id, "files": files}),
                )
                .await
            {
                Ok(v) => v,
                Err(e) if is_cdp_timeout_error(&e) => {
                    if let Some(dlg) = sess.pending_dialog_snapshot() {
                        return Ok(upload_dialog_blocked_step(Some(&dlg)));
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            Ok(classify_upload_cdp_result(files.len(), &res))
        } else {
            let dlg = sess.pending_dialog_snapshot();
            Ok(upload_dialog_blocked_step(dlg.as_ref()))
        }
    }

    pub(super) async fn step_dialog(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let spec = parse_dialog_spec(ctx.step)?;
        let mut p = json!({"accept": spec.accept});
        if let Some(pt) = spec.prompt_text {
            p["promptText"] = json!(pt);
        }
        let dlg_res = self
            .call_tab_cdp(
                ctx.profile,
                ctx.tab_id,
                sess,
                "Page.handleJavaScriptDialog",
                p,
            )
            .await;
        match dlg_res {
            Ok(_) => {
                sess.clear_pending_dialog();
                Ok(json!({"action": "dialog", "accept": spec.accept, "ok": true}))
            }
            Err(e) => {
                if e.to_string().contains("No dialog is showing") {
                    sess.clear_pending_dialog();
                }
                Err(e)
            }
        }
    }

    pub(super) async fn step_navigate(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let spec = parse_navigate_spec(ctx.step)?;
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(navigate_dialog_blocked_step(&spec.url, Some(&dlg)));
        }
        let nav_res = match self
            .call_tab_cdp_dialog_aware(
                ctx.profile,
                ctx.tab_id,
                sess,
                "Page.navigate",
                json!({"url": &spec.url}),
            )
            .await
        {
            Ok(v) => v,
            Err(e) if is_cdp_timeout_error(&e) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(navigate_dialog_blocked_step(&spec.url, Some(&dlg)));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if let Some(early) =
            classify_navigate_cdp_result(&spec.url, &nav_res).map_err(|e| ctx.err("navigate", e))?
        {
            return Ok(early);
        }
        if spec.wait_for_load && spec.url != "about:blank" {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = self
                .settle_cdp_session(
                    ctx.profile,
                    ctx.tab_id,
                    sess,
                    SettleConfig {
                        quiet_window_ms: SPA_SETTLE_QUIET_MS,
                        max_wait_ms: spec.wait_ms,
                        poll_interval_ms: SPA_SETTLE_POLL_MS,
                    },
                )
                .await;
        }
        self.last_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ctx.tab_id);
        Ok(json!({"action": "navigate", "url": spec.url, "ok": true}))
    }

    pub(super) async fn step_emulate(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let spec = parse_emulate_spec(ctx.step)?;
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(simple_step_dialog_blocked("emulate", Some(&dlg)));
        }
        if let Some(m) = spec.metrics.as_ref() {
            let params = build_emulate_metrics_params(m);
            if let Some(early) = self
                .call_step_cdp_dialog_aware(
                    ctx,
                    sess,
                    "Emulation.setDeviceMetricsOverride",
                    params,
                    "emulate",
                )
                .await?
            {
                return Ok(early);
            }
        }
        let features = build_emulated_media_features(&spec);
        if !features.is_empty() {
            if let Some(early) = self
                .call_step_cdp_dialog_aware(
                    ctx,
                    sess,
                    "Emulation.setEmulatedMedia",
                    json!({"features": features}),
                    "emulate",
                )
                .await?
            {
                return Ok(early);
            }
        }
        Ok(json!({"action": "emulate", "ok": true}))
    }

    pub(super) async fn step_block_urls(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let patterns = parse_block_urls_spec(ctx.step)?;
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(simple_step_dialog_blocked("block_urls", Some(&dlg)));
        }
        if let Some(early) = self
            .call_step_cdp_dialog_aware(
                ctx,
                sess,
                "Network.setBlockedURLs",
                json!({"urls": patterns}),
                "block_urls",
            )
            .await?
        {
            return Ok(early);
        }
        Ok(json!({"action": "block_urls", "count": patterns.len(), "ok": true}))
    }
}

fn upload_dialog_blocked_step(dlg: Option<&Value>) -> Value {
    build_dialog_blocked_payload(json!({"action": "upload", "ok": false}), dlg, false)
}

pub(super) fn classify_upload_cdp_result(file_count: usize, res: &Value) -> Value {
    if let Some(dlg) = res.get("dialog_opened").filter(|v| !v.is_null()) {
        return upload_dialog_blocked_step(Some(dlg));
    }
    json!({"action": "upload", "files": file_count, "ok": true})
}

fn navigate_dialog_blocked_step(url: &str, dlg: Option<&Value>) -> Value {
    build_dialog_blocked_payload(
        json!({"action": "navigate", "url": url, "ok": false}),
        dlg,
        false,
    )
}

pub(super) fn classify_navigate_cdp_result(url: &str, res: &Value) -> Result<Option<Value>> {
    if let Some(dlg) = res.get("dialog_opened").filter(|v| !v.is_null()) {
        return Ok(Some(navigate_dialog_blocked_step(url, Some(dlg))));
    }
    if let Some(et) = res
        .get("errorText")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(anyhow!("navigate to '{url}' failed: {et}"));
    }
    Ok(None)
}

pub(super) use super::act_cdp_classify::*;

#[cfg(test)]
#[path = "act_cdp_ops_tests.rs"]
mod tests;
