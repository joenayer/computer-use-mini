use super::act_steps::StepCtx;
use super::autowait::{
    SettleConfig, SELECTOR_AUTOWAIT_POLL_MS, SPA_SETTLE_POLL_MS, SPA_SETTLE_QUIET_MS,
};
use super::cdp::TabSession;
use super::transport::modifier_mask;
use super::{dom_js, BrowserEngine};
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

    pub(super) async fn dispatch_mouse(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        params: Value,
    ) -> Result<()> {
        self.call_tab_cdp_dialog_aware(
            ctx.profile,
            ctx.tab_id,
            sess,
            "Input.dispatchMouseEvent",
            params,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn dispatch_mouse_click(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        x: f64,
        y: f64,
        button: &str,
        click_count: i64,
    ) -> Result<()> {
        self.dispatch_mouse(
            ctx,
            sess,
            json!({"type": "mousePressed", "x": x, "y": y, "button": button, "clickCount": click_count}),
        )
        .await?;
        self.dispatch_mouse(
            ctx,
            sess,
            json!({"type": "mouseReleased", "x": x, "y": y, "button": button, "clickCount": click_count}),
        )
        .await
    }

    pub(super) async fn step_drag(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let coord = |k: &str| {
            ctx.step
                .get(k)
                .and_then(|v| v.as_f64())
                .ok_or_else(|| anyhow!("missing '{k}'"))
        };
        let (from_x, from_y, to_x, to_y) = (
            coord("from_x")?,
            coord("from_y")?,
            coord("to_x")?,
            coord("to_y")?,
        );
        self.dispatch_mouse(
            ctx,
            sess,
            json!({"type": "mouseMoved", "x": from_x, "y": from_y}),
        )
        .await?;
        self.dispatch_mouse(
            ctx,
            sess,
            json!({"type": "mousePressed", "x": from_x, "y": from_y, "button": "left", "clickCount": 1}),
        )
        .await?;
        self.dispatch_mouse(
            ctx,
            sess,
            json!({"type": "mouseMoved", "x": to_x, "y": to_y, "buttons": 1}),
        )
        .await?;
        self.dispatch_mouse(
            ctx,
            sess,
            json!({"type": "mouseReleased", "x": to_x, "y": to_y, "button": "left", "clickCount": 1}),
        )
        .await?;
        Ok(json!({"action": "drag", "ok": true}))
    }

    pub(super) async fn step_press_key(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let key = ctx
            .step
            .get("key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'key'"))?;
        let (vk, code) = Self::key_info(key);
        let mods = modifier_mask(ctx.step);
        for event_type in ["keyDown", "keyUp"] {
            let mut payload = json!({
                "type": event_type,
                "key": key,
                "windowsVirtualKeyCode": vk,
                "modifiers": mods
            });
            if !code.is_empty() {
                payload["code"] = json!(code);
            }
            self.call_tab_cdp_dialog_aware(
                ctx.profile,
                ctx.tab_id,
                sess,
                "Input.dispatchKeyEvent",
                payload,
            )
            .await?;
        }
        Ok(json!({"action": "press_key", "key": key, "modifiers": mods, "ok": true}))
    }

    pub(super) async fn step_upload(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let files: Vec<String> = ctx
            .step
            .get("files")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .ok_or_else(|| anyhow!("missing 'files' array for upload"))?;
        let resolve_js = dom_js::resolve_element_js(&ctx.target_entry_js);
        let deadline = ctx.autowait_deadline();
        let resolved_obj_id: Option<String> = loop {
            let eval_obj = self
                .eval_dialog_aware(ctx, sess, &resolve_js, false)
                .await?;
            if eval_obj.get("dialog_opened").is_some() {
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
            self.call_tab_cdp(
                ctx.profile,
                ctx.tab_id,
                sess,
                "DOM.setFileInputFiles",
                json!({"objectId": obj_id, "files": files}),
            )
            .await?;
            Ok(json!({"action": "upload", "files": files.len(), "ok": true}))
        } else {
            Ok(json!({"action": "upload", "ok": false, "blocked_by_dialog": true}))
        }
    }

    pub(super) async fn step_dialog(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let accept = ctx
            .step
            .get("accept")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mut p = json!({"accept": accept});
        if let Some(pt) = ctx.step.get("prompt_text").and_then(|v| v.as_str()) {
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
                Ok(json!({"action": "dialog", "accept": accept, "ok": true}))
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
        let url = ctx
            .step
            .get("url")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("navigate step requires 'url'"))?;
        let wait_for_load = ctx
            .step
            .get("wait_for_load")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let wait_ms = ctx
            .step
            .get("timeout_ms")
            .or_else(|| ctx.step.get("wait_ms"))
            .and_then(|v| v.as_u64())
            .unwrap_or(8_000)
            .min(20_000);
        self.call_tab_cdp(
            ctx.profile,
            ctx.tab_id,
            sess,
            "Page.navigate",
            json!({"url": url}),
        )
        .await?;
        if wait_for_load && url != "about:blank" {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = self
                .settle_cdp_session(
                    ctx.profile,
                    ctx.tab_id,
                    sess,
                    SettleConfig {
                        quiet_window_ms: SPA_SETTLE_QUIET_MS,
                        max_wait_ms: wait_ms,
                        poll_interval_ms: SPA_SETTLE_POLL_MS,
                    },
                )
                .await;
        }
        self.last_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ctx.tab_id);
        Ok(json!({"action": "navigate", "url": url, "ok": true}))
    }

    pub(super) async fn step_emulate(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        if let (Some(w), Some(h)) = (
            ctx.step.get("width").and_then(|v| v.as_i64()),
            ctx.step.get("height").and_then(|v| v.as_i64()),
        ) {
            let mobile = ctx
                .step
                .get("mobile")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let dsf = ctx
                .step
                .get("device_scale_factor")
                .and_then(|v| v.as_f64())
                .unwrap_or(1.0);
            self.call_tab_cdp(
                ctx.profile,
                ctx.tab_id,
                sess,
                "Emulation.setDeviceMetricsOverride",
                json!({"width": w, "height": h, "deviceScaleFactor": dsf, "mobile": mobile}),
            )
            .await?;
        }
        let mut features = Vec::new();
        if let Some(dark) = ctx.step.get("dark_mode").and_then(|v| v.as_bool()) {
            features.push(json!({"name": "prefers-color-scheme", "value": if dark { "dark" } else { "light" }}));
        }
        if let Some(rm) = ctx.step.get("reduced_motion").and_then(|v| v.as_bool()) {
            features.push(json!({"name": "prefers-reduced-motion", "value": if rm { "reduce" } else { "no-preference" }}));
        }
        if !features.is_empty() {
            self.call_tab_cdp(
                ctx.profile,
                ctx.tab_id,
                sess,
                "Emulation.setEmulatedMedia",
                json!({"features": features}),
            )
            .await?;
        }
        Ok(json!({"action": "emulate", "ok": true}))
    }

    pub(super) async fn step_block_urls(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
    ) -> Result<Value> {
        let patterns: Vec<String> = ctx
            .step
            .get("patterns")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        self.call_tab_cdp(
            ctx.profile,
            ctx.tab_id,
            sess,
            "Network.setBlockedURLs",
            json!({"urls": patterns}),
        )
        .await?;
        Ok(json!({"action": "block_urls", "count": patterns.len(), "ok": true}))
    }
}

#[derive(Debug)]
pub(super) enum LocateOutcome {
    Point(f64, f64),
    Blocked(Value),
}

pub(super) fn classify_locate_result(
    action: &str,
    pt: &Value,
    frame_offset: (f64, f64),
) -> Result<LocateOutcome> {
    if pt.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
        return Ok(LocateOutcome::Blocked(json!({
            "action": action,
            "ok": false,
            "disabled": true,
            "hint": pt.get("hint").and_then(|v| v.as_str()).unwrap_or(""),
            "error": pt.get("error").and_then(|v| v.as_str()).unwrap_or("Target element is disabled"),
        })));
    }
    if pt.get("occluded").and_then(|v| v.as_bool()) == Some(true) {
        return Ok(LocateOutcome::Blocked(json!({
            "action": action,
            "ok": false,
            "occluded": true,
            "occluded_by": pt.get("occluded_by").cloned().unwrap_or(Value::Null),
            "hint": pt.get("hint").and_then(|v| v.as_str()).unwrap_or(""),
            "error": pt.get("error").and_then(|v| v.as_str()).unwrap_or("Target is occluded"),
        })));
    }
    if pt.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let msg = pt
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("locate returned ok=false");
        return Err(anyhow!("{msg}"));
    }
    let (Some(x), Some(y)) = (
        pt.get("x")
            .and_then(|v| v.as_f64())
            .filter(|n| n.is_finite()),
        pt.get("y")
            .and_then(|v| v.as_f64())
            .filter(|n| n.is_finite()),
    ) else {
        return Err(anyhow!("locate returned missing or non-finite coordinates"));
    };
    let (px, py) = (x + frame_offset.0, y + frame_offset.1);
    if !px.is_finite() || !py.is_finite() {
        return Err(anyhow!(
            "locate returned non-finite frame-adjusted coordinates"
        ));
    }
    Ok(LocateOutcome::Point(px, py))
}

#[derive(Debug)]
pub(super) enum TextFocusOutcome {
    Ready {
        handled_in_js: bool,
        checkbox_meta: Option<Value>,
    },
    Blocked(Value),
    NotFound,
}

pub(super) fn classify_text_focus_result(action: &str, val: &Value) -> TextFocusOutcome {
    if val.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
        return TextFocusOutcome::Blocked(json!({
            "action": action,
            "ok": false,
            "disabled": true,
            "hint": val.get("hint").and_then(|v| v.as_str()).unwrap_or(""),
            "error": val.get("error").and_then(|v| v.as_str()).unwrap_or("Target element is disabled"),
        }));
    }
    if val.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        let handled_in_js = val
            .get("handled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let checkbox_meta = val.get("checked").filter(|v| !v.is_null()).map(|checked| {
            json!({
                "verified": val.get("verified").and_then(|v| v.as_bool()).unwrap_or(false),
                "checked": checked,
                "toggled": val.get("toggled").and_then(|v| v.as_bool()).unwrap_or(false),
            })
        });
        return TextFocusOutcome::Ready {
            handled_in_js,
            checkbox_meta,
        };
    }
    TextFocusOutcome::NotFound
}

#[derive(Debug)]
pub(super) enum SelectOutcome {
    Selected(Value),
    Blocked(Value),
    NotFound,
    Failed(String),
}

pub(super) fn classify_select_result(out_v: &Value) -> SelectOutcome {
    if out_v.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
        return SelectOutcome::Blocked(json!({
            "action": "select",
            "ok": false,
            "disabled": true,
            "hint": out_v.get("hint").and_then(|v| v.as_str()).unwrap_or(""),
            "error": out_v.get("error").and_then(|v| v.as_str()).unwrap_or("Target element is disabled"),
        }));
    }
    if out_v.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        let mut payload = json!({
            "action": "select",
            "value": out_v["value"],
            "selected": out_v.get("selected").cloned().unwrap_or_else(|| out_v["value"].clone()),
            "ok": true
        });
        if out_v.get("custom_select").and_then(|v| v.as_bool()) == Some(true) {
            payload["custom_select"] = json!(true);
        }
        return SelectOutcome::Selected(payload);
    }
    let reason = out_v
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    if reason == "element not found" {
        SelectOutcome::NotFound
    } else {
        SelectOutcome::Failed(reason.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_wait_for_probe_rejects_empty_conditions() {
        let err = build_wait_for_probe_js(None, None, None, None, false).unwrap_err();
        assert!(err.to_string().contains("url_not_contains"));
        assert!(err.to_string().contains("blocker_cleared"));
    }

    #[test]
    fn build_wait_for_probe_supports_url_not_contains_and_blocker_cleared() {
        let url_not_js = build_wait_for_probe_js(None, None, None, Some("/login"), false).unwrap();
        assert!(url_not_js.contains("!String(location.href || '').includes(\"/login\")"));
        assert!(url_not_js.contains("url: String(location.href || '')"));

        let blocker_js = build_wait_for_probe_js(None, None, None, None, true).unwrap();
        for tok in [
            "recaptcha",
            "hcaptcha",
            "turnstile",
            "arkose",
            "password",
            "aria-modal",
        ] {
            assert!(blocker_js.contains(tok), "missing blocker token: {tok}");
        }

        let combined = build_wait_for_probe_js(
            Some("#app"),
            None,
            Some("/dashboard"),
            Some("/challenge"),
            true,
        )
        .unwrap();
        assert!(combined.contains("&&"));
        assert!(combined.contains("/challenge"));
        assert!(combined.contains("turnstile"));
    }

    #[test]
    fn classify_locate_result_blocks_disabled_occluded_and_missing_coords() {
        let disabled = json!({
            "ok": false,
            "disabled": true,
            "error": "Target element is disabled",
            "hint": "Wait for it to become enabled, fill required fields first, or pass force:true"
        });
        match classify_locate_result("click", &disabled, (10.0, 20.0)).unwrap() {
            LocateOutcome::Blocked(v) => {
                assert_eq!(v["ok"], false);
                assert_eq!(v["disabled"], true);
                assert_eq!(v["action"], "click");
            }
            LocateOutcome::Point(x, y) => {
                panic!("disabled element must not resolve to point ({x}, {y})")
            }
        }

        let occluded = json!({
            "occluded": true,
            "occluded_by": {"tag": "div", "text": "Modal"},
            "hint": "Dismiss overlapping <div> or pass force:true",
            "error": "Target is occluded"
        });
        match classify_locate_result("click", &occluded, (0.0, 0.0)).unwrap() {
            LocateOutcome::Blocked(v) => {
                assert_eq!(v["ok"], false);
                assert_eq!(v["occluded"], true);
                assert_eq!(v["occluded_by"]["tag"], "div");
                assert_eq!(v["error"], "Target is occluded");
            }
            LocateOutcome::Point(x, y) => panic!("occluded must not resolve to ({x}, {y})"),
        }

        let detached = json!({"ok": false, "error": "detached"});
        assert!(classify_locate_result("click", &detached, (0.0, 0.0)).is_err());

        let missing_xy = json!({});
        assert!(
            classify_locate_result("click", &missing_xy, (0.0, 0.0)).is_err(),
            "missing x/y must return Err instead of clicking (0, 0)"
        );

        let ok_pt = json!({"x": 40.0, "y": 50.0});
        assert!(
            classify_locate_result("click", &ok_pt, (f64::INFINITY, 0.0)).is_err(),
            "non-finite frame_offset must return Err"
        );
        match classify_locate_result("click", &ok_pt, (10.0, 20.0)).unwrap() {
            LocateOutcome::Point(x, y) => {
                assert_eq!((x, y), (50.0, 70.0));
            }
            LocateOutcome::Blocked(v) => panic!("expected point, got blocked: {v}"),
        }
    }

    #[test]
    fn classify_text_focus_and_select_results_handle_disabled_and_checkbox_meta() {
        let disabled = json!({
            "ok": false,
            "disabled": true,
            "error": "Target element is disabled",
            "hint": "Wait for it to become enabled, fill required fields first, or pass force:true"
        });
        match classify_text_focus_result("fill", &disabled) {
            TextFocusOutcome::Blocked(v) => {
                assert_eq!(v["ok"], false);
                assert_eq!(v["disabled"], true);
                assert_eq!(v["action"], "fill");
            }
            other => panic!("expected Blocked for disabled fill, got {other:?}"),
        }

        let checked = json!({
            "ok": true,
            "handled": true,
            "verified": true,
            "checked": true,
            "toggled": true
        });
        match classify_text_focus_result("fill", &checked) {
            TextFocusOutcome::Ready {
                handled_in_js,
                checkbox_meta,
            } => {
                assert!(handled_in_js);
                let meta = checkbox_meta.expect("checkbox_meta must be preserved");
                assert_eq!(meta["checked"], true);
                assert_eq!(meta["toggled"], true);
                assert_eq!(meta["verified"], true);
            }
            other => panic!("expected Ready with checkbox_meta, got {other:?}"),
        }

        let plain_ok = json!({"ok": true, "handled": false, "checked": null});
        match classify_text_focus_result("fill", &plain_ok) {
            TextFocusOutcome::Ready {
                handled_in_js,
                checkbox_meta,
            } => {
                assert!(!handled_in_js);
                assert!(checkbox_meta.is_none());
            }
            other => panic!("expected Ready without checkbox_meta, got {other:?}"),
        }

        assert!(matches!(
            classify_text_focus_result("fill", &json!({"ok": false})),
            TextFocusOutcome::NotFound
        ));

        match classify_select_result(&disabled) {
            SelectOutcome::Blocked(v) => {
                assert_eq!(v["ok"], false);
                assert_eq!(v["disabled"], true);
                assert_eq!(v["action"], "select");
            }
            other => panic!("expected Blocked for disabled select, got {other:?}"),
        }

        match classify_select_result(&json!({"ok": true, "value": "us", "custom_select": true})) {
            SelectOutcome::Selected(v) => {
                assert_eq!(v["ok"], true);
                assert_eq!(v["selected"], "us");
                assert_eq!(v["custom_select"], true);
            }
            other => panic!("expected Selected for custom_select, got {other:?}"),
        }
        assert!(matches!(
            classify_select_result(&json!({"ok": false, "reason": "element not found"})),
            SelectOutcome::NotFound
        ));
        assert!(matches!(
            classify_select_result(&json!({"ok": false, "reason": "option not found"})),
            SelectOutcome::Failed(ref r) if r == "option not found"
        ));
    }
}
