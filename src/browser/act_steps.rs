use super::autowait::{
    format_step_error, selector_autowait_timeout_ms, SettleConfig, SELECTOR_AUTOWAIT_POLL_MS,
    SPA_SETTLE_POLL_MS, SPA_SETTLE_QUIET_MS,
};
use super::cdp::{ActiveProfile, TabSession};
use super::transport::modifier_mask;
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

const ALPHA_KEY_CODES: [&str; 26] = [
    "KeyA", "KeyB", "KeyC", "KeyD", "KeyE", "KeyF", "KeyG", "KeyH", "KeyI", "KeyJ", "KeyK", "KeyL",
    "KeyM", "KeyN", "KeyO", "KeyP", "KeyQ", "KeyR", "KeyS", "KeyT", "KeyU", "KeyV", "KeyW", "KeyX",
    "KeyY", "KeyZ",
];

const DIGIT_KEY_CODES: [&str; 10] = [
    "Digit0", "Digit1", "Digit2", "Digit3", "Digit4", "Digit5", "Digit6", "Digit7", "Digit8",
    "Digit9",
];

struct StepCtx<'a> {
    profile: &'a ActiveProfile,
    tab_id: &'a str,
    step: &'a Value,
    idx: usize,
    total_steps: usize,
    target_entry_js: String,
    autowait_ms: Option<u64>,
}

impl<'a> StepCtx<'a> {
    fn autowait_deadline(&self) -> Option<tokio::time::Instant> {
        self.autowait_ms
            .filter(|&ms| ms > 0)
            .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms))
    }

    fn err(&self, action: &str, err: anyhow::Error) -> anyhow::Error {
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
            url: val
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            title: val
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            dom_len: val.get("dom_len").and_then(|v| v.as_u64()),
        })
    }

    fn key_info(key: &str) -> (i64, &'static str) {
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
        let ctx = StepCtx {
            profile,
            tab_id,
            step,
            idx: step_pos.0,
            total_steps: step_pos.1,
            target_entry_js: dom_js::target_entry_js(step)?,
            autowait_ms: selector_autowait_timeout_ms(action, step, args),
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

    async fn eval_dialog_aware(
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

    async fn dispatch_mouse(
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

    async fn dispatch_mouse_click(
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

    async fn step_pointer(
        &self,
        ctx: &StepCtx<'_>,
        sess: &mut Arc<TabSession>,
        action: &str,
    ) -> Result<Value> {
        let coords: Option<(f64, f64)> = if let (Some(x), Some(y)) = (
            ctx.step.get("x").and_then(|v| v.as_f64()),
            ctx.step.get("y").and_then(|v| v.as_f64()),
        ) {
            Some((x, y))
        } else {
            let locate_js = dom_js::locate_element_center_js(&ctx.target_entry_js);
            let deadline = ctx.autowait_deadline();
            loop {
                let res = self.eval_dialog_aware(ctx, sess, &locate_js, true).await?;
                if res.get("dialog_opened").is_some() {
                    break None;
                }
                if let Some(exc) = res.get("exceptionDetails") {
                    return Err(ctx.err(action, anyhow!("locate failed: {exc}")));
                }
                if let Some(pt) = res.pointer("/result/value").filter(|v| !v.is_null()) {
                    break Some((
                        pt["x"].as_f64().unwrap_or(0.0),
                        pt["y"].as_f64().unwrap_or(0.0),
                    ));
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

    async fn step_drag(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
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
        let mut blocked_before_insert = false;
        if ctx.target_entry_js != "null" {
            let focus_js = dom_js::focus_and_clear_js(&ctx.target_entry_js, action == "fill");
            let deadline = ctx.autowait_deadline();
            loop {
                let res = self.eval_dialog_aware(ctx, sess, &focus_js, true).await?;
                if res.get("dialog_opened").is_some() {
                    blocked_before_insert = true;
                    break;
                }
                if let Some(exc) = res.get("exceptionDetails") {
                    return Err(ctx.err(action, anyhow!("focus failed for {action}: {exc}")));
                }
                if res.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                    break;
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
        self.call_tab_cdp_dialog_aware(
            ctx.profile,
            ctx.tab_id,
            sess,
            "Input.insertText",
            json!({"text": text}),
        )
        .await?;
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
        Ok(json!({"action": action, "ok": true, "chars": text.len(), "submit": submit}))
    }

    async fn step_press_key(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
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

    async fn step_select(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
        let value = ctx
            .step
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'value' for select"))?;
        let sel_js = dom_js::select_option_js(&ctx.target_entry_js, value)?;
        let deadline = ctx.autowait_deadline();
        loop {
            let res = self.eval_dialog_aware(ctx, sess, &sel_js, true).await?;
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
            if out_v.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                return Ok(json!({"action": "select", "value": out_v["value"], "ok": true}));
            }
            let reason = out_v
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            if reason == "element not found" {
                if let Some(dl) = deadline {
                    if tokio::time::Instant::now() < dl {
                        tokio::time::sleep(Duration::from_millis(SELECTOR_AUTOWAIT_POLL_MS)).await;
                        continue;
                    }
                }
            }
            return Err(ctx.err("select", anyhow!("select failed: {reason}")));
        }
    }

    async fn step_upload(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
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

    async fn step_dialog(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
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
        // Clear tracked dialog state on success or when Chrome reports no dialog is open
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
        let res = self.eval_dialog_aware(ctx, sess, &js, true).await?;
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

    async fn step_navigate(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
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

    async fn step_wait_for(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
        let timeout_ms = ctx
            .step
            .get("ms")
            .or_else(|| ctx.step.get("timeout_ms"))
            .and_then(|v| v.as_u64())
            .unwrap_or(5000)
            .min(20_000);
        let sel = ctx.step.get("selector").and_then(|v| v.as_str());
        let text = ctx.step.get("text").and_then(|v| v.as_str());
        let url_contains = ctx.step.get("url_contains").and_then(|v| v.as_str());
        if sel.is_none() && text.is_none() && url_contains.is_none() {
            return Err(anyhow!(
                "wait_for requires 'selector', 'text', or 'url_contains'"
            ));
        }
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
        let check_js = if checks.len() == 1 {
            checks.remove(0)
        } else {
            format!(
                "({})",
                checks
                    .iter()
                    .map(|c| format!("Boolean({c})"))
                    .collect::<Vec<_>>()
                    .join(" && ")
            )
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut found = false;
        let mut saw_dialog = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(r) = self.eval_dialog_aware(ctx, sess, &check_js, true).await {
                if r.get("dialog_opened").is_some() {
                    saw_dialog = true;
                    break;
                }
                if r.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                    found = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        if saw_dialog {
            Ok(json!({"action": "wait_for", "ok": false, "blocked_by_dialog": true}))
        } else {
            if !found {
                return Err(anyhow!("wait_for timed out after {timeout_ms}ms"));
            }
            Ok(json!({"action": "wait_for", "ok": true}))
        }
    }

    async fn step_emulate(&self, ctx: &StepCtx<'_>, sess: &mut Arc<TabSession>) -> Result<Value> {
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

    async fn step_block_urls(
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
}
