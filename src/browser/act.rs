use super::autowait::{format_step_error, selector_autowait_timeout_ms, SELECTOR_AUTOWAIT_POLL_MS};
use super::snapshot::{attach_snapshot_error, merge_act_snapshot};
use super::transport::{build_observe_snapshot_args, modifier_mask};
use super::{dom_js, parse_observe_mode, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::time::Duration;

impl BrowserEngine {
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
            "a" | "A" => (65, "KeyA"),
            "b" | "B" => (66, "KeyB"),
            "c" | "C" => (67, "KeyC"),
            "d" | "D" => (68, "KeyD"),
            "e" | "E" => (69, "KeyE"),
            "f" | "F" => (70, "KeyF"),
            "g" | "G" => (71, "KeyG"),
            "h" | "H" => (72, "KeyH"),
            "i" | "I" => (73, "KeyI"),
            "j" | "J" => (74, "KeyJ"),
            "k" | "K" => (75, "KeyK"),
            "l" | "L" => (76, "KeyL"),
            "m" | "M" => (77, "KeyM"),
            "n" | "N" => (78, "KeyN"),
            "o" | "O" => (79, "KeyO"),
            "p" | "P" => (80, "KeyP"),
            "q" | "Q" => (81, "KeyQ"),
            "r" | "R" => (82, "KeyR"),
            "s" | "S" => (83, "KeyS"),
            "t" | "T" => (84, "KeyT"),
            "u" | "U" => (85, "KeyU"),
            "v" | "V" => (86, "KeyV"),
            "w" | "W" => (87, "KeyW"),
            "x" | "X" => (88, "KeyX"),
            "y" | "Y" => (89, "KeyY"),
            "z" | "Z" => (90, "KeyZ"),
            "0" => (48, "Digit0"),
            "1" => (49, "Digit1"),
            "2" => (50, "Digit2"),
            "3" => (51, "Digit3"),
            "4" => (52, "Digit4"),
            "5" => (53, "Digit5"),
            "6" => (54, "Digit6"),
            "7" => (55, "Digit7"),
            "8" => (56, "Digit8"),
            "9" => (57, "Digit9"),
            _ => (0, ""),
        }
    }

    /// Tool: browser_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let observe_mode = parse_observe_mode(args.get("observe"));
        if self.transport.select(args).is_extension() {
            return self.act_extension(args, observe_mode).await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

        let steps: Vec<Value> = if let Some(arr) = args.get("steps").and_then(|v| v.as_array()) {
            arr.clone()
        } else {
            vec![args.clone()]
        };

        let mut step_results = Vec::new();
        let mut dialog_blocked = false;
        let mut last_action: Option<&str> = None;

        for (idx, step) in steps.iter().enumerate() {
            let action = step
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("step missing 'action'"))?;

            if dialog_blocked && action != "dialog" {
                break;
            }
            last_action = Some(action);

            let target_entry_js = dom_js::target_entry_js(step)?;
            let autowait_ms = selector_autowait_timeout_ms(action, step, args);

            match action {
                "click" | "double_click" | "right_click" | "hover" => {
                    let coords: Option<(f64, f64)> = if let (Some(x), Some(y)) = (
                        step.get("x").and_then(|v| v.as_f64()),
                        step.get("y").and_then(|v| v.as_f64()),
                    ) {
                        Some((x, y))
                    } else {
                        let locate_js = dom_js::locate_element_center_js(&target_entry_js);
                        let deadline = autowait_ms
                            .filter(|&ms| ms > 0)
                            .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                        loop {
                            let res = self
                                .call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Runtime.evaluate",
                                    json!({"expression": locate_js, "returnByValue": true}),
                                )
                                .await?;
                            if res.get("dialog_opened").is_some() {
                                break None;
                            }
                            if let Some(exc) = res.get("exceptionDetails") {
                                return Err(format_step_error(
                                    idx,
                                    steps.len(),
                                    action,
                                    step,
                                    anyhow!("locate failed: {exc}"),
                                ));
                            }
                            if let Some(pt) = res.pointer("/result/value").filter(|v| !v.is_null())
                            {
                                break Some((
                                    pt["x"].as_f64().unwrap_or(0.0),
                                    pt["y"].as_f64().unwrap_or(0.0),
                                ));
                            }
                            match deadline {
                                Some(dl) if tokio::time::Instant::now() < dl => {
                                    tokio::time::sleep(Duration::from_millis(
                                        SELECTOR_AUTOWAIT_POLL_MS,
                                    ))
                                    .await;
                                }
                                _ => {
                                    return Err(format_step_error(
                                        idx,
                                        steps.len(),
                                        action,
                                        step,
                                        anyhow!("target element not found for {action}"),
                                    ));
                                }
                            }
                        }
                    };

                    if let Some((cx, cy)) = coords {
                        match action {
                            "hover" => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                            }
                            "right_click" => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "right", "clickCount": 1})).await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "right", "clickCount": 1})).await?;
                            }
                            "double_click" => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                                for count in [1, 2] {
                                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": count})).await?;
                                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": count})).await?;
                                }
                            }
                            _ => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1})).await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1})).await?;
                            }
                        }
                        step_results.push(json!({"action": action, "ok": true, "x": cx, "y": cy}));
                    } else {
                        step_results.push(
                            json!({"action": action, "ok": false, "blocked_by_dialog": true}),
                        );
                    }
                }
                "drag" => {
                    let from_x = step
                        .get("from_x")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'from_x'"))?;
                    let from_y = step
                        .get("from_y")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'from_y'"))?;
                    let to_x = step
                        .get("to_x")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'to_x'"))?;
                    let to_y = step
                        .get("to_y")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'to_y'"))?;
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchMouseEvent",
                        json!({"type": "mouseMoved", "x": from_x, "y": from_y}),
                    )
                    .await?;
                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": from_x, "y": from_y, "button": "left", "clickCount": 1})).await?;
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchMouseEvent",
                        json!({"type": "mouseMoved", "x": to_x, "y": to_y, "buttons": 1}),
                    )
                    .await?;
                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": to_x, "y": to_y, "button": "left", "clickCount": 1})).await?;
                    step_results.push(json!({"action": "drag", "ok": true}));
                }
                "fill" | "type" => {
                    let text = step
                        .get("text")
                        .or_else(|| step.get("value"))
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing 'text' or 'value' for {action}"))?;
                    let submit = step
                        .get("submit")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let mut blocked_before_insert = false;
                    if target_entry_js != "null" {
                        let focus_js =
                            dom_js::focus_and_clear_js(&target_entry_js, action == "fill");
                        let deadline = autowait_ms
                            .filter(|&ms| ms > 0)
                            .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                        loop {
                            let res = self
                                .call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Runtime.evaluate",
                                    json!({"expression": focus_js, "returnByValue": true}),
                                )
                                .await?;
                            if res.get("dialog_opened").is_some() {
                                blocked_before_insert = true;
                                break;
                            }
                            if let Some(exc) = res.get("exceptionDetails") {
                                return Err(format_step_error(
                                    idx,
                                    steps.len(),
                                    action,
                                    step,
                                    anyhow!("focus failed for {action}: {exc}"),
                                ));
                            }
                            if res.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true)
                            {
                                break;
                            }
                            match deadline {
                                Some(dl) if tokio::time::Instant::now() < dl => {
                                    tokio::time::sleep(Duration::from_millis(
                                        SELECTOR_AUTOWAIT_POLL_MS,
                                    ))
                                    .await;
                                }
                                _ => {
                                    return Err(format_step_error(
                                        idx,
                                        steps.len(),
                                        action,
                                        step,
                                        anyhow!("target element not found for {action}"),
                                    ));
                                }
                            }
                        }
                    }
                    if blocked_before_insert {
                        step_results.push(
                            json!({"action": action, "ok": false, "blocked_by_dialog": true}),
                        );
                    } else {
                        self.call_tab_cdp_dialog_aware(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Input.insertText",
                            json!({"text": text}),
                        )
                        .await?;
                        if submit {
                            self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchKeyEvent", json!({"type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})).await?;
                            self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchKeyEvent", json!({"type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})).await?;
                        }
                        step_results.push(json!({"action": action, "ok": true, "chars": text.len(), "submit": submit}));
                    }
                }
                "press_key" => {
                    let key = step
                        .get("key")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing 'key'"))?;
                    let (vk, code) = Self::key_info(key);
                    let mods = modifier_mask(step);
                    let mut down = json!({"type": "keyDown", "key": key, "windowsVirtualKeyCode": vk, "modifiers": mods});
                    let mut up = json!({"type": "keyUp", "key": key, "windowsVirtualKeyCode": vk, "modifiers": mods});
                    if !code.is_empty() {
                        down["code"] = json!(code);
                        up["code"] = json!(code);
                    }
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchKeyEvent",
                        down,
                    )
                    .await?;
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchKeyEvent",
                        up,
                    )
                    .await?;
                    step_results.push(
                        json!({"action": "press_key", "key": key, "modifiers": mods, "ok": true}),
                    );
                }
                "select" => {
                    let value = step
                        .get("value")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing 'value' for select"))?;
                    let sel_js = dom_js::select_option_js(&target_entry_js, value)?;
                    let deadline = autowait_ms
                        .filter(|&ms| ms > 0)
                        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                    loop {
                        let res = self
                            .call_tab_cdp_dialog_aware(
                                &profile,
                                &tab_id,
                                &mut sess,
                                "Runtime.evaluate",
                                json!({"expression": sel_js, "returnByValue": true}),
                            )
                            .await?;
                        if res.get("dialog_opened").is_some() {
                            step_results.push(json!({"action": "select", "ok": true}));
                            break;
                        }
                        if let Some(exc) = res.get("exceptionDetails") {
                            return Err(format_step_error(
                                idx,
                                steps.len(),
                                action,
                                step,
                                anyhow!("select failed: {exc}"),
                            ));
                        }
                        let out_v = res
                            .pointer("/result/value")
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        if out_v.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                            step_results.push(
                                json!({"action": "select", "value": out_v["value"], "ok": true}),
                            );
                            break;
                        }
                        let reason = out_v
                            .get("reason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        if reason == "element not found" {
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
                        return Err(format_step_error(
                            idx,
                            steps.len(),
                            action,
                            step,
                            anyhow!("select failed: {reason}"),
                        ));
                    }
                }
                "upload" => {
                    let files: Vec<String> = step
                        .get("files")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .ok_or_else(|| anyhow!("missing 'files' array for upload"))?;
                    let resolve_js = dom_js::resolve_element_js(&target_entry_js);
                    let deadline = autowait_ms
                        .filter(|&ms| ms > 0)
                        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                    let resolved_obj_id: Option<String> = loop {
                        let eval_obj = self
                            .call_tab_cdp_dialog_aware(
                                &profile,
                                &tab_id,
                                &mut sess,
                                "Runtime.evaluate",
                                json!({"expression": resolve_js}),
                            )
                            .await?;
                        if eval_obj.get("dialog_opened").is_some() {
                            break None;
                        }
                        if let Some(exc) = eval_obj.get("exceptionDetails") {
                            return Err(format_step_error(
                                idx,
                                steps.len(),
                                action,
                                step,
                                anyhow!("upload locate failed: {exc}"),
                            ));
                        }
                        if let Some(oid) = eval_obj
                            .pointer("/result/objectId")
                            .and_then(|v| v.as_str())
                        {
                            break Some(oid.to_string());
                        }
                        match deadline {
                            Some(dl) if tokio::time::Instant::now() < dl => {
                                tokio::time::sleep(Duration::from_millis(
                                    SELECTOR_AUTOWAIT_POLL_MS,
                                ))
                                .await;
                            }
                            _ => {
                                return Err(format_step_error(
                                    idx,
                                    steps.len(),
                                    action,
                                    step,
                                    anyhow!("file input element not found for upload"),
                                ));
                            }
                        }
                    };
                    if let Some(obj_id) = resolved_obj_id {
                        self.call_tab_cdp(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "DOM.setFileInputFiles",
                            json!({"objectId": obj_id, "files": files}),
                        )
                        .await?;
                        step_results
                            .push(json!({"action": "upload", "files": files.len(), "ok": true}));
                    } else {
                        step_results.push(
                            json!({"action": "upload", "ok": false, "blocked_by_dialog": true}),
                        );
                    }
                }
                "dialog" => {
                    let accept = step.get("accept").and_then(|v| v.as_bool()).unwrap_or(true);
                    let mut p = json!({"accept": accept});
                    if let Some(pt) = step.get("prompt_text").and_then(|v| v.as_str()) {
                        p["promptText"] = json!(pt);
                    }
                    let dlg_res = self
                        .call_tab_cdp(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Page.handleJavaScriptDialog",
                            p,
                        )
                        .await;
                    // Clear tracked dialog state on success or when Chrome reports no dialog is open
                    match dlg_res {
                        Ok(_) => {
                            sess.clear_pending_dialog();
                            step_results.push(
                                json!({"action": "dialog", "accept": accept, "ok": true}),
                            );
                        }
                        Err(e) => {
                            if e.to_string().contains("No dialog is showing") {
                                sess.clear_pending_dialog();
                            }
                            return Err(e);
                        }
                    }
                }
                "scroll" => {
                    let dx = step.get("delta_x").and_then(|v| v.as_i64()).unwrap_or(0);
                    let dy = step.get("delta_y").and_then(|v| v.as_i64()).unwrap_or(500);
                    let js = dom_js::scroll_by_js(dx, dy);
                    let res = self
                        .call_tab_cdp_dialog_aware(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Runtime.evaluate",
                            json!({"expression": js, "returnByValue": true}),
                        )
                        .await?;
                    step_results.push(json!({"action": "scroll", "scrollY": res.pointer("/result/value"), "ok": true}));
                }
                "wait_ms" => {
                    let ms = step
                        .get("ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(500)
                        .min(15_000);
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    step_results.push(json!({"action": "wait_ms", "ms": ms, "ok": true}));
                }
                "navigate" => {
                    let url = step
                        .get("url")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow!("navigate step requires 'url'"))?;
                    let wait_for_load = step
                        .get("wait_for_load")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let wait_ms = step
                        .get("timeout_ms")
                        .or_else(|| step.get("wait_ms"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(8_000)
                        .min(20_000);
                    self.call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.navigate",
                        json!({"url": url}),
                    )
                    .await?;
                    if wait_for_load && url != "about:blank" {
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        while tokio::time::Instant::now() < deadline {
                            if let Ok(r) = self
                                .call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Runtime.evaluate",
                                    json!({"expression": "document.readyState", "returnByValue": true}),
                                )
                                .await
                            {
                                if r.get("dialog_opened").is_some()
                                    || r.pointer("/result/value").and_then(|v| v.as_str())
                                        == Some("complete")
                                {
                                    break;
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                    }
                    self.last_snapshots
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&tab_id);
                    step_results.push(json!({"action": "navigate", "url": url, "ok": true}));
                }
                "wait_for" => {
                    let timeout_ms = step
                        .get("ms")
                        .or_else(|| step.get("timeout_ms"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(5000)
                        .min(20_000);
                    let sel = step.get("selector").and_then(|v| v.as_str());
                    let text = step.get("text").and_then(|v| v.as_str());
                    let url_contains = step.get("url_contains").and_then(|v| v.as_str());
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
                        if let Ok(r) = self
                            .call_tab_cdp_dialog_aware(
                                &profile,
                                &tab_id,
                                &mut sess,
                                "Runtime.evaluate",
                                json!({"expression": check_js, "returnByValue": true}),
                            )
                            .await
                        {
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
                        step_results.push(
                            json!({"action": "wait_for", "ok": false, "blocked_by_dialog": true}),
                        );
                    } else {
                        if !found {
                            return Err(anyhow!("wait_for timed out after {timeout_ms}ms"));
                        }
                        step_results.push(json!({"action": "wait_for", "ok": true}));
                    }
                }
                "emulate" => {
                    if let (Some(w), Some(h)) = (
                        step.get("width").and_then(|v| v.as_i64()),
                        step.get("height").and_then(|v| v.as_i64()),
                    ) {
                        let mobile = step
                            .get("mobile")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let dsf = step
                            .get("device_scale_factor")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(1.0);
                        self.call_tab_cdp(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Emulation.setDeviceMetricsOverride",
                            json!({"width": w, "height": h, "deviceScaleFactor": dsf, "mobile": mobile}),
                        )
                        .await?;
                    }
                    let mut features = Vec::new();
                    if let Some(dark) = step.get("dark_mode").and_then(|v| v.as_bool()) {
                        features.push(json!({"name": "prefers-color-scheme", "value": if dark { "dark" } else { "light" }}));
                    }
                    if let Some(rm) = step.get("reduced_motion").and_then(|v| v.as_bool()) {
                        features.push(json!({"name": "prefers-reduced-motion", "value": if rm { "reduce" } else { "no-preference" }}));
                    }
                    if !features.is_empty() {
                        self.call_tab_cdp(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Emulation.setEmulatedMedia",
                            json!({"features": features}),
                        )
                        .await?;
                    }
                    step_results.push(json!({"action": "emulate", "ok": true}));
                }
                "block_urls" => {
                    let patterns: Vec<String> = step
                        .get("patterns")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    self.call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Network.setBlockedURLs",
                        json!({"urls": patterns}),
                    )
                    .await?;
                    step_results
                        .push(json!({"action": "block_urls", "count": patterns.len(), "ok": true}));
                }
                other => return Err(anyhow!("unknown browser action '{other}'")),
            }

            if action != "dialog" {
                if let Some(dlg) = sess
                    .pending_dialog
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                {
                    if let Some(last) = step_results.last_mut() {
                        last["pending_dialog"] = dlg;
                    }
                    dialog_blocked = true;
                }
            } else {
                dialog_blocked = false;
            }
        }

        let out = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "steps": step_results
        });
        if let Some(obs_mode) = observe_mode {
            if !dialog_blocked && !matches!(last_action, Some("wait_ms") | Some("wait_for")) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let snap_args = build_observe_snapshot_args(args, obs_mode, None, false);
            return match self
                .snapshot_on_session(&profile, &tab_id, &mut sess, &snap_args)
                .await
            {
                Ok(snap) => Ok(merge_act_snapshot(out, snap)),
                Err(e) => Ok(attach_snapshot_error(out, &e)),
            };
        }
        Ok(out)
    }
}
