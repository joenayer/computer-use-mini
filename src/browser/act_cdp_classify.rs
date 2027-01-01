use anyhow::{anyhow, Result};
use serde_json::{json, Value};

/// Returns the raw `dialog_opened` value when a dialog-aware CDP response reports an
/// opened JavaScript dialog (`Object` or `Bool(true)`). Absent, `null`, `false`, and
/// other non-dialog values return `None`.
fn dialog_opened_value(val: &Value) -> Option<&Value> {
    val.get("dialog_opened")
        .filter(|v| matches!(v, Value::Object(_) | Value::Bool(true)))
}

/// Returns `true` when a dialog-aware CDP response reports an opened JavaScript dialog.
/// `call_tab_cdp_dialog_aware` returns `{"dialog_opened": <object>}` (or `true`), while
/// absent, `null`, or `false` values must not trigger dialog-blocked handling.
pub(in crate::browser) fn is_dialog_opened(val: &Value) -> bool {
    dialog_opened_value(val).is_some()
}

/// Resolves structured dialog metadata (`Object`) from a dialog-aware CDP response.
/// Prefers a non-empty `dialog_opened` object; when `dialog_opened` is `true` or an
/// empty object `{}`, falls back to `fallback` (e.g. `pending_dialog_snapshot()`) when
/// it is a non-empty object. Returns `None` if no dialog is open or no non-empty object
/// metadata is available.
pub(in crate::browser) fn dialog_opened_metadata<'a>(
    val: &'a Value,
    fallback: Option<&'a Value>,
) -> Option<&'a Value> {
    let raw = dialog_opened_value(val)?;
    if raw.as_object().is_some_and(|m| !m.is_empty()) {
        return Some(raw);
    }
    fallback.filter(|f| f.as_object().is_some_and(|m| !m.is_empty()))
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

#[derive(Debug, Clone)]
pub(super) enum DragEndpoint {
    Coords(f64, f64),
    Target(Value),
}

#[derive(Debug, Clone)]
pub(super) struct DragSpec {
    pub(super) from: DragEndpoint,
    pub(super) to: DragEndpoint,
}

pub(super) fn parse_upload_files(step: &Value) -> Result<Vec<String>> {
    let arr = step
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("missing 'files' array for upload"))?;
    if arr.is_empty() {
        return Err(anyhow!("upload requires a non-empty 'files' array"));
    }
    let mut files = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("upload 'files[{idx}]' must be a non-empty string"))?;
        files.push(s.to_string());
    }
    Ok(files)
}

fn parse_drag_endpoint(
    step: &Value,
    ref_key: &str,
    sel_key: &str,
    x_key: &str,
    y_key: &str,
) -> Result<DragEndpoint> {
    if let Some(r) = step.get(ref_key).filter(|v| !v.is_null()) {
        if let Some(n) = r.as_u64() {
            return Ok(DragEndpoint::Target(json!({"ref": n})));
        }
        if let Some(s) = r.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(DragEndpoint::Target(json!({"ref": s})));
        }
        return Err(anyhow!(
            "drag '{ref_key}' must be a non-negative integer or non-empty ref string"
        ));
    }
    if let Some(raw_sel) = step.get(sel_key).filter(|v| !v.is_null()) {
        let Some(trimmed) = raw_sel.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(anyhow!("drag '{sel_key}' must be a non-empty string"));
        };
        return Ok(DragEndpoint::Target(json!({"selector": trimmed})));
    }
    let x = step
        .get(x_key)
        .and_then(|v| v.as_f64())
        .filter(|n| n.is_finite() && *n >= 0.0)
        .ok_or_else(|| {
            anyhow!(
                "drag '{x_key}' must be a non-negative finite number (or provide '{ref_key}'/'{sel_key}')"
            )
        })?;
    let y = step
        .get(y_key)
        .and_then(|v| v.as_f64())
        .filter(|n| n.is_finite() && *n >= 0.0)
        .ok_or_else(|| {
            anyhow!(
                "drag '{y_key}' must be a non-negative finite number (or provide '{ref_key}'/'{sel_key}')"
            )
        })?;
    Ok(DragEndpoint::Coords(x, y))
}

pub(super) fn resolve_drag_step_spec(step: &Value) -> Result<DragSpec> {
    let from = parse_drag_endpoint(step, "from_ref", "from_selector", "from_x", "from_y")?;
    let to = parse_drag_endpoint(step, "to_ref", "to_selector", "to_x", "to_y")?;
    Ok(DragSpec { from, to })
}

#[derive(Debug, Clone)]
pub(super) struct WaitForSpec {
    pub(super) selector: Option<String>,
    pub(super) text: Option<String>,
    pub(super) url_contains: Option<String>,
    pub(super) url_not_contains: Option<String>,
    pub(super) blocker_cleared: bool,
    pub(super) timeout_ms: u64,
    pub(super) condition_desc: String,
}

pub(super) fn parse_wait_ms(step: &Value) -> u64 {
    step.get("ms")
        .and_then(|v| v.as_u64())
        .or_else(|| step.get("wait_ms").and_then(|v| v.as_u64()))
        .unwrap_or(500)
        .min(15_000)
}

fn parse_optional_non_empty_str(step: &Value, action: &str, key: &str) -> Result<Option<String>> {
    let Some(val) = step.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let s = val
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("{action} '{key}' must be a non-empty string"))?;
    Ok(Some(s.to_string()))
}

fn parse_optional_bool(step: &Value, action: &str, key: &str, default: bool) -> Result<bool> {
    let Some(val) = step.get(key).filter(|v| !v.is_null()) else {
        return Ok(default);
    };
    val.as_bool()
        .ok_or_else(|| anyhow!("{action} '{key}' must be a boolean"))
}

pub(super) fn parse_wait_for_spec(step: &Value) -> Result<WaitForSpec> {
    let selector = parse_optional_non_empty_str(step, "wait_for", "selector")?;
    let text = parse_optional_non_empty_str(step, "wait_for", "text")?;
    let url_contains = parse_optional_non_empty_str(step, "wait_for", "url_contains")?;
    let url_not_contains = parse_optional_non_empty_str(step, "wait_for", "url_not_contains")?;
    let blocker_cleared = parse_optional_bool(step, "wait_for", "blocker_cleared", false)?;

    if selector.is_none()
        && text.is_none()
        && url_contains.is_none()
        && url_not_contains.is_none()
        && !blocker_cleared
    {
        return Err(anyhow!(
            "wait_for requires 'selector', 'text', 'url_contains', 'url_not_contains', or 'blocker_cleared'"
        ));
    }

    let max_timeout = if blocker_cleared || url_not_contains.is_some() {
        120_000
    } else {
        20_000
    };
    let timeout_ms = step
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .or_else(|| step.get("ms").and_then(|v| v.as_u64()))
        .unwrap_or(5_000)
        .clamp(100, max_timeout);

    let mut awaited_parts: Vec<String> = Vec::new();
    if let Some(s) = selector.as_deref() {
        awaited_parts.push(format!("selector={s:?}"));
    }
    if let Some(t) = text.as_deref() {
        awaited_parts.push(format!("text={t:?}"));
    }
    if let Some(u) = url_contains.as_deref() {
        awaited_parts.push(format!("url_contains={u:?}"));
    }
    if let Some(u_not) = url_not_contains.as_deref() {
        awaited_parts.push(format!("url_not_contains={u_not:?}"));
    }
    if blocker_cleared {
        awaited_parts.push("blocker_cleared=true".to_string());
    }

    Ok(WaitForSpec {
        selector,
        text,
        url_contains,
        url_not_contains,
        blocker_cleared,
        timeout_ms,
        condition_desc: awaited_parts.join(" && "),
    })
}

#[derive(Debug, Clone)]
pub(super) struct NavigateSpec {
    pub(super) url: String,
    pub(super) wait_for_load: bool,
    pub(super) wait_ms: u64,
}

pub(super) fn parse_navigate_spec(step: &Value) -> Result<NavigateSpec> {
    let url = step
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("navigate step requires 'url'"))?
        .to_string();
    let wait_for_load = parse_optional_bool(step, "navigate", "wait_for_load", true)?;
    let wait_ms = step
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .or_else(|| step.get("wait_ms").and_then(|v| v.as_u64()))
        .unwrap_or(8_000)
        .clamp(500, 20_000);
    Ok(NavigateSpec {
        url,
        wait_for_load,
        wait_ms,
    })
}

#[derive(Debug, Clone)]
pub(super) struct EmulateMetrics {
    pub(super) width: i64,
    pub(super) height: i64,
    pub(super) device_scale_factor: f64,
    pub(super) mobile: bool,
}

#[derive(Debug, Clone)]
pub(super) struct EmulateSpec {
    pub(super) metrics: Option<EmulateMetrics>,
    pub(super) dark_mode: Option<bool>,
    pub(super) reduced_motion: Option<bool>,
}

fn parse_emulate_dim(val: &Value, name: &str) -> Result<i64> {
    let n = val
        .as_f64()
        .filter(|x| x.is_finite() && *x >= 1.0 && *x <= 16_384.0)
        .ok_or_else(|| anyhow!("emulate '{name}' must be a finite number in 1..=16384"))?;
    Ok(n.round() as i64)
}

pub(super) fn parse_emulate_spec(step: &Value) -> Result<EmulateSpec> {
    let raw_w = step.get("width").filter(|v| !v.is_null());
    let raw_h = step.get("height").filter(|v| !v.is_null());
    let metrics = match (raw_w, raw_h) {
        (Some(w_val), Some(h_val)) => {
            let width = parse_emulate_dim(w_val, "width")?;
            let height = parse_emulate_dim(h_val, "height")?;
            let device_scale_factor = match step.get("device_scale_factor").filter(|v| !v.is_null())
            {
                Some(v) => v
                    .as_f64()
                    .filter(|x| x.is_finite() && *x > 0.0 && *x <= 10.0)
                    .ok_or_else(|| {
                        anyhow!("emulate 'device_scale_factor' must be a finite number in (0, 10]")
                    })?,
                None => 1.0,
            };
            let mobile = match step.get("mobile").filter(|v| !v.is_null()) {
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| anyhow!("emulate 'mobile' must be a boolean"))?,
                None => false,
            };
            Some(EmulateMetrics {
                width,
                height,
                device_scale_factor,
                mobile,
            })
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(anyhow!(
                "emulate requires both 'width' and 'height' when setting viewport metrics"
            ));
        }
        (None, None) => {
            if step
                .get("device_scale_factor")
                .is_some_and(|v| !v.is_null())
                || step.get("mobile").is_some_and(|v| !v.is_null())
            {
                return Err(anyhow!(
                    "emulate 'device_scale_factor' and 'mobile' require both 'width' and 'height'"
                ));
            }
            None
        }
    };

    let dark_mode = match step.get("dark_mode").filter(|v| !v.is_null()) {
        Some(v) => Some(
            v.as_bool()
                .ok_or_else(|| anyhow!("emulate 'dark_mode' must be a boolean"))?,
        ),
        None => None,
    };
    let reduced_motion = match step.get("reduced_motion").filter(|v| !v.is_null()) {
        Some(v) => Some(
            v.as_bool()
                .ok_or_else(|| anyhow!("emulate 'reduced_motion' must be a boolean"))?,
        ),
        None => None,
    };

    if metrics.is_none() && dark_mode.is_none() && reduced_motion.is_none() {
        return Err(anyhow!(
            "emulate requires viewport ('width' and 'height'), 'dark_mode', or 'reduced_motion'"
        ));
    }

    Ok(EmulateSpec {
        metrics,
        dark_mode,
        reduced_motion,
    })
}

pub(super) fn parse_block_urls_spec(step: &Value) -> Result<Vec<String>> {
    let arr = step
        .get("patterns")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("block_urls step requires 'patterns' array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let trimmed = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("block_urls 'patterns[{idx}]' must be a non-empty string"))?;
        out.push(trimmed.to_string());
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub(super) struct DialogSpec {
    pub(super) accept: bool,
    pub(super) prompt_text: Option<String>,
}

pub(super) fn parse_dialog_spec(step: &Value) -> Result<DialogSpec> {
    let accept = match step.get("accept").filter(|v| !v.is_null()) {
        Some(v) => v
            .as_bool()
            .ok_or_else(|| anyhow!("dialog 'accept' must be a boolean"))?,
        None => true,
    };
    let prompt_text = match step.get("prompt_text").filter(|v| !v.is_null()) {
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| anyhow!("dialog 'prompt_text' must be a string"))?
                .to_string(),
        ),
        None => None,
    };
    Ok(DialogSpec {
        accept,
        prompt_text,
    })
}

pub(super) fn parse_text_input_value<'a>(step: &'a Value, action: &str) -> Result<&'a str> {
    let keys: [&str; 2] = if action == "fill" {
        ["value", "text"]
    } else {
        ["text", "value"]
    };
    for key in keys {
        if let Some(v) = step.get(key).filter(|v| !v.is_null()) {
            return v
                .as_str()
                .ok_or_else(|| anyhow!("{action} '{key}' must be a string"));
        }
    }
    Err(anyhow!("missing 'text' or 'value' for {action}"))
}

pub(super) fn parse_select_value(step: &Value) -> Result<&str> {
    for key in ["value", "text", "label"] {
        if let Some(v) = step.get(key).filter(|v| !v.is_null()) {
            return v
                .as_str()
                .ok_or_else(|| anyhow!("select '{key}' must be a string"));
        }
    }
    Err(anyhow!("missing 'value', 'text', or 'label' for select"))
}

pub(super) fn parse_pointer_coords(step: &Value, action: &str) -> Result<Option<(f64, f64)>> {
    let raw_x = step.get("x").filter(|v| !v.is_null());
    let raw_y = step.get("y").filter(|v| !v.is_null());
    match (raw_x, raw_y) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => {
            Err(anyhow!("{action} requires both 'x' and 'y' coordinates"))
        }
        (Some(xv), Some(yv)) => {
            let x = xv
                .as_f64()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .ok_or_else(|| anyhow!("{action} 'x' must be a non-negative finite number"))?;
            let y = yv
                .as_f64()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .ok_or_else(|| anyhow!("{action} 'y' must be a non-negative finite number"))?;
            Ok(Some((x, y)))
        }
    }
}

pub(super) fn simple_step_dialog_blocked(action: &str, dlg: Option<&Value>) -> Value {
    super::build_dialog_blocked_payload(json!({"action": action, "ok": false}), dlg, false)
}

pub(super) fn step_dialog_blocked_with_res(
    action: &str,
    res: Option<&Value>,
    fallback: Option<&Value>,
) -> Value {
    let dlg = res
        .and_then(|r| dialog_opened_metadata(r, fallback))
        .or_else(|| fallback.filter(|v| v.as_object().is_some_and(|m| !m.is_empty())));
    simple_step_dialog_blocked(action, dlg)
}

pub(super) fn step_dialog_blocked(
    action: &str,
    res: Option<&Value>,
    sess: &super::cdp::TabSession,
) -> Value {
    let live = sess.pending_dialog_snapshot();
    step_dialog_blocked_with_res(action, res, live.as_ref())
}

pub(super) fn classify_simple_step_cdp_result_with_fallback(
    action: &str,
    res: &Value,
    fallback: Option<&Value>,
) -> Option<Value> {
    if is_dialog_opened(res) {
        let dlg = dialog_opened_metadata(res, fallback);
        return Some(simple_step_dialog_blocked(action, dlg));
    }
    None
}

#[cfg(test)]
pub(super) fn classify_simple_step_cdp_result(action: &str, res: &Value) -> Option<Value> {
    classify_simple_step_cdp_result_with_fallback(action, res, None)
}

pub(in crate::browser) fn format_frame_dialog_blocked_error(
    frame_idx: usize,
    dlg: Option<&Value>,
) -> anyhow::Error {
    let dtype = dlg
        .and_then(|d| d.get("type"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let detail = dlg
        .and_then(|d| d.get("message"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| format!(" ({m})"))
        .unwrap_or_default();
    anyhow!(
        "dialog_blocked: cross-origin frame f{frame_idx} blocked by open JavaScript {dtype} dialog{detail}. Dismiss it with browser_act(action='dialog', accept=true|false) and retry."
    )
}

pub(in crate::browser) fn ensure_frame_cdp_not_dialog_blocked(
    frame_idx: usize,
    res: &Value,
    fallback_dlg: Option<&Value>,
) -> Result<()> {
    if is_dialog_opened(res) {
        let dlg = dialog_opened_metadata(res, fallback_dlg);
        return Err(format_frame_dialog_blocked_error(frame_idx, dlg));
    }
    Ok(())
}

pub(super) fn build_emulate_metrics_params(m: &EmulateMetrics) -> Value {
    json!({
        "width": m.width,
        "height": m.height,
        "deviceScaleFactor": m.device_scale_factor,
        "mobile": m.mobile,
    })
}

pub(super) fn build_emulated_media_features(spec: &EmulateSpec) -> Vec<Value> {
    let mut features = Vec::new();
    if let Some(dark) = spec.dark_mode {
        features.push(
            json!({"name": "prefers-color-scheme", "value": if dark { "dark" } else { "light" }}),
        );
    }
    if let Some(rm) = spec.reduced_motion {
        features.push(json!({"name": "prefers-reduced-motion", "value": if rm { "reduce" } else { "no-preference" }}));
    }
    features
}

impl super::BrowserEngine {
    pub(super) async fn call_step_cdp_dialog_aware(
        &self,
        ctx: &super::act_steps::StepCtx<'_>,
        sess: &mut std::sync::Arc<super::cdp::TabSession>,
        method: &str,
        params: Value,
        action: &str,
    ) -> Result<Option<Value>> {
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(Some(simple_step_dialog_blocked(action, Some(&dlg))));
        }
        let res = match self
            .call_tab_cdp_dialog_aware(ctx.profile, ctx.tab_id, sess, method, params)
            .await
        {
            Ok(v) => v,
            Err(e) if super::cdp::is_cdp_timeout_error(&e) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(Some(simple_step_dialog_blocked(action, Some(&dlg))));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if !is_dialog_opened(&res) {
            return Ok(None);
        }
        let live = sess.pending_dialog_snapshot();
        Ok(classify_simple_step_cdp_result_with_fallback(
            action,
            &res,
            live.as_ref(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_dialog_opened_helpers_classify_and_resolve_metadata() {
        let obj = json!({"type": "confirm", "message": "Leave page?"});
        let live = json!({"type": "prompt", "message": "Enter token"});

        let with_obj = json!({"dialog_opened": obj});
        assert!(is_dialog_opened(&with_obj));
        assert_eq!(dialog_opened_metadata(&with_obj, Some(&live)), Some(&obj));
        let with_empty = json!({"dialog_opened": {}});
        assert!(is_dialog_opened(&with_empty));
        assert_eq!(
            dialog_opened_metadata(&with_empty, Some(&live)),
            Some(&live)
        );
        assert_eq!(dialog_opened_metadata(&with_empty, None), None);
        let with_true = json!({"dialog_opened": true});
        assert!(is_dialog_opened(&with_true));
        assert_eq!(dialog_opened_metadata(&with_true, Some(&live)), Some(&live));
        assert_eq!(dialog_opened_metadata(&with_true, None), None);
        for bad_fb in [json!("not-an-object"), json!({})] {
            assert_eq!(dialog_opened_metadata(&with_true, Some(&bad_fb)), None);
            assert_eq!(dialog_opened_metadata(&with_empty, Some(&bad_fb)), None);
        }

        // Absent, null, false, and non-object/non-bool values must never trigger dialog-blocked.
        for clean in [
            json!({}),
            json!({"dialog_opened": null}),
            json!({"dialog_opened": false}),
            json!({"dialog_opened": "alert"}),
            json!({"dialog_opened": 1}),
            json!({"dialog_opened": []}),
        ] {
            assert!(!is_dialog_opened(&clean), "must not trigger for {clean}");
            assert!(
                dialog_opened_metadata(&clean, Some(&live)).is_none(),
                "must return None for {clean}"
            );
        }

        // Frame dialog guard uses empty-object fallback too.
        let err = ensure_frame_cdp_not_dialog_blocked(2, &with_empty, Some(&live))
            .expect_err("empty dialog_opened object must block frame CDP")
            .to_string();
        assert!(
            err.contains("f2") && err.contains("prompt") && err.contains("Enter token"),
            "expected fallback metadata in error, got: {err}"
        );
    }

    #[test]
    fn fill_type_step_cdp_dialog_classifier_handles_object_bool_empty_fallback_and_clean() {
        let cls = classify_simple_step_cdp_result_with_fallback;
        let live = json!({"type": "confirm", "message": "Submit order?"});
        let obj = json!({"dialog_opened": {"type": "alert", "message": "Invalid input"}});
        let b = cls("fill", &obj, Some(&live)).unwrap();
        assert_eq!(b["action"], "fill");
        assert_eq!(b["ok"], false);
        assert_eq!(b["blocked_by_dialog"], true);
        assert_eq!(b["dialog_type"], "alert");
        assert_eq!(b["pending_dialog"]["message"], "Invalid input");
        for payload in [json!({"dialog_opened": true}), json!({"dialog_opened": {}})] {
            let t = cls("type", &payload, Some(&live)).unwrap();
            assert_eq!(t["action"], "type");
            assert_eq!(t["ok"], false);
            assert_eq!(t["blocked_by_dialog"], true);
            assert_eq!(t["dialog_type"], "confirm");
            assert_eq!(t["pending_dialog"]["message"], "Submit order?");
        }
        let empty_fb = json!({});
        for fb in [Some(&empty_fb), None] {
            let u = cls("fill", &json!({"dialog_opened": true}), fb).unwrap();
            assert_eq!(u["blocked_by_dialog"], true);
            assert_eq!(u["dialog_type"], "unknown");
            assert!(u["pending_dialog"].is_object());
        }
        for clean in [
            json!({}),
            json!({"dialog_opened": null}),
            json!({"dialog_opened": false}),
        ] {
            assert!(cls("fill", &clean, Some(&live)).is_none());
        }
    }
}
