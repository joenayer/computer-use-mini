use super::cdp::{ActiveProfile, TabSession};
use super::snapshot::{attach_snapshot_error, merge_act_snapshot};
use super::transport::{build_observe_snapshot_args, ActExtensionRequest, ExtensionCommand};
use super::BrowserEngine;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SELECTOR_AUTOWAIT_DEFAULT_MS: u64 = 1500;
const SELECTOR_AUTOWAIT_MAX_MS: u64 = 10_000;
pub(super) const SELECTOR_AUTOWAIT_POLL_MS: u64 = 50;

pub(super) const SPA_SETTLE_QUIET_MS: u64 = 180;
pub(super) const SPA_SETTLE_MAX_MS: u64 = 1_500;
pub(super) const SPA_SETTLE_POLL_MS: u64 = 40;
const SPA_SETTLE_HARD_CAP_MS: u64 = 20_000;
const SPA_SETTLE_PROBE_JS: &str = "(() => ({ ready: document.readyState === 'complete', fp: (((document.body ? (document.body.textContent || '').length : 0) * 131) + document.getElementsByTagName('*').length) >>> 0 }))()";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SettleConfig {
    pub quiet_window_ms: u64,
    pub max_wait_ms: u64,
    pub poll_interval_ms: u64,
}

impl Default for SettleConfig {
    fn default() -> Self {
        Self {
            quiet_window_ms: SPA_SETTLE_QUIET_MS,
            max_wait_ms: SPA_SETTLE_MAX_MS,
            poll_interval_ms: SPA_SETTLE_POLL_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SettleSignal {
    pub dom_fingerprint: u64,
    pub pending_network: u64,
    pub navigating: bool,
    pub dialog_open: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SettleReason {
    QuietWindow,
    DialogOpened,
    TimedOut,
    ProbeError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SettleOutcome {
    pub settled: bool,
    pub reason: SettleReason,
    pub elapsed_ms: u64,
    pub polls: usize,
}

struct SettleTracker {
    quiet_window: Duration,
    poll_interval: Duration,
    start: tokio::time::Instant,
    deadline: tokio::time::Instant,
    last_fingerprint: Option<u64>,
    quiet_since: Option<tokio::time::Instant>,
    polls: usize,
}

impl SettleTracker {
    fn new(config: SettleConfig, now: tokio::time::Instant) -> Self {
        let max_wait = Duration::from_millis(config.max_wait_ms.min(SPA_SETTLE_HARD_CAP_MS));
        let quiet_window = Duration::from_millis(config.quiet_window_ms).min(max_wait);
        let poll_interval = Duration::from_millis(config.poll_interval_ms.max(5));
        Self {
            quiet_window,
            poll_interval,
            start: now,
            deadline: now + max_wait,
            last_fingerprint: None,
            quiet_since: None,
            polls: 0,
        }
    }

    fn record(&mut self, sig: &SettleSignal, now: tokio::time::Instant) -> Option<SettleReason> {
        self.polls += 1;
        if sig.dialog_open {
            return Some(SettleReason::DialogOpened);
        }
        let idle = !sig.navigating && sig.pending_network == 0;
        if idle {
            if self.last_fingerprint == Some(sig.dom_fingerprint) {
                let qs = *self.quiet_since.get_or_insert(now);
                if now.saturating_duration_since(qs) >= self.quiet_window {
                    return Some(SettleReason::QuietWindow);
                }
            } else {
                self.last_fingerprint = Some(sig.dom_fingerprint);
                self.quiet_since = Some(now);
                if self.quiet_window.is_zero() {
                    return Some(SettleReason::QuietWindow);
                }
            }
        } else {
            self.last_fingerprint = Some(sig.dom_fingerprint);
            self.quiet_since = None;
        }
        if now >= self.deadline {
            return Some(SettleReason::TimedOut);
        }
        None
    }

    fn next_sleep(&self, now: tokio::time::Instant) -> Option<Duration> {
        if now >= self.deadline {
            return None;
        }
        let remaining_deadline = self.deadline.saturating_duration_since(now);
        let mut sleep = self.poll_interval.min(remaining_deadline);
        if let Some(qs) = self.quiet_since {
            let elapsed_quiet = now.saturating_duration_since(qs);
            if elapsed_quiet < self.quiet_window {
                let remaining_quiet = self.quiet_window.saturating_sub(elapsed_quiet);
                sleep = sleep.min(remaining_quiet.max(Duration::from_millis(1)));
            }
        }
        Some(sleep)
    }

    fn finish(&self, reason: SettleReason, now: tokio::time::Instant) -> SettleOutcome {
        SettleOutcome {
            settled: matches!(
                reason,
                SettleReason::QuietWindow | SettleReason::DialogOpened
            ),
            reason,
            elapsed_ms: now.saturating_duration_since(self.start).as_millis() as u64,
            polls: self.polls,
        }
    }
}

pub(super) fn count_pending_network_requests(network_events: &Mutex<VecDeque<Value>>) -> u64 {
    let guard = network_events.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .filter(|ev| {
            ev.get("event").and_then(|v| v.as_str()) == Some("request")
                && !matches!(
                    ev.get("type").and_then(|v| v.as_str()),
                    Some("EventSource" | "WebSocket")
                )
        })
        .count() as u64
}

#[cfg(test)]
async fn wait_for_spa_settle<F, Fut>(config: SettleConfig, mut probe: F) -> SettleOutcome
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<SettleSignal>>,
{
    let mut tracker = SettleTracker::new(config, tokio::time::Instant::now());
    loop {
        let sig = match probe().await {
            Ok(s) => s,
            Err(_) => {
                return tracker.finish(SettleReason::ProbeError, tokio::time::Instant::now());
            }
        };
        let now = tokio::time::Instant::now();
        if let Some(reason) = tracker.record(&sig, now) {
            return tracker.finish(reason, now);
        }
        let Some(sleep_dur) = tracker.next_sleep(now) else {
            return tracker.finish(SettleReason::TimedOut, now);
        };
        tokio::time::sleep(sleep_dur).await;
    }
}

pub(super) fn selector_autowait_timeout_ms(
    action: &str,
    step: &Value,
    top_args: &Value,
) -> Option<u64> {
    if !matches!(
        action,
        "click" | "double_click" | "right_click" | "fill" | "type" | "select" | "hover" | "upload"
    ) {
        return None;
    }
    if step.get("ref").and_then(|v| v.as_u64()).is_some() {
        return None;
    }
    let has_selector = step
        .get("selector")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    if !has_selector {
        return None;
    }
    let ms = step
        .get("timeout_ms")
        .or_else(|| top_args.get("timeout_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(SELECTOR_AUTOWAIT_DEFAULT_MS)
        .min(SELECTOR_AUTOWAIT_MAX_MS);
    Some(ms)
}

fn is_selector_not_found_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("option not found") || (lower.contains("tab") && lower.contains("not found"))
    {
        return false;
    }
    lower.contains("element not found")
        || lower.contains("selector not found")
        || lower.contains("no element")
        || lower.contains("could not find element")
        || lower.contains("cannot find element")
}

fn extension_result_not_found_reason(val: &Value) -> Option<String> {
    let check_obj = |obj: &Value| -> Option<String> {
        if obj.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            let msg = obj
                .get("error")
                .or_else(|| obj.get("reason"))
                .and_then(|v| v.as_str())?;
            if is_selector_not_found_error(msg) {
                return Some(msg.to_string());
            }
        }
        None
    };
    if let Some(reason) = check_obj(val) {
        return Some(reason);
    }
    if let Some(steps) = val.get("steps").and_then(|v| v.as_array()) {
        for s in steps {
            if let Some(reason) = check_obj(s) {
                return Some(reason);
            }
        }
    }
    None
}

#[cfg(test)]
fn build_extension_step_args(
    step: &Value,
    top_args: &Value,
    resolved_tab_id: Option<&Value>,
) -> Value {
    ActExtensionRequest::from_step(step, top_args, resolved_tab_id).into_value()
}

fn steps_need_selector_autowait(steps: &[Value], top_args: &Value) -> bool {
    steps.iter().any(|step| {
        step.get("action")
            .and_then(|v| v.as_str())
            .and_then(|action| selector_autowait_timeout_ms(action, step, top_args))
            .is_some_and(|ms| ms > 0)
    })
}

pub(super) fn format_step_error(
    idx: usize,
    total: usize,
    action: &str,
    step: &Value,
    err: anyhow::Error,
) -> anyhow::Error {
    if total <= 1 {
        return err;
    }
    if let Some(sel) = step
        .get("selector")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        anyhow!(
            "step {}/{total} ({action} selector '{sel}'): {err}",
            idx + 1
        )
    } else {
        anyhow!("step {}/{total} ({action}): {err}", idx + 1)
    }
}

async fn poll_until_ready<T, F, Fut>(
    timeout_ms: Option<u64>,
    poll_interval_ms: u64,
    mut attempt: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, (anyhow::Error, bool)>>,
{
    let deadline = timeout_ms
        .filter(|&ms| ms > 0)
        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
    loop {
        match attempt().await {
            Ok(val) => return Ok(val),
            Err((err, retryable)) => {
                if retryable {
                    if let Some(dl) = deadline {
                        let now = tokio::time::Instant::now();
                        if now < dl {
                            let sleep_dur = Duration::from_millis(poll_interval_ms)
                                .min(dl.saturating_duration_since(now));
                            tokio::time::sleep(sleep_dur).await;
                            continue;
                        }
                    }
                }
                return Err(err);
            }
        }
    }
}

impl BrowserEngine {
    pub(super) async fn settle_cdp_session(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        config: SettleConfig,
    ) -> SettleOutcome {
        let mut tracker = SettleTracker::new(config, tokio::time::Instant::now());
        loop {
            if sess
                .pending_dialog
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
            {
                let sig = SettleSignal {
                    dom_fingerprint: 0,
                    pending_network: 0,
                    navigating: false,
                    dialog_open: true,
                };
                let now = tokio::time::Instant::now();
                let reason = tracker
                    .record(&sig, now)
                    .unwrap_or(SettleReason::DialogOpened);
                return tracker.finish(reason, now);
            }

            let eval_res = self
                .call_tab_cdp_dialog_aware(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": SPA_SETTLE_PROBE_JS, "returnByValue": true}),
                )
                .await;

            let now = tokio::time::Instant::now();
            let sig = match eval_res {
                Ok(v) => {
                    if v.get("dialog_opened").is_some() {
                        SettleSignal {
                            dom_fingerprint: 0,
                            pending_network: 0,
                            navigating: false,
                            dialog_open: true,
                        }
                    } else {
                        let val = v.pointer("/result/value");
                        let ready = val
                            .and_then(|x| x.get("ready"))
                            .and_then(|x| x.as_bool())
                            .unwrap_or(false);
                        let fp = val
                            .and_then(|x| x.get("fp"))
                            .and_then(|x| x.as_u64())
                            .unwrap_or(0);
                        SettleSignal {
                            dom_fingerprint: fp,
                            pending_network: count_pending_network_requests(&sess.network_events),
                            navigating: !ready,
                            dialog_open: false,
                        }
                    }
                }
                Err(_) => return tracker.finish(SettleReason::ProbeError, now),
            };

            if let Some(reason) = tracker.record(&sig, now) {
                return tracker.finish(reason, now);
            }
            let Some(sleep_dur) = tracker.next_sleep(now) else {
                return tracker.finish(SettleReason::TimedOut, now);
            };
            tokio::time::sleep(sleep_dur).await;
        }
    }

    async fn call_extension_act_with_autowait(
        &self,
        req: ActExtensionRequest,
        autowait_ms: Option<u64>,
    ) -> Result<Value> {
        let Some(ms) = autowait_ms.filter(|&m| m > 0) else {
            return self
                .transport
                .execute_extension(ExtensionCommand::act(req))
                .await;
        };
        let last_soft_val: Mutex<Option<Value>> = Mutex::new(None);
        match poll_until_ready(Some(ms), SELECTOR_AUTOWAIT_POLL_MS, || async {
            match self
                .transport
                .execute_extension(ExtensionCommand::act(req.clone()))
                .await
            {
                Ok(val) => {
                    if let Some(reason) = extension_result_not_found_reason(&val) {
                        *last_soft_val.lock().unwrap_or_else(|e| e.into_inner()) = Some(val);
                        Err((anyhow!("{reason}"), true))
                    } else {
                        Ok(val)
                    }
                }
                Err(e) => {
                    let retryable = is_selector_not_found_error(&e.to_string());
                    Err((e, retryable))
                }
            }
        })
        .await
        {
            Ok(val) => Ok(val),
            Err(e) => {
                if let Some(val) = last_soft_val
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                {
                    Ok(val)
                } else {
                    Err(e)
                }
            }
        }
    }

    async fn observe_extension_act(
        &self,
        act_res: Value,
        args: &Value,
        obs_mode: &str,
        dialog_blocked: bool,
        last_action: Option<&str>,
    ) -> Value {
        if !dialog_blocked && !matches!(last_action, Some("wait_ms") | Some("wait_for")) {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let snap_args = build_observe_snapshot_args(args, obs_mode, act_res.get("tab_id"), true);
        match self.snapshot(&snap_args).await {
            Ok(snap) => merge_act_snapshot(act_res, snap),
            Err(e) => attach_snapshot_error(act_res, &e),
        }
    }

    pub(super) async fn act_extension(
        &self,
        args: &Value,
        observe_mode: Option<&str>,
    ) -> Result<Value> {
        if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
            if steps_need_selector_autowait(steps, args) {
                let mut resolved_tab_id = args.get("tab_id").cloned();
                let mut step_results = Vec::with_capacity(steps.len());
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
                    let step_req =
                        ActExtensionRequest::from_step(step, args, resolved_tab_id.as_ref());
                    let autowait_ms = selector_autowait_timeout_ms(action, step, args);
                    let res = self
                        .call_extension_act_with_autowait(step_req, autowait_ms)
                        .await
                        .map_err(|e| format_step_error(idx, steps.len(), action, step, e))?;

                    if resolved_tab_id.is_none() {
                        if let Some(tid) = res.get("tab_id") {
                            resolved_tab_id = Some(tid.clone());
                        }
                    }

                    let mut step_triggered_dialog = res.get("pending_dialog").is_some()
                        || res.get("blocked_by_dialog").and_then(|v| v.as_bool()) == Some(true);
                    let step_failed = res.get("ok").and_then(|v| v.as_bool()) == Some(false)
                        && !step_triggered_dialog;
                    if let Some(sub_steps) = res.get("steps").and_then(|v| v.as_array()) {
                        for s in sub_steps {
                            if s.get("pending_dialog").is_some()
                                || s.get("blocked_by_dialog").and_then(|v| v.as_bool())
                                    == Some(true)
                            {
                                step_triggered_dialog = true;
                            }
                            step_results.push(s.clone());
                        }
                    } else {
                        let mut item = res;
                        if let Some(obj) = item.as_object_mut() {
                            obj.remove("transport");
                            obj.remove("tab_id");
                        }
                        step_results.push(item);
                    }
                    if step_failed {
                        let err_msg = step_results
                            .last()
                            .and_then(|s| s.get("error").and_then(|e| e.as_str()))
                            .unwrap_or("step returned ok=false");
                        return Err(format_step_error(
                            idx,
                            steps.len(),
                            action,
                            step,
                            anyhow!("{err_msg}"),
                        ));
                    }
                    if action == "dialog" {
                        dialog_blocked = false;
                    } else if step_triggered_dialog {
                        dialog_blocked = true;
                    }
                }

                let mut out = json!({
                    "transport": "extension",
                    "steps": step_results
                });
                if let Some(tid) = resolved_tab_id {
                    out["tab_id"] = tid;
                }
                if let Some(obs_mode) = observe_mode {
                    return Ok(self
                        .observe_extension_act(out, args, obs_mode, dialog_blocked, last_action)
                        .await);
                }
                return Ok(out);
            }
        }

        let autowait_ms = if args.get("steps").and_then(|v| v.as_array()).is_some() {
            None
        } else {
            args.get("action")
                .and_then(|v| v.as_str())
                .and_then(|action| selector_autowait_timeout_ms(action, args, args))
        };

        match observe_mode {
            Some(mode @ ("hybrid" | "semantic")) => {
                let act_req = ActExtensionRequest::from_args_with_observe(args, false);
                let act_res = self
                    .call_extension_act_with_autowait(act_req, autowait_ms)
                    .await?;
                let dialog_blocked = act_res.get("pending_dialog").is_some();
                let last_action = args.get("action").and_then(|v| v.as_str());
                Ok(self
                    .observe_extension_act(act_res, args, mode, dialog_blocked, last_action)
                    .await)
            }
            Some("diff") if args.get("observe").and_then(|v| v.as_str()).is_some() => {
                let act_req = ActExtensionRequest::from_args_with_observe(args, true);
                self.call_extension_act_with_autowait(act_req, autowait_ms)
                    .await
            }
            _ => {
                let act_req = ActExtensionRequest::from_args(args);
                self.call_extension_act_with_autowait(act_req, autowait_ms)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_autowait_timeout_applies_only_to_selector_actions_without_ref() {
        let top = json!({});
        for action in [
            "click",
            "double_click",
            "right_click",
            "fill",
            "type",
            "select",
            "hover",
        ] {
            let step = json!({"action": action, "selector": "#btn"});
            assert_eq!(
                selector_autowait_timeout_ms(action, &step, &top),
                Some(1500)
            );
        }

        // Ref present disables CSS selector auto-wait
        assert_eq!(
            selector_autowait_timeout_ms(
                "click",
                &json!({"action": "click", "ref": 3, "selector": "#btn"}),
                &top
            ),
            None
        );

        // Missing or empty selector disables auto-wait
        assert_eq!(
            selector_autowait_timeout_ms("click", &json!({"action": "click"}), &top),
            None
        );
        assert_eq!(
            selector_autowait_timeout_ms(
                "click",
                &json!({"action": "click", "selector": ""}),
                &top
            ),
            None
        );

        // Non-selector actions do not auto-wait
        assert_eq!(
            selector_autowait_timeout_ms(
                "scroll",
                &json!({"action": "scroll", "selector": "#btn"}),
                &top
            ),
            None
        );

        // Respects step timeout_ms, falls back to top_args timeout_ms, and clamps to 10_000ms
        assert_eq!(
            selector_autowait_timeout_ms(
                "click",
                &json!({"action": "click", "selector": "#btn", "timeout_ms": 400}),
                &json!({"timeout_ms": 2000})
            ),
            Some(400)
        );
        assert_eq!(
            selector_autowait_timeout_ms(
                "fill",
                &json!({"action": "fill", "selector": "#in"}),
                &json!({"timeout_ms": 3000})
            ),
            Some(3000)
        );
        assert_eq!(
            selector_autowait_timeout_ms(
                "select",
                &json!({"action": "select", "selector": "#sel", "timeout_ms": 99_999}),
                &top
            ),
            Some(10_000)
        );
    }

    #[test]
    fn extension_autowait_helpers_detect_selector_errors_and_build_step_args() {
        assert!(is_selector_not_found_error(
            "target element not found for click"
        ));
        assert!(is_selector_not_found_error(
            "select failed: element not found"
        ));
        assert!(is_selector_not_found_error("Selector not found: #modal"));
        assert!(!is_selector_not_found_error(
            "select failed: option not found: Foo"
        ));
        assert!(!is_selector_not_found_error(
            "tab 'abc' not found in profile 'user'"
        ));
        assert!(!is_selector_not_found_error("extension disconnected"));

        let soft_err =
            json!({"steps": [{"action": "click", "ok": false, "error": "Element not found"}]});
        assert!(extension_result_not_found_reason(&soft_err).is_some());
        let dialog_block =
            json!({"steps": [{"action": "click", "ok": false, "blocked_by_dialog": true}]});
        assert!(extension_result_not_found_reason(&dialog_block).is_none());

        let top = json!({"transport": "extension", "profile": "user", "timeout_ms": 2000, "observe": "hybrid"});
        let step = json!({"action": "fill", "selector": "#email", "text": "a@b.com"});
        let built = build_extension_step_args(&step, &top, Some(&json!(42)));
        assert_eq!(built["transport"], "extension");
        assert_eq!(built["tab_id"], 42);
        assert_eq!(built["timeout_ms"], 2000);
        assert_eq!(built["observe"], false);
        assert_eq!(built["selector"], "#email");

        assert!(steps_need_selector_autowait(
            std::slice::from_ref(&step),
            &top
        ));
        assert!(!steps_need_selector_autowait(
            &[
                json!({"action": "click", "ref": 1}),
                json!({"action": "scroll", "delta_y": 300})
            ],
            &top
        ));
        assert_eq!(
            selector_autowait_timeout_ms(
                "upload",
                &json!({"action": "upload", "selector": "input[type=file]"}),
                &json!({})
            ),
            Some(1500)
        );
    }

    #[tokio::test]
    async fn poll_until_ready_handles_immediate_retry_failfast_and_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Immediate success: 1 attempt, zero wait
        let calls = AtomicUsize::new(0);
        let res = poll_until_ready(Some(500), 10, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, (anyhow::Error, bool)>(42) }
        })
        .await
        .unwrap();
        assert_eq!(res, 42);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Transient not-found succeeds on 3rd attempt
        let calls = AtomicUsize::new(0);
        let res = poll_until_ready(Some(500), 5, || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n < 3 {
                    Err((anyhow!("element not found"), true))
                } else {
                    Ok("ready")
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(res, "ready");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // 3. Non-retryable error fails fast on 1st attempt
        let calls = AtomicUsize::new(0);
        let err = poll_until_ready(Some(500), 10, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>((anyhow!("syntax error"), false)) }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("syntax error"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 4. Persistent retryable error times out cleanly
        let calls = AtomicUsize::new(0);
        let err = poll_until_ready(Some(25), 5, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>((anyhow!("element not found"), true)) }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("element not found"));
        assert!(calls.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn spa_settle_short_circuits_after_quiet_window() {
        let cfg = SettleConfig {
            quiet_window_ms: 40,
            max_wait_ms: 600,
            poll_interval_ms: 10,
        };
        let outcome = wait_for_spa_settle(cfg, || async {
            Ok(SettleSignal {
                dom_fingerprint: 1024,
                pending_network: 0,
                navigating: false,
                dialog_open: false,
            })
        })
        .await;
        assert!(outcome.settled);
        assert_eq!(outcome.reason, SettleReason::QuietWindow);
        assert!(
            outcome.elapsed_ms < 250,
            "expected fast-path short-circuit, got {}ms",
            outcome.elapsed_ms
        );
        assert!(outcome.polls >= 2);
    }

    #[tokio::test]
    async fn spa_settle_resets_quiet_window_on_dom_mutation_and_pending_network() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let cfg = SettleConfig {
            quiet_window_ms: 30,
            max_wait_ms: 600,
            poll_interval_ms: 10,
        };
        let outcome = wait_for_spa_settle(cfg, || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                let sig = match n {
                    0 => SettleSignal {
                        dom_fingerprint: 100,
                        pending_network: 1,
                        navigating: false,
                        dialog_open: false,
                    },
                    1 => SettleSignal {
                        dom_fingerprint: 200,
                        pending_network: 0,
                        navigating: false,
                        dialog_open: false,
                    },
                    _ => SettleSignal {
                        dom_fingerprint: 300,
                        pending_network: 0,
                        navigating: false,
                        dialog_open: false,
                    },
                };
                Ok(sig)
            }
        })
        .await;
        assert!(outcome.settled);
        assert_eq!(outcome.reason, SettleReason::QuietWindow);
        assert!(outcome.polls >= 4);
    }

    #[tokio::test]
    async fn spa_settle_stops_immediately_on_dialog_and_bounds_continuous_mutations() {
        use std::sync::atomic::{AtomicU64, Ordering};

        // 1. Dialog open short-circuits on the first poll
        let cfg = SettleConfig {
            quiet_window_ms: 180,
            max_wait_ms: 1500,
            poll_interval_ms: 40,
        };
        let dlg_outcome = wait_for_spa_settle(cfg, || async {
            Ok(SettleSignal {
                dom_fingerprint: 1,
                pending_network: 2,
                navigating: true,
                dialog_open: true,
            })
        })
        .await;
        assert!(dlg_outcome.settled);
        assert_eq!(dlg_outcome.reason, SettleReason::DialogOpened);
        assert_eq!(dlg_outcome.polls, 1);

        // 2. Continuously mutating DOM respects max_wait_ms upper bound
        let fp = AtomicU64::new(1);
        let bounded = wait_for_spa_settle(
            SettleConfig {
                quiet_window_ms: 40,
                max_wait_ms: 50,
                poll_interval_ms: 10,
            },
            || {
                let next_fp = fp.fetch_add(1, Ordering::SeqCst);
                async move {
                    Ok(SettleSignal {
                        dom_fingerprint: next_fp,
                        pending_network: 0,
                        navigating: false,
                        dialog_open: false,
                    })
                }
            },
        )
        .await;
        assert!(!bounded.settled);
        assert_eq!(bounded.reason, SettleReason::TimedOut);
        assert!(bounded.polls >= 2);
    }

    #[test]
    fn count_pending_network_requests_ignores_completed_failed_and_streams() {
        let ring = Mutex::new(VecDeque::from(vec![
            json!({"event": "request", "request_id": "1", "type": "XHR"}),
            json!({"event": "completed", "request_id": "2", "type": "Fetch"}),
            json!({"event": "failed", "request_id": "3", "type": "XHR"}),
            json!({"event": "request", "request_id": "4", "type": "EventSource"}),
            json!({"event": "request", "request_id": "5", "type": "WebSocket"}),
            json!({"event": "request", "request_id": "6", "type": "Fetch"}),
        ]));
        assert_eq!(count_pending_network_requests(&ring), 2);
    }
}
