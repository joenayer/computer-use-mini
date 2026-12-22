use super::window_select::{extract_mcp_error_text, is_mcp_tool_error};
use super::CuaClient;
use anyhow::Result;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const CURSOR_DEADBAND_PX: f64 = 12.0;
pub(crate) const DOUBLE_ESC_WINDOW_MS: u64 = 600;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TakeoverReason {
    PhysicalMouseMove {
        delta_px: f64,
        from: (f64, f64),
        to: (f64, f64),
    },
    PhysicalKeyInput {
        key: String,
    },
    DoubleEscapeKillSwitch {
        interval_ms: u64,
    },
    DriverInterrupted {
        detail: String,
    },
}

impl TakeoverReason {
    pub fn is_kill_switch(&self) -> bool {
        matches!(self, Self::DoubleEscapeKillSwitch { .. })
    }

    pub fn describe(&self) -> String {
        match self {
            Self::PhysicalMouseMove { delta_px, from, to } => format!(
                "physical mouse movement detected ({:.1}px > {:.0}px deadband; from ({:.0},{:.0}) to ({:.0},{:.0}))",
                delta_px, CURSOR_DEADBAND_PX, from.0, from.1, to.0, to.1
            ),
            Self::PhysicalKeyInput { key } => {
                format!("physical keyboard input detected ({key})")
            }
            Self::DoubleEscapeKillSwitch { interval_ms } => {
                format!("double-tap Escape emergency kill switch triggered ({interval_ms}ms)")
            }
            Self::DriverInterrupted { detail } => {
                format!("desktop driver reported user interruption: {detail}")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TakeoverEvent {
    pub reason: TakeoverReason,
    pub held_modifiers: Vec<String>,
    pub mouse_button_held: bool,
}

#[derive(Debug, Default)]
struct TakeoverState {
    paused: bool,
    reason: Option<TakeoverReason>,
    paused_at_ms: Option<u64>,
    last_agent_cursor: Option<(f64, f64)>,
    last_escape_at_ms: Option<u64>,
    held_modifiers: Vec<String>,
    mouse_button_held: bool,
}

#[derive(Clone, Default)]
pub(crate) struct TakeoverMonitor {
    inner: Arc<Mutex<TakeoverState>>,
}

impl TakeoverMonitor {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(TakeoverState::default())),
        }
    }

    pub fn is_paused(&self) -> bool {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).paused
    }

    pub fn status_json(&self) -> Value {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let kill_switch = guard
            .reason
            .as_ref()
            .is_some_and(TakeoverReason::is_kill_switch);
        json!({
            "ok": true,
            "paused_by_user": guard.paused,
            "kill_switch": kill_switch,
            "reason": guard.reason.as_ref().map(TakeoverReason::describe),
            "paused_at_ms": guard.paused_at_ms,
            "held_modifiers": guard.held_modifiers,
            "mouse_button_held": guard.mouse_button_held,
            "deadband_px": CURSOR_DEADBAND_PX,
            "double_esc_window_ms": DOUBLE_ESC_WINDOW_MS
        })
    }

    pub fn paused_payload(&self, modifiers_released: &[String]) -> Value {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::format_paused_payload(guard.reason.as_ref(), modifiers_released, &[])
    }

    pub fn paused_payload_for_event(
        ev: &TakeoverEvent,
        modifiers_released: &[String],
        modifiers_release_failed: &[String],
    ) -> Value {
        Self::format_paused_payload(
            Some(&ev.reason),
            modifiers_released,
            modifiers_release_failed,
        )
    }

    fn format_paused_payload(
        reason: Option<&TakeoverReason>,
        modifiers_released: &[String],
        modifiers_release_failed: &[String],
    ) -> Value {
        let kill_switch = reason.is_some_and(TakeoverReason::is_kill_switch);
        let reason_text = reason
            .map(TakeoverReason::describe)
            .unwrap_or_else(|| "automation paused by user takeover".to_string());
        let hint = if kill_switch {
            "Emergency stop triggered by double-tap Escape. Confirm with the user, then call desktop_act(action='resume') before sending further desktop input."
        } else {
            "Automation paused because physical user input was detected. Confirm with the user, then call desktop_act(action='resume') before continuing."
        };
        let mut payload = json!({
            "ok": false,
            "paused_by_user": true,
            "kill_switch": kill_switch,
            "reason": reason_text,
            "modifiers_released": modifiers_released,
            "hint": hint
        });
        if !modifiers_release_failed.is_empty() {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "modifiers_release_failed".to_string(),
                    json!(modifiers_release_failed),
                );
            }
        }
        payload
    }

    pub fn resume(&self) -> Value {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let was_paused = guard.paused;
        guard.paused = false;
        guard.reason = None;
        guard.paused_at_ms = None;
        guard.last_agent_cursor = None;
        guard.last_escape_at_ms = None;
        guard.held_modifiers.clear();
        guard.mouse_button_held = false;
        json!({
            "ok": true,
            "resumed": true,
            "was_paused": was_paused,
            "paused_by_user": false
        })
    }

    pub fn record_agent_cursor(&self, x: f64, y: f64) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.last_agent_cursor = Some((x, y));
    }

    pub fn track_action_modifiers(&self, action: &str, args: &Value) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        match action {
            "mouse_down" | "mouse_button_down" => {
                guard.mouse_button_held = true;
            }
            "mouse_up" | "mouse_button_up" => {
                guard.mouse_button_held = false;
            }
            "hotkey" => {
                if let Some(arr) = args.get("keys").and_then(Value::as_array) {
                    for k in arr.iter().filter_map(Value::as_str) {
                        if let Some(m) = canonical_modifier(k) {
                            if !guard.held_modifiers.iter().any(|existing| existing == m) {
                                guard.held_modifiers.push(m.to_string());
                            }
                        }
                    }
                }
            }
            "press_key" => {
                if let Some(k) = args.get("key").and_then(Value::as_str) {
                    if let Some(m) = canonical_modifier(k) {
                        if !guard.held_modifiers.iter().any(|existing| existing == m) {
                            guard.held_modifiers.push(m.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pub fn clear_transient_modifiers(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.held_modifiers.clear();
    }

    /// Evaluates a live cursor sample during foreground actuation.
    /// If the user physically moved the mouse past `CURSOR_DEADBAND_PX` from the
    /// agent's last known cursor position, pauses immediately and returns the event.
    pub fn check_cursor_sample(&self, x: f64, y: f64, now_ms: u64) -> Option<TakeoverEvent> {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some((ax, ay)) = guard.last_agent_cursor else {
            guard.last_agent_cursor = Some((x, y));
            return None;
        };
        let delta_px = (x - ax).hypot(y - ay);
        if delta_px > CURSOR_DEADBAND_PX {
            let reason = TakeoverReason::PhysicalMouseMove {
                delta_px,
                from: (ax, ay),
                to: (x, y),
            };
            return Some(Self::latch_pause(&mut guard, reason, now_ms));
        }
        None
    }

    /// Records physical keyboard input. Any physical key pauses immediately;
    /// two `Escape` presses within `DOUBLE_ESC_WINDOW_MS` escalate to the kill switch.
    pub fn record_physical_key(&self, key: &str, now_ms: u64) -> TakeoverEvent {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let trimmed = key.trim();
        let is_escape =
            trimmed.eq_ignore_ascii_case("escape") || trimmed.eq_ignore_ascii_case("esc");
        if is_escape {
            if let Some(prev_ms) = guard.last_escape_at_ms {
                if now_ms >= prev_ms {
                    let interval_ms = now_ms - prev_ms;
                    if interval_ms <= DOUBLE_ESC_WINDOW_MS {
                        guard.last_escape_at_ms = None;
                        return Self::latch_pause(
                            &mut guard,
                            TakeoverReason::DoubleEscapeKillSwitch { interval_ms },
                            now_ms,
                        );
                    }
                }
            }
            guard.last_escape_at_ms = Some(now_ms);
        } else {
            guard.last_escape_at_ms = None;
        }
        let label = if trimmed.is_empty() {
            "unknown".to_string()
        } else {
            trimmed.to_string()
        };
        Self::latch_pause(
            &mut guard,
            TakeoverReason::PhysicalKeyInput { key: label },
            now_ms,
        )
    }

    /// Detects native driver interruption errors and latches `paused_by_user`.
    pub fn check_driver_interrupt(&self, err_text: &str, now_ms: u64) -> Option<TakeoverEvent> {
        if !looks_like_driver_interrupt(err_text) {
            return None;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let detail: String = err_text.trim().chars().take(180).collect();
        Some(Self::latch_pause(
            &mut guard,
            TakeoverReason::DriverInterrupted { detail },
            now_ms,
        ))
    }

    fn latch_pause(
        guard: &mut TakeoverState,
        reason: TakeoverReason,
        now_ms: u64,
    ) -> TakeoverEvent {
        guard.paused = true;
        guard.paused_at_ms = Some(now_ms);
        guard.reason = Some(reason.clone());
        let held_modifiers = std::mem::take(&mut guard.held_modifiers);
        let mouse_button_held = guard.mouse_button_held;
        guard.mouse_button_held = false;
        TakeoverEvent {
            reason,
            held_modifiers,
            mouse_button_held,
        }
    }
}

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn canonical_modifier(k: &str) -> Option<&'static str> {
    match k.trim().to_ascii_lowercase().as_str() {
        "ctrl" | "control" => Some("ctrl"),
        "shift" => Some("shift"),
        "alt" | "opt" | "option" => Some("alt"),
        "super" | "meta" | "cmd" | "command" | "win" | "windows" => Some("super"),
        _ => None,
    }
}

pub(crate) fn is_foreground_desktop_request(args: &Value, action: Option<&str>) -> bool {
    if args
        .get("delivery_mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("foreground"))
    {
        return true;
    }
    if let Some(act) = action {
        if matches!(
            act,
            "bring_to_front"
                | "move_cursor"
                | "mouse_down"
                | "mouse_button_down"
                | "mouse_drag"
                | "drag"
                | "parallel_drag"
                | "parallel_mouse_drag"
        ) {
            return true;
        }
    }
    if let Some(steps) = args.get("steps").and_then(Value::as_array) {
        return steps.iter().any(|s| {
            let step_act = s.get("action").and_then(Value::as_str);
            is_foreground_desktop_request(s, step_act)
        });
    }
    false
}

pub(crate) fn extract_target_cursor_coords(args: &Value) -> Option<(f64, f64)> {
    let x = args
        .get("to_x")
        .or_else(|| args.get("x"))
        .and_then(Value::as_f64)?;
    let y = args
        .get("to_y")
        .or_else(|| args.get("y"))
        .and_then(Value::as_f64)?;
    if x.is_finite() && y.is_finite() {
        Some((x, y))
    } else {
        None
    }
}

pub(crate) fn parse_cursor_position_payload(payload: &Value) -> Option<(f64, f64)> {
    if let Some(coords) = extract_target_cursor_coords(payload) {
        return Some(coords);
    }
    if let Some(sc) = payload.get("structuredContent") {
        if let Some(coords) = extract_target_cursor_coords(sc) {
            return Some(coords);
        }
    }
    if let Some(arr) = payload.get("content").and_then(Value::as_array) {
        for block in arr {
            let Some(text) = block.get("text").and_then(Value::as_str) else {
                continue;
            };
            if let Ok(parsed) = serde_json::from_str::<Value>(text.trim()) {
                if let Some(coords) = extract_target_cursor_coords(&parsed) {
                    return Some(coords);
                }
            }
            if let Some(coords) = parse_xy_from_text(text) {
                return Some(coords);
            }
        }
    }
    None
}

fn parse_xy_from_text(text: &str) -> Option<(f64, f64)> {
    let mut x: Option<f64> = None;
    let mut y: Option<f64> = None;
    for raw in text.split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')') {
        let tok = raw.trim();
        if let Some(val) = tok.strip_prefix("x=").or_else(|| tok.strip_prefix("X=")) {
            if let Ok(n) = val.parse::<f64>() {
                x = Some(n);
            }
        } else if let Some(val) = tok.strip_prefix("y=").or_else(|| tok.strip_prefix("Y=")) {
            if let Ok(n) = val.parse::<f64>() {
                y = Some(n);
            }
        }
    }
    match (x, y) {
        (Some(xv), Some(yv)) if xv.is_finite() && yv.is_finite() => Some((xv, yv)),
        _ => None,
    }
}

fn looks_like_driver_interrupt(err_text: &str) -> bool {
    let lower = err_text.to_ascii_lowercase();
    [
        "input interrupted",
        "user_interrupted",
        "paused_by_user",
        "emergency stop",
        "physical takeover",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn driver_release_succeeded(
    res: std::result::Result<Result<Value>, tokio::time::error::Elapsed>,
) -> bool {
    matches!(res, Ok(Ok(ref v)) if !is_mcp_tool_error(v))
}

impl CuaClient {
    pub(super) async fn release_held_modifiers(
        &self,
        ev: &TakeoverEvent,
    ) -> (Vec<String>, Vec<String>) {
        let mut released: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        let timeout = std::time::Duration::from_millis(300);
        if ev.mouse_button_held {
            let res =
                tokio::time::timeout(timeout, self.call_tool("mouse_button_up", json!({}))).await;
            if driver_release_succeeded(res) {
                released.push("mouse_button".to_string());
            } else {
                failed.push("mouse_button".to_string());
            }
        }
        for modifier in &ev.held_modifiers {
            let up_res =
                tokio::time::timeout(timeout, self.call_tool("key_up", json!({"key": modifier})))
                    .await;
            if driver_release_succeeded(up_res) {
                released.push(modifier.clone());
                continue;
            }
            let fallback_res = tokio::time::timeout(
                timeout,
                self.call_tool("press_key", json!({"key": modifier})),
            )
            .await;
            if driver_release_succeeded(fallback_res) {
                released.push(modifier.clone());
            } else {
                failed.push(modifier.clone());
            }
        }
        (released, failed)
    }

    pub(super) async fn check_foreground_takeover(
        &self,
        args: &Value,
        action: Option<&str>,
    ) -> Option<Value> {
        if self.takeover.is_paused() {
            return Some(self.takeover.paused_payload(&[]));
        }
        if !is_foreground_desktop_request(args, action) {
            return None;
        }
        let cursor_timeout = std::time::Duration::from_millis(150);
        if let Ok(Ok(cursor_res)) = tokio::time::timeout(
            cursor_timeout,
            self.call_tool("get_cursor_position", json!({})),
        )
        .await
        {
            if let Some((x, y)) = parse_cursor_position_payload(&cursor_res) {
                if let Some(ev) = self.takeover.check_cursor_sample(x, y, now_epoch_ms()) {
                    let (released, failed) = self.release_held_modifiers(&ev).await;
                    return Some(TakeoverMonitor::paused_payload_for_event(
                        &ev, &released, &failed,
                    ));
                }
            }
        }
        None
    }

    pub(super) async fn handle_possible_driver_interrupt(
        &self,
        res: Result<Value>,
    ) -> Result<Value> {
        let err_text = match &res {
            Err(e) => Some(e.to_string()),
            Ok(v) if is_mcp_tool_error(v) => Some(extract_mcp_error_text(v)),
            Ok(_) => None,
        };
        if let Some(msg) = err_text {
            if let Some(ev) = self.takeover.check_driver_interrupt(&msg, now_epoch_ms()) {
                let (released, failed) = self.release_held_modifiers(&ev).await;
                return Ok(TakeoverMonitor::paused_payload_for_event(
                    &ev, &released, &failed,
                ));
            }
        }
        res
    }

    pub(super) async fn handle_takeover_advanced_op(
        &self,
        op: &str,
        params: &Value,
    ) -> Option<Result<Value>> {
        match op {
            "takeover_status" => Some(Ok(self.takeover.status_json())),
            "resume_takeover" => Some(Ok(self.takeover.resume())),
            "trigger_takeover_stop" => {
                let key = params
                    .get("key")
                    .and_then(Value::as_str)
                    .unwrap_or("Escape");
                let ev = self.takeover.record_physical_key(key, now_epoch_ms());
                let (released, failed) = self.release_held_modifiers(&ev).await;
                Some(Ok(TakeoverMonitor::paused_payload_for_event(
                    &ev, &released, &failed,
                )))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mouse_move_within_deadband_does_not_pause_and_past_deadband_pauses_with_modifiers() {
        let mon = TakeoverMonitor::new();
        mon.record_agent_cursor(100.0, 100.0);
        mon.track_action_modifiers("hotkey", &json!({"keys": ["ctrl", "shift", "k"]}));
        mon.track_action_modifiers("mouse_down", &json!({}));

        // Within 12px deadband -> no pause
        assert!(mon.check_cursor_sample(108.0, 106.0, 1_000).is_none());
        assert!(!mon.is_paused());

        // 50px move -> immediate pause + returns held modifiers & mouse button
        let ev = mon
            .check_cursor_sample(150.0, 100.0, 1_100)
            .expect("must pause past deadband");
        assert!(mon.is_paused());
        assert!(!ev.reason.is_kill_switch());
        assert!(ev.mouse_button_held);
        assert_eq!(ev.held_modifiers, vec!["ctrl", "shift"]);

        let payload = mon.paused_payload(&ev.held_modifiers);
        assert_eq!(payload["ok"], json!(false));
        assert_eq!(payload["paused_by_user"], json!(true));
        assert_eq!(payload["kill_switch"], json!(false));
    }

    #[test]
    fn double_tap_escape_triggers_kill_switch_and_resume_clears_state() {
        let mon = TakeoverMonitor::new();
        let first = mon.record_physical_key("Escape", 1_000);
        assert!(mon.is_paused());
        assert!(!first.reason.is_kill_switch());

        // Second Escape within 600ms -> escalates to kill_switch
        let second = mon.record_physical_key("esc", 1_350);
        assert!(second.reason.is_kill_switch());
        let payload = mon.paused_payload(&[]);
        assert_eq!(payload["paused_by_user"], json!(true));
        assert_eq!(payload["kill_switch"], json!(true));

        let resumed = mon.resume();
        assert_eq!(resumed["resumed"], json!(true));
        assert_eq!(resumed["was_paused"], json!(true));
        assert!(!mon.is_paused());
    }

    #[test]
    fn spaced_escape_presses_beyond_window_do_not_escalate_to_kill_switch() {
        let mon = TakeoverMonitor::new();
        let _ = mon.record_physical_key("Escape", 1_000);
        let second = mon.record_physical_key("Escape", 2_000);
        assert!(!second.reason.is_kill_switch());
        assert!(mon.is_paused());
    }

    #[test]
    fn parses_cursor_position_from_json_and_plain_text() {
        assert_eq!(
            parse_cursor_position_payload(
                &json!({"content": [{"type": "text", "text": "{\"x\": 412, \"y\": 288}"}]})
            ),
            Some((412.0, 288.0))
        );
        assert_eq!(
            parse_cursor_position_payload(
                &json!({"content": [{"type": "text", "text": "cursor at x=120 y=340"}]})
            ),
            Some((120.0, 340.0))
        );
    }
}
