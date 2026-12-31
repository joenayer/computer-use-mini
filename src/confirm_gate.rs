//! Local Unbypassable Confirm Gate for high-risk `Scoped`-agent destructive actions.
//!
//! Gates high-risk `Scoped`-agent shell and desktop actions behind a local `/ui`
//! Confirm prompt that requires:
//! 1. Constant-time match of a one-time cryptographic `confirm_nonce` never
//!    returned to MCP clients.
//! 2. Browser `event.isTrusted === true` (`trusted_event: true`) plus an explicit
//!    human `input_origin` (`"pointer"`, `"keyboard"`, or `"os_dialog"`).
//! 3. Zero concurrent synthetic input: while any Confirm Gate prompt is pending,
//!    synthetic desktop actuation (`desktop_act`, `desktop_clipboard(write)`,
//!    `desktop_advanced(run_script)`) and concurrent `Scoped` shell/PTY calls
//!    fail closed, and approvals fail closed within `SYNTHETIC_INPUT_COOLDOWN_MS`
//!    after any synthetic desktop input.

use crate::policy::ToolLevel;
use serde::Deserialize;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use subtle::ConstantTimeEq;

/// Cooldown after any synthetic desktop input during which Confirm Gate
/// approvals fail closed because physical input origin cannot be verified.
pub const SYNTHETIC_INPUT_COOLDOWN_MS: u64 = 2_000;

/// Maximum failed approval attempts before a pending Confirm Gate prompt is
/// automatically denied and removed (fail-closed anti-brute-force).
pub const MAX_CONFIRM_ATTEMPTS: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighRiskAction {
    pub tool: String,
    pub category: &'static str,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConfirmAttestation {
    #[serde(default)]
    pub confirm_nonce: Option<String>,
    #[serde(default)]
    pub trusted_event: Option<bool>,
    #[serde(default)]
    pub input_origin: Option<String>,
}

fn monotonic_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn now_monotonic_ms() -> u64 {
    // Add 1 so 0 strictly means "never recorded".
    monotonic_epoch().elapsed().as_millis() as u64 + 1
}

/// Shared runtime state tracking recent synthetic desktop input so Confirm Gate
/// approvals can fail closed whenever physical input origin cannot be verified.
#[derive(Clone, Default)]
pub struct ConfirmGate {
    last_synthetic_input_ms: Arc<AtomicU64>,
}

impl ConfirmGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that synthetic desktop input (`desktop_act`, clipboard write, or
    /// `desktop_advanced(op="run_script")`) just ran. Uses `fetch_max` so a
    /// preempted thread cannot overwrite a newer monotonic timestamp.
    pub fn record_synthetic_input(&self) {
        self.last_synthetic_input_ms
            .fetch_max(now_monotonic_ms(), Ordering::Release);
    }

    /// Returns `true` if synthetic desktop input ran within `SYNTHETIC_INPUT_COOLDOWN_MS`.
    pub fn synthetic_input_recently_active(&self) -> bool {
        let last = self.last_synthetic_input_ms.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        now_monotonic_ms().saturating_sub(last) <= SYNTHETIC_INPUT_COOLDOWN_MS
    }

    #[cfg(test)]
    pub fn clear_synthetic_input_for_test(&self) {
        self.last_synthetic_input_ms.store(0, Ordering::Release);
    }
}

/// Verify physical-input attestation for a Confirm Gate approval.
/// Fails closed on missing/mismatched nonce, untrusted synthetic DOM events,
/// unrecognized input origin, or recent synthetic desktop input.
pub fn verify_approval_attestation(
    expected_nonce: &str,
    attestation: &ConfirmAttestation,
    synthetic_recently_active: bool,
) -> Result<(), &'static str> {
    if synthetic_recently_active {
        return Err(
            "confirm_gate: physical input origin could not be verified (recent synthetic desktop input)",
        );
    }
    if attestation.trusted_event != Some(true) {
        return Err(
            "confirm_gate: synthetic or unverified event rejected (trusted_event must be true)",
        );
    }
    let origin_ok = attestation
        .input_origin
        .as_deref()
        .map(str::trim)
        .is_some_and(|o| {
            o.eq_ignore_ascii_case("pointer")
                || o.eq_ignore_ascii_case("mouse")
                || o.eq_ignore_ascii_case("touch")
                || o.eq_ignore_ascii_case("pen")
                || o.eq_ignore_ascii_case("keyboard")
                || o.eq_ignore_ascii_case("os_dialog")
        });
    if !origin_ok {
        return Err("confirm_gate: physical input origin could not be verified");
    }
    let provided = attestation
        .confirm_nonce
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    if expected_nonce.is_empty()
        || provided.len() != expected_nonce.len()
        || !bool::from(provided.as_bytes().ct_eq(expected_nonce.as_bytes()))
    {
        return Err("confirm_gate: invalid or missing confirm_nonce");
    }
    Ok(())
}

fn is_read_only_desktop_advanced_op(op: &str) -> bool {
    matches!(
        op,
        "parse_visual_regions"
            | "get_recording_state"
            | "get_session"
            | "list_sessions"
            | "get_config"
            | "get_guide"
            | "check_permissions"
            | "check_for_update"
            | "get_agent_cursor_state"
            | "get_screen_size"
            | "get_cursor_position"
            | "health_report"
            | "get_browser_state"
            | "takeover_status"
    )
}

/// Returns `true` if `tool` + `args` injects synthetic desktop input and must
/// arm the `SYNTHETIC_INPUT_COOLDOWN_MS` cooldown window.
pub fn is_synthetic_desktop_input(tool: &str, args: &Value) -> bool {
    let tool_norm = tool.trim().to_ascii_lowercase();
    match tool_norm.as_str() {
        "desktop_act" => true,
        "desktop_clipboard" => args
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|a| a.eq_ignore_ascii_case("write") || a.eq_ignore_ascii_case("set")),
        "desktop_advanced" => args
            .get("op")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .is_some_and(|op| {
                matches!(
                    op.as_str(),
                    "run_script"
                        | "browser_click"
                        | "browser_type"
                        | "browser_pointer"
                        | "browser_select"
                        | "browser_navigate"
                        | "browser_dialog"
                        | "page"
                )
            }),
        _ => false,
    }
}

fn is_read_only_action_or_default(args: &Value, allowed_action: &str) -> bool {
    let Some(obj) = args.as_object() else {
        return args.is_null();
    };
    match obj.get("action") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case(allowed_action),
        Some(_) => false,
    }
}

/// Returns `true` if `tool` must be locked out while ANY Confirm Gate prompt is
/// pending, preventing concurrent synthetic clicks, browser script injection,
/// tab hijacking, clipboard mutation, filesystem tampering, or local admin API
/// probing across all permission levels.
pub fn is_locked_during_confirm_gate(tool: &str, args: &Value, _level: ToolLevel) -> bool {
    if is_synthetic_desktop_input(tool, args) {
        return true;
    }
    let tool_norm = tool.trim().to_ascii_lowercase();
    match tool_norm.as_str() {
        "desktop_advanced" => !args
            .get("op")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .is_some_and(|op| is_read_only_desktop_advanced_op(&op)),
        "browser_tabs" => !is_read_only_action_or_default(args, "list"),
        "desktop_clipboard" => !is_read_only_action_or_default(args, "read"),
        "browser_act" | "browser_eval" | "shell_exec" | "pty_start" | "pty_io" | "fs_write"
        | "fs_edit" => true,
        "pty_manage" => !args
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|a| a.eq_ignore_ascii_case("list")),
        "batch" => {
            let Some(calls) = args.get("calls").and_then(Value::as_array) else {
                return true;
            };
            calls.iter().any(|call| {
                let Some(obj) = call.as_object() else {
                    return true;
                };
                let Some(sub_tool) = obj
                    .get("tool")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return true;
                };
                if sub_tool.eq_ignore_ascii_case("batch") {
                    return true;
                }
                let sub_args = obj.get("args").unwrap_or(&Value::Null);
                is_locked_during_confirm_gate(sub_tool, sub_args, _level)
            })
        }
        _ => false,
    }
}

/// Enforce Confirm Gate concurrent lockout and `Scoped` high-risk interception
/// inside MCP tool dispatch. Returns `Some(blocked_json)` if the call was
/// locked or denied, or `None` if execution may proceed.
pub async fn enforce_dispatch_gate(
    state: &crate::mcp::AppState,
    tool_level: ToolLevel,
    agent_id: Option<&str>,
    name: &str,
    args: &Value,
    effective_args: &Value,
    t0: Instant,
) -> Option<Value> {
    if state.handoffs.has_pending_confirm_gate()
        && is_locked_during_confirm_gate(name, effective_args, tool_level)
    {
        return Some(record_gate_locked(state, agent_id, name, args, t0));
    }
    if tool_level != ToolLevel::Scoped {
        return None;
    }
    let high_risk = classify_scoped_high_risk(name, effective_args)?;
    let prompt_msg = format!("[{}] {}", high_risk.category, high_risk.summary);
    crate::guard::log_audit(
        "confirm_gate_prompted",
        serde_json::json!({
            "agent_id": agent_id.unwrap_or("primary"),
            "tool": name,
            "category": high_risk.category,
            "summary": high_risk.summary,
        }),
    );
    match state
        .handoffs
        .request_confirm_gate(agent_id.unwrap_or("primary"), name, &prompt_msg, None, true)
        .await
    {
        Ok(outcome) if outcome.approved => {
            crate::guard::log_audit(
                "confirm_gate_approved",
                serde_json::json!({
                    "id": outcome.id,
                    "agent_id": agent_id.unwrap_or("primary"),
                    "tool": name,
                    "category": high_risk.category,
                    "elapsed_ms": outcome.elapsed_ms,
                }),
            );
            None
        }
        Ok(outcome) => {
            let reason = format!(
                "Local Confirm Gate denied destructive action '{}' ({})",
                high_risk.category, outcome.status
            );
            crate::guard::log_audit(
                "confirm_gate_denied",
                serde_json::json!({
                    "id": outcome.id,
                    "agent_id": agent_id.unwrap_or("primary"),
                    "tool": name,
                    "category": high_risk.category,
                    "status": outcome.status,
                    "reason": reason,
                }),
            );
            let elapsed_us = t0.elapsed().as_micros() as u64;
            state.metrics.record_call(name, false, true, elapsed_us);
            state.metrics.record_activity(
                agent_id,
                name,
                false,
                elapsed_us / 1000,
                &crate::mcp_activity::summarize_tool_call(name, args, true, Some(&reason)),
            );
            crate::failure_log::record_tool_failure(
                agent_id,
                name,
                true,
                elapsed_us / 1000,
                args,
                &reason,
            );
            Some(serde_json::json!({
                "blocked": true,
                "confirm_gate_denied": true,
                "tool": name,
                "category": high_risk.category,
                "status": outcome.status,
                "reason": reason
            }))
        }
        Err(e) => {
            let reason = format!("Local Confirm Gate failed closed: {e}");
            crate::guard::log_audit(
                "confirm_gate_error",
                serde_json::json!({
                    "agent_id": agent_id.unwrap_or("primary"),
                    "tool": name,
                    "category": high_risk.category,
                    "reason": reason,
                }),
            );
            let elapsed_us = t0.elapsed().as_micros() as u64;
            state.metrics.record_call(name, false, true, elapsed_us);
            state.metrics.record_activity(
                agent_id,
                name,
                false,
                elapsed_us / 1000,
                &crate::mcp_activity::summarize_tool_call(name, args, true, Some(&reason)),
            );
            crate::failure_log::record_tool_failure(
                agent_id,
                name,
                true,
                elapsed_us / 1000,
                args,
                &reason,
            );
            Some(serde_json::json!({
                "blocked": true,
                "confirm_gate_denied": true,
                "tool": name,
                "category": high_risk.category,
                "status": "error",
                "reason": reason
            }))
        }
    }
}

pub fn record_gate_locked(
    state: &crate::mcp::AppState,
    agent_id: Option<&str>,
    name: &str,
    args: &Value,
    t0: Instant,
) -> Value {
    let reason = "A local Confirm Gate prompt is awaiting hardware-verified user approval in /ui; input, browser, filesystem-write, and shell tools are locked until it is resolved.";
    crate::guard::log_audit(
        "confirm_gate_concurrent_locked",
        serde_json::json!({
            "agent_id": agent_id.unwrap_or("primary"),
            "tool": name,
            "reason": reason
        }),
    );
    let elapsed_us = t0.elapsed().as_micros() as u64;
    state.metrics.record_call(name, false, true, elapsed_us);
    state.metrics.record_activity(
        agent_id,
        name,
        false,
        elapsed_us / 1000,
        &crate::mcp_activity::summarize_tool_call(name, args, true, Some(reason)),
    );
    crate::failure_log::record_tool_failure(agent_id, name, true, elapsed_us / 1000, args, reason);
    serde_json::json!({
        "blocked": true,
        "confirm_gate_locked": true,
        "tool": name,
        "reason": reason
    })
}

#[path = "confirm_gate_classifier.rs"]
mod classifier;
#[path = "confirm_gate_desktop.rs"]
mod desktop;
#[path = "confirm_gate_exec_wrappers.rs"]
mod exec_wrappers;
#[path = "confirm_gate_exec_wrappers_cloud.rs"]
mod exec_wrappers_cloud;
#[path = "confirm_gate_exec_wrappers_container.rs"]
mod exec_wrappers_container;
#[path = "confirm_gate_exec_wrappers_debug.rs"]
mod exec_wrappers_debug;
#[path = "confirm_gate_exec_wrappers_dev.rs"]
mod exec_wrappers_dev;
#[path = "confirm_gate_exec_wrappers_execline.rs"]
mod exec_wrappers_execline;
#[path = "confirm_gate_exec_wrappers_execline_blocks.rs"]
mod exec_wrappers_execline_blocks;
#[path = "confirm_gate_exec_wrappers_ext.rs"]
mod exec_wrappers_ext;
#[path = "confirm_gate_exec_wrappers_extra.rs"]
mod exec_wrappers_extra;
#[path = "confirm_gate_exec_wrappers_gtfo.rs"]
mod exec_wrappers_gtfo;
#[path = "confirm_gate_exec_wrappers_gtfo_ext.rs"]
mod exec_wrappers_gtfo_ext;
#[path = "confirm_gate_exec_wrappers_gtfo_langs.rs"]
mod exec_wrappers_gtfo_langs;
#[path = "confirm_gate_exec_wrappers_gtfo_polyglot.rs"]
mod exec_wrappers_gtfo_polyglot;
#[path = "confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs"]
mod exec_wrappers_gtfo_polyglot_ext;
#[path = "confirm_gate_exec_wrappers_gtfo_shells.rs"]
mod exec_wrappers_gtfo_shells;
#[path = "confirm_gate_exec_wrappers_gtfo_shells_ext.rs"]
mod exec_wrappers_gtfo_shells_ext;
#[path = "confirm_gate_exec_wrappers_gtfo_unix.rs"]
mod exec_wrappers_gtfo_unix;
#[path = "confirm_gate_exec_wrappers_gtfo_unix_ext.rs"]
mod exec_wrappers_gtfo_unix_ext;
#[path = "confirm_gate_exec_wrappers_gtfo_vcs.rs"]
mod exec_wrappers_gtfo_vcs;
#[path = "confirm_gate_exec_wrappers_infra.rs"]
mod exec_wrappers_infra;
#[path = "confirm_gate_exec_wrappers_more.rs"]
mod exec_wrappers_more;
#[path = "confirm_gate_exec_wrappers_pkg.rs"]
mod exec_wrappers_pkg;
#[path = "confirm_gate_exec_wrappers_proc.rs"]
mod exec_wrappers_proc;
#[path = "confirm_gate_exec_wrappers_runners.rs"]
mod exec_wrappers_runners;
#[path = "confirm_gate_exec_wrappers_s6.rs"]
mod exec_wrappers_s6;
#[path = "confirm_gate_exec_wrappers_sandbox.rs"]
mod exec_wrappers_sandbox;
#[path = "confirm_gate_exec_wrappers_secrets.rs"]
mod exec_wrappers_secrets;
#[path = "confirm_gate_exec_wrappers_ssh.rs"]
mod exec_wrappers_ssh;
#[path = "confirm_gate_exec_wrappers_sys.rs"]
mod exec_wrappers_sys;
#[path = "confirm_gate_exec_wrappers_vm.rs"]
mod exec_wrappers_vm;
#[path = "confirm_gate_shell_helpers.rs"]
mod shell_helpers;
#[path = "confirm_gate_wrappers.rs"]
mod wrappers;
pub use classifier::classify_scoped_high_risk;

#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_cloud_tests.rs"]
mod exec_wrapper_cloud_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_container_tests.rs"]
mod exec_wrapper_container_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_dev_tests.rs"]
mod exec_wrapper_dev_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_execline_blocks_tests.rs"]
mod exec_wrapper_execline_blocks_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_execline_ext_tests.rs"]
mod exec_wrapper_execline_ext_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_execline_tests.rs"]
mod exec_wrapper_execline_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_ext_tests.rs"]
mod exec_wrapper_ext_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_extra_tests.rs"]
mod exec_wrapper_extra_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_gtfo_langs_tests.rs"]
mod exec_wrapper_gtfo_langs_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_gtfo_polyglot_tests.rs"]
mod exec_wrapper_gtfo_polyglot_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_gtfo_tests.rs"]
mod exec_wrapper_gtfo_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_gtfo_unix_tests.rs"]
mod exec_wrapper_gtfo_unix_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_gtfo_vcs_tests.rs"]
mod exec_wrapper_gtfo_vcs_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_infra_tests.rs"]
mod exec_wrapper_infra_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_pkg_tests.rs"]
mod exec_wrapper_pkg_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_proc_tests.rs"]
mod exec_wrapper_proc_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_runners_tests.rs"]
mod exec_wrapper_runners_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_s6_tests.rs"]
mod exec_wrapper_s6_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_sandbox_tests.rs"]
mod exec_wrapper_sandbox_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_secrets_tests.rs"]
mod exec_wrapper_secrets_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_ssh_tests.rs"]
mod exec_wrapper_ssh_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_sys_tests.rs"]
mod exec_wrapper_sys_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_tests.rs"]
mod exec_wrapper_tests;
#[cfg(test)]
#[path = "confirm_gate_exec_wrapper_vm_tests.rs"]
mod exec_wrapper_vm_tests;
#[cfg(test)]
#[path = "confirm_gate_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "confirm_gate_wrapper_tests.rs"]
mod wrapper_tests;
