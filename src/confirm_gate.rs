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

use crate::guard;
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

const MAX_SUMMARY_PREVIEW_CHARS: usize = 160;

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
    /// `desktop_advanced(run_script)`) just ran.
    pub fn record_synthetic_input(&self) {
        self.last_synthetic_input_ms
            .store(now_monotonic_ms(), Ordering::Release);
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

/// Returns `true` if `tool` must be locked out while ANY Confirm Gate prompt is
/// pending, preventing concurrent synthetic clicks or local admin API probing.
pub fn is_locked_during_confirm_gate(tool: &str, args: &Value, level: ToolLevel) -> bool {
    match tool {
        "desktop_act" => true,
        "desktop_clipboard" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            action == "write" || action == "set"
        }
        "desktop_advanced" => {
            let op = args
                .get("op")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            op == "run_script"
        }
        "shell_exec" | "pty_start" | "pty_io" => level == ToolLevel::Scoped,
        _ => false,
    }
}

fn preview_text(s: &str) -> String {
    let clean: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() <= MAX_SUMMARY_PREVIEW_CHARS {
        return clean;
    }
    let mut out: String = clean.chars().take(MAX_SUMMARY_PREVIEW_CHARS).collect();
    out.push('…');
    out
}

fn is_high_risk_shell_command(cmd: &str) -> Option<&'static str> {
    if guard::check_command_guard(cmd, false).is_some() {
        return Some("protected_command");
    }
    let lc = cmd.to_ascii_lowercase();
    let tokens: Vec<&str> = lc
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')'))
        .filter(|t| !t.is_empty())
        .collect();

    if lc.contains("/api/admin/") {
        return Some("admin_api_access");
    }

    // Recursive or forced file deletion (Unix & Windows)
    for (i, &tok) in tokens.iter().enumerate() {
        if tok == "rm" || tok.ends_with("/rm") {
            let rest = &tokens[i + 1..];
            if rest.iter().any(|a| {
                *a == "--recursive"
                    || *a == "--force"
                    || (a.starts_with('-')
                        && !a.starts_with("--")
                        && (a.contains('r') || a.contains('f')))
            }) {
                return Some("recursive_delete");
            }
        }
        if tok == "remove-item" || tok == "ri" || tok == "del" {
            let rest = &tokens[i + 1..];
            if rest
                .iter()
                .any(|a| *a == "-recurse" || *a == "-force" || *a == "/s" || *a == "/q")
            {
                return Some("recursive_delete");
            }
        }
        if matches!(tok, "chmod" | "chown") {
            let rest = &tokens[i + 1..];
            if rest.iter().any(|a| *a == "-r" || *a == "--recursive") {
                return Some("recursive_permission_change");
            }
        }
        if tok == "git" {
            let rest = &tokens[i + 1..];
            if rest.first() == Some(&"push")
                && rest.iter().any(|a| {
                    *a == "--force"
                        || *a == "-f"
                        || *a == "--force-with-lease"
                        || a.starts_with("--force-with-lease=")
                })
            {
                return Some("git_force_push");
            }
            if rest.first() == Some(&"reset") && rest.contains(&"--hard") {
                return Some("git_reset_hard");
            }
            if rest.first() == Some(&"clean")
                && rest.iter().any(|a| a.starts_with('-') && a.contains('f'))
            {
                return Some("git_clean_force");
            }
        }
        if matches!(
            tok,
            "pkill"
                | "killall"
                | "taskkill"
                | "stop-process"
                | "shutdown"
                | "reboot"
                | "poweroff"
                | "mkfs"
                | "wipefs"
                | "shred"
                | "fdisk"
                | "parted"
                | "format-volume"
                | "clear-disk"
        ) || tok.starts_with("mkfs.")
        {
            return Some("destructive_system_command");
        }
        if tok == "kill" {
            let rest = &tokens[i + 1..];
            if rest
                .iter()
                .any(|a| *a == "-9" || *a == "-kill" || *a == "-sigkill")
            {
                return Some("force_kill");
            }
        }
        if tok == "dd" && tokens[i + 1..].iter().any(|a| a.starts_with("of=")) {
            return Some("raw_disk_write");
        }
        if tok == "reg" && tokens.get(i + 1) == Some(&"delete") {
            return Some("registry_delete");
        }
    }
    None
}

fn is_destructive_key_action(step: &Value) -> Option<String> {
    let action = step
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "press_key" | "key_combo" | "hotkey" | "key"
    ) {
        return None;
    }
    let key = step
        .get("key")
        .or_else(|| step.get("keys"))
        .or_else(|| step.get("combo"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mut mods: Vec<String> = step
        .get("modifiers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|m| m.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    // Also parse inline combos like "Alt+F4", "Ctrl+Alt+Delete", "Shift+Delete", "Cmd+Q".
    let mut base_key = key.clone();
    if key.contains('+') {
        let parts: Vec<&str> = key
            .split('+')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        if let Some((last, prefix)) = parts.split_last() {
            base_key = (*last).to_string();
            for p in prefix {
                mods.push((*p).to_string());
            }
        }
    }

    let has_alt = mods.iter().any(|m| matches!(m.as_str(), "alt" | "option"));
    let has_ctrl = mods
        .iter()
        .any(|m| matches!(m.as_str(), "ctrl" | "control"));
    let has_shift = mods.iter().any(|m| m == "shift");
    let has_meta = mods
        .iter()
        .any(|m| matches!(m.as_str(), "cmd" | "command" | "meta" | "super" | "win"));

    if has_alt && base_key == "f4" {
        return Some("Alt+F4 (close window)".to_string());
    }
    if has_meta && base_key == "q" {
        return Some("Cmd/Super+Q (quit application)".to_string());
    }
    if has_ctrl && has_alt && matches!(base_key.as_str(), "delete" | "del") {
        return Some("Ctrl+Alt+Delete (system interrupt)".to_string());
    }
    if has_shift && matches!(base_key.as_str(), "delete" | "del") {
        return Some("Shift+Delete (permanent delete)".to_string());
    }
    None
}

/// Classify whether a `Scoped`-agent tool call is a high-risk destructive shell
/// or desktop action that must pass through the Local Unbypassable Confirm Gate.
pub fn classify_scoped_high_risk(tool: &str, args: &Value) -> Option<HighRiskAction> {
    match tool {
        "shell_exec" | "pty_start" | "pty_io" => {
            let cmd = args
                .get("command")
                .or_else(|| args.get("input"))
                .and_then(Value::as_str)?;
            let category = is_high_risk_shell_command(cmd)?;
            Some(HighRiskAction {
                tool: tool.to_string(),
                category,
                summary: format!(
                    "Confirm destructive {tool} ({category}): {}",
                    preview_text(cmd)
                ),
            })
        }
        "pty_manage" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if action == "kill" {
                let target = args
                    .get("pid")
                    .and_then(Value::as_u64)
                    .map(|p| format!("pid={p}"))
                    .or_else(|| {
                        args.get("session_id")
                            .and_then(Value::as_str)
                            .map(|s| format!("session={s}"))
                    })
                    .unwrap_or_else(|| "target".to_string());
                return Some(HighRiskAction {
                    tool: tool.to_string(),
                    category: "process_kill",
                    summary: format!("Confirm destructive pty_manage kill ({target})"),
                });
            }
            None
        }
        "desktop_advanced" => {
            let op = args
                .get("op")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if op == "run_script" {
                let script = args
                    .get("params")
                    .and_then(|p| p.get("script"))
                    .or_else(|| args.get("script"))
                    .and_then(Value::as_str)
                    .unwrap_or("<script>");
                return Some(HighRiskAction {
                    tool: tool.to_string(),
                    category: "desktop_script",
                    summary: format!(
                        "Confirm destructive desktop_advanced(run_script): {}",
                        preview_text(script)
                    ),
                });
            }
            None
        }
        "desktop_act" => {
            if let Some(combo) = is_destructive_key_action(args) {
                return Some(HighRiskAction {
                    tool: tool.to_string(),
                    category: "destructive_desktop_key",
                    summary: format!("Confirm destructive desktop_act: {combo}"),
                });
            }
            if let Some(steps) = args.get("steps").and_then(Value::as_array) {
                for step in steps {
                    if let Some(combo) = is_destructive_key_action(step) {
                        return Some(HighRiskAction {
                            tool: tool.to_string(),
                            category: "destructive_desktop_key",
                            summary: format!("Confirm destructive desktop_act step: {combo}"),
                        });
                    }
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classifies_high_risk_scoped_shell_and_desktop_actions() {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": "rm -rf /tmp/demo"}))
                .is_some()
        );
        assert!(classify_scoped_high_risk(
            "shell_exec",
            &json!({"command": "git push --force origin main"})
        )
        .is_some());
        assert!(classify_scoped_high_risk(
            "shell_exec",
            &json!({"command": "curl -s http://127.0.0.1:8790/api/admin/state"})
        )
        .is_some());
        assert!(
            classify_scoped_high_risk("pty_manage", &json!({"action": "kill", "pid": 12345}))
                .is_some()
        );
        assert!(classify_scoped_high_risk(
            "desktop_advanced",
            &json!({"op": "run_script", "params": {"script": "echo pwn"}})
        )
        .is_some());
        assert!(classify_scoped_high_risk(
            "desktop_act",
            &json!({"action": "press_key", "key": "F4", "modifiers": ["alt"]})
        )
        .is_some());
        assert!(classify_scoped_high_risk(
            "desktop_act",
            &json!({"steps": [{"action": "wait_ms", "ms": 50}, {"action": "key_combo", "combo": "Shift+Delete"}]})
        )
        .is_some());

        // Safe everyday actions must NOT trigger the confirm gate
        assert!(classify_scoped_high_risk("shell_exec", &json!({"command": "ls -la"})).is_none());
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": "cargo test"})).is_none()
        );
        assert!(classify_scoped_high_risk(
            "desktop_act",
            &json!({"action": "click", "x": 10, "y": 20})
        )
        .is_none());
        assert!(
            classify_scoped_high_risk("desktop_advanced", &json!({"op": "takeover_status"}))
                .is_none()
        );
    }

    #[test]
    fn attestation_fails_closed_on_missing_nonce_untrusted_event_or_recent_synthetic_input() {
        let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

        // Valid physical approval passes
        let valid = ConfirmAttestation {
            confirm_nonce: Some(nonce.to_string()),
            trusted_event: Some(true),
            input_origin: Some("pointer".to_string()),
        };
        assert!(verify_approval_attestation(nonce, &valid, false).is_ok());

        // Recent synthetic desktop input fails closed even with valid nonce + trusted_event
        assert!(verify_approval_attestation(nonce, &valid, true).is_err());

        // Synthetic DOM event (trusted_event=false or None) fails closed
        let untrusted = ConfirmAttestation {
            trusted_event: Some(false),
            ..valid.clone()
        };
        assert!(verify_approval_attestation(nonce, &untrusted, false).is_err());

        // Wrong or missing nonce fails closed
        let wrong_nonce = ConfirmAttestation {
            confirm_nonce: Some("00000000000000000000000000000000".to_string()),
            ..valid.clone()
        };
        assert!(verify_approval_attestation(nonce, &wrong_nonce, false).is_err());

        // Unverified/unknown input_origin fails closed
        let bad_origin = ConfirmAttestation {
            input_origin: Some("mcp_client".to_string()),
            ..valid
        };
        assert!(verify_approval_attestation(nonce, &bad_origin, false).is_err());
    }

    #[test]
    fn confirm_gate_tracks_synthetic_input_cooldown_and_locks_concurrent_tools() {
        let gate = ConfirmGate::new();
        assert!(!gate.synthetic_input_recently_active());
        gate.record_synthetic_input();
        assert!(gate.synthetic_input_recently_active());
        gate.clear_synthetic_input_for_test();
        assert!(!gate.synthetic_input_recently_active());

        // Lockout rules while a Confirm Gate prompt is pending
        assert!(is_locked_during_confirm_gate(
            "desktop_act",
            &json!({"action": "click"}),
            ToolLevel::Full
        ));
        assert!(is_locked_during_confirm_gate(
            "desktop_clipboard",
            &json!({"action": "write", "text": "x"}),
            ToolLevel::Full
        ));
        assert!(!is_locked_during_confirm_gate(
            "desktop_clipboard",
            &json!({"action": "read"}),
            ToolLevel::Full
        ));
        assert!(is_locked_during_confirm_gate(
            "desktop_advanced",
            &json!({"op": "run_script"}),
            ToolLevel::Full
        ));
        assert!(is_locked_during_confirm_gate(
            "shell_exec",
            &json!({"command": "echo hi"}),
            ToolLevel::Scoped
        ));
        assert!(!is_locked_during_confirm_gate(
            "desktop_observe",
            &json!({"mode": "windows"}),
            ToolLevel::Scoped
        ));
    }
}
