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
    match tool {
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

/// Returns `true` if `tool` must be locked out while ANY Confirm Gate prompt is
/// pending, preventing concurrent synthetic clicks, browser script injection,
/// filesystem tampering, or local admin API probing across all permission levels.
pub fn is_locked_during_confirm_gate(tool: &str, args: &Value, _level: ToolLevel) -> bool {
    if is_synthetic_desktop_input(tool, args) {
        return true;
    }
    match tool {
        "desktop_advanced" => !args
            .get("op")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .is_some_and(|op| is_read_only_desktop_advanced_op(&op)),
        "browser_act" | "browser_eval" | "shell_exec" | "pty_start" | "pty_io" | "fs_write"
        | "fs_edit" => true,
        "pty_manage" => !args
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|a| a.eq_ignore_ascii_case("list")),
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
    serde_json::json!({
        "blocked": true,
        "confirm_gate_locked": true,
        "tool": name,
        "reason": reason
    })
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

/// Split a shell command into quote-aware segments delimited by `;`, `&&`, `||`,
/// `|`, `&`, `\n`, `(`, `)`, preserving inert quoted strings while also
/// extracting and recursively splitting unescaped `$(...)` and `` `...` ``
/// command substitutions inside double quotes or unquoted text.
fn split_shell_segments(cmd: &str) -> Vec<Vec<String>> {
    split_shell_segments_depth(cmd, 0)
}

fn split_shell_segments_depth(cmd: &str, depth: usize) -> Vec<Vec<String>> {
    if depth > 4 {
        return Vec::new();
    }
    let normalized = cmd.replace("\\\r\n", "").replace("\\\n", "");
    let chars: Vec<char> = normalized.chars().collect();
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_seg: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            current_tok.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        // Extract unescaped command substitutions $(...) and `...` even inside double quotes
        if !in_single && ch == '$' && chars.get(i + 1) == Some(&'(') {
            let start = i + 2;
            let mut paren_depth = 1usize;
            let mut j = start;
            let mut sub_esc = false;
            let mut sub_sq = false;
            let mut sub_dq = false;
            while j < chars.len() && paren_depth > 0 {
                let c = chars[j];
                if sub_esc {
                    sub_esc = false;
                } else if c == '\\' && !sub_sq {
                    sub_esc = true;
                } else if c == '\'' && !sub_dq {
                    sub_sq = !sub_sq;
                } else if c == '"' && !sub_sq {
                    sub_dq = !sub_dq;
                } else if !sub_sq && !sub_dq {
                    if c == '(' {
                        paren_depth += 1;
                    } else if c == ')' {
                        paren_depth -= 1;
                    }
                }
                j += 1;
            }
            let end = if paren_depth == 0 { j - 1 } else { j };
            let inner: String = chars[start..end].iter().collect();
            segments.extend(split_shell_segments_depth(&inner, depth + 1));
            i = j;
            continue;
        }
        if !in_single && ch == '`' {
            let start = i + 1;
            let mut j = start;
            let mut sub_esc = false;
            while j < chars.len() {
                let c = chars[j];
                if sub_esc {
                    sub_esc = false;
                } else if c == '\\' {
                    sub_esc = true;
                } else if c == '`' {
                    break;
                }
                j += 1;
            }
            let inner: String = chars[start..j].iter().collect();
            segments.extend(split_shell_segments_depth(&inner, depth + 1));
            i = (j + 1).min(chars.len());
            continue;
        }
        if !in_single && !in_double {
            if matches!(ch, ';' | '|' | '&' | '\n' | '\r' | '(' | ')') {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                if !current_seg.is_empty() {
                    segments.push(std::mem::take(&mut current_seg));
                }
                i += 1;
                continue;
            }
            if ch.is_whitespace() {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                i += 1;
                continue;
            }
        }
        current_tok.push(ch);
        i += 1;
    }
    if !current_tok.is_empty() {
        current_seg.push(current_tok);
    }
    if !current_seg.is_empty() {
        segments.push(current_seg);
    }
    segments
}

fn base_command_name(tok: &str) -> String {
    let lower = tok.to_ascii_lowercase();
    let after_slash = lower.rsplit('/').next().unwrap_or(&lower);
    let after_bslash = after_slash.rsplit('\\').next().unwrap_or(after_slash);
    after_bslash
        .strip_suffix(".exe")
        .unwrap_or(after_bslash)
        .to_string()
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    match wrapper {
        "sudo" | "doas" => matches!(
            flag,
            "-u" | "-g" | "-C" | "-D" | "-p" | "-h" | "-r" | "-t" | "-T" | "-U"
        ),
        "nice" => matches!(flag, "-n" | "--adjustment"),
        "env" => matches!(
            flag,
            "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
        ),
        "exec" => flag == "-a",
        "timeout" => matches!(flag, "-k" | "--kill-after" | "-s" | "--signal"),
        _ => false,
    }
}

fn unwrap_command_segment(seg: &[String]) -> Option<(String, &[String])> {
    let mut idx = 0usize;
    while idx < seg.len() {
        let raw = &seg[idx];
        if is_env_assignment(raw) {
            idx += 1;
            continue;
        }
        let base = base_command_name(raw);
        match base.as_str() {
            "env" | "command" | "nohup" | "exec" | "sudo" | "doas" | "nice" | "time" => {
                idx += 1;
                while idx < seg.len() && seg[idx].starts_with('-') {
                    let flag = seg[idx].as_str();
                    idx += 1;
                    if flag == "--" {
                        break;
                    }
                    if wrapper_flag_takes_value(&base, flag) && idx < seg.len() {
                        idx += 1;
                    }
                }
            }
            "timeout" => {
                idx += 1;
                while idx < seg.len() && seg[idx].starts_with('-') {
                    let flag = seg[idx].as_str();
                    idx += 1;
                    if flag == "--" {
                        break;
                    }
                    if wrapper_flag_takes_value("timeout", flag) && idx < seg.len() {
                        idx += 1;
                    }
                }
                if idx < seg.len() {
                    idx += 1; // skip duration arg
                }
            }
            _ => return Some((base, &seg[idx + 1..])),
        }
    }
    None
}

fn is_high_risk_shell_segment(cmd: &str, args: &[String]) -> Option<&'static str> {
    let lc_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();

    // Local admin API access from HTTP/network/interpreter tools
    let is_http_or_script = matches!(
        cmd,
        "curl"
            | "wget"
            | "http"
            | "httpie"
            | "iwr"
            | "invoke-webrequest"
            | "invoke-restmethod"
            | "irm"
            | "nc"
            | "ncat"
            | "socat"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "pwsh"
            | "powershell"
            | "node"
            | "deno"
            | "bun"
            | "perl"
            | "ruby"
    ) || cmd.starts_with("python");
    if is_http_or_script && lc_args.iter().any(|a| a.contains("/api/admin/")) {
        return Some("admin_api_access");
    }

    if cmd == "rm" {
        for a in &lc_args {
            if a == "--" {
                break;
            }
            if a == "--recursive"
                || a == "--force"
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && (a.contains('r') || a.contains('f')))
            {
                return Some("recursive_delete");
            }
        }
    }
    if matches!(cmd, "remove-item" | "ri" | "del" | "rmdir" | "rd")
        && lc_args.iter().any(|a| {
            a == "-recurse"
                || a == "-rec"
                || a == "-force"
                || a == "-fo"
                || (a.starts_with('/')
                    && a.split('/').skip(1).any(|sw| matches!(sw, "s" | "q" | "f")))
        })
    {
        return Some("recursive_delete");
    }
    if cmd == "find" && lc_args.iter().any(|a| a == "-delete") {
        return Some("recursive_delete");
    }
    if matches!(cmd, "chmod" | "chown") {
        for a in &lc_args {
            if a == "--" {
                break;
            }
            if a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('r'))
            {
                return Some("recursive_permission_change");
            }
        }
    }
    if cmd == "git" {
        let mut gi = 0usize;
        while gi < lc_args.len() {
            let a = lc_args[gi].as_str();
            if matches!(a, "-c" | "--git-dir" | "--work-tree" | "--namespace") {
                gi += 2;
                continue;
            }
            if a.starts_with('-') {
                gi += 1;
                continue;
            }
            break;
        }
        if let Some(sub) = lc_args.get(gi).map(String::as_str) {
            let sub_args = &lc_args[gi + 1..];
            if sub == "push"
                && sub_args.iter().any(|a| {
                    a == "--force"
                        || a == "-f"
                        || a == "--force-with-lease"
                        || a.starts_with("--force-with-lease=")
                        || (a.starts_with('+') && a.len() > 1)
                })
            {
                return Some("git_force_push");
            }
            if sub == "reset" && sub_args.iter().any(|a| a == "--hard") {
                return Some("git_reset_hard");
            }
            if sub == "clean"
                && sub_args.iter().any(|a| {
                    a.starts_with('-') && !a.starts_with("--") && a.contains('f') || a == "--force"
                })
            {
                return Some("git_clean_force");
            }
        }
    }
    if matches!(
        cmd,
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
    ) || cmd.starts_with("mkfs.")
    {
        return Some("destructive_system_command");
    }
    if cmd == "kill" {
        let mut ki = 0usize;
        while ki < lc_args.len() {
            let a = lc_args[ki].as_str();
            if a == "-9" || a == "-kill" || a == "-sigkill" {
                return Some("force_kill");
            }
            if let Some(sig) = a
                .strip_prefix("--signal=")
                .or_else(|| a.strip_prefix("-signal="))
                .or_else(|| a.strip_prefix("-s").filter(|s| !s.is_empty()))
            {
                if matches!(sig, "9" | "kill" | "sigkill") {
                    return Some("force_kill");
                }
            }
            if matches!(a, "-s" | "-signal" | "--signal") {
                if let Some(sig) = lc_args.get(ki + 1).map(String::as_str) {
                    if matches!(sig, "9" | "kill" | "sigkill") {
                        return Some("force_kill");
                    }
                }
            }
            ki += 1;
        }
    }
    if cmd == "dd" && lc_args.iter().any(|a| a.starts_with("of=")) {
        return Some("raw_disk_write");
    }
    if cmd == "reg" && lc_args.first().map(String::as_str) == Some("delete") {
        return Some("registry_delete");
    }
    None
}

fn is_high_risk_shell_command(cmd: &str) -> Option<&'static str> {
    if guard::check_command_guard(cmd, false).is_some() {
        return Some("protected_command");
    }
    for seg in split_shell_segments(cmd) {
        if let Some((base, args)) = unwrap_command_segment(&seg) {
            if let Some(cat) = is_high_risk_shell_segment(&base, args) {
                return Some(cat);
            }
        }
    }
    None
}

fn is_modifier_key(k: &str) -> bool {
    matches!(
        k,
        "alt"
            | "opt"
            | "option"
            | "ctrl"
            | "control"
            | "shift"
            | "cmd"
            | "command"
            | "meta"
            | "super"
            | "win"
            | "windows"
    )
}

fn is_destructive_desktop_action(raw_step: &Value) -> Option<String> {
    let normalized = crate::desktop::normalize_step(raw_step);
    let step = &normalized;
    let action = step
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if action == "kill_app" {
        let target = step
            .get("app")
            .or_else(|| step.get("name"))
            .or_else(|| step.get("title"))
            .and_then(Value::as_str)
            .map(preview_text)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "target".to_string());
        return Some(format!("kill_app ({target})"));
    }
    if !matches!(
        action.as_str(),
        "press_key" | "key_combo" | "hotkey" | "key"
    ) {
        return None;
    }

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
    let mut base_keys: Vec<String> = Vec::new();

    if let Some(keys_arr) = step.get("keys").and_then(Value::as_array) {
        for item in keys_arr {
            if let Some(s) = item.as_str() {
                let k = s.trim().to_ascii_lowercase();
                if k.is_empty() {
                    continue;
                }
                if is_modifier_key(&k) {
                    mods.push(k);
                } else {
                    base_keys.push(k);
                }
            }
        }
    }

    if let Some(raw_key) = step
        .get("key")
        .or_else(|| step.get("keys"))
        .or_else(|| step.get("combo"))
        .and_then(Value::as_str)
    {
        let key = raw_key.trim().to_ascii_lowercase();
        if key.contains('+') {
            let parts: Vec<&str> = key
                .split('+')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            if let Some((last, prefix)) = parts.split_last() {
                base_keys.push((*last).to_string());
                for p in prefix {
                    mods.push((*p).to_string());
                }
            }
        } else if !key.is_empty() {
            base_keys.push(key);
        }
    }

    let has_alt = mods
        .iter()
        .any(|m| matches!(m.as_str(), "alt" | "opt" | "option"));
    let has_ctrl = mods
        .iter()
        .any(|m| matches!(m.as_str(), "ctrl" | "control"));
    let has_shift = mods.iter().any(|m| m == "shift");
    let has_meta = mods.iter().any(|m| {
        matches!(
            m.as_str(),
            "cmd" | "command" | "meta" | "super" | "win" | "windows"
        )
    });

    for base_key in &base_keys {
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
                    .and_then(|p| {
                        p.get("script")
                            .or_else(|| p.get("code"))
                            .or_else(|| p.get("command"))
                    })
                    .or_else(|| {
                        args.get("script")
                            .or_else(|| args.get("code"))
                            .or_else(|| args.get("command"))
                    })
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
            if let Some(combo) = is_destructive_desktop_action(args) {
                return Some(HighRiskAction {
                    tool: tool.to_string(),
                    category: "destructive_desktop_action",
                    summary: format!("Confirm destructive desktop_act: {combo}"),
                });
            }
            if let Some(steps) = args.get("steps").and_then(Value::as_array) {
                for step in steps {
                    if let Some(combo) = is_destructive_desktop_action(step) {
                        return Some(HighRiskAction {
                            tool: tool.to_string(),
                            category: "destructive_desktop_action",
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
#[path = "confirm_gate_tests.rs"]
mod tests;
