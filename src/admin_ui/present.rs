//! Human-facing presenter helpers for the local Admin UI control plane.
//! Ensures guard-test reasons, doctor diagnostics, and HTTP error responses never leak
//! internal flags (`confirm_destructive=true`), env vars (`MINI_MCP_*`), policy enum
//! names (`READ_ONLY`), raw MCP tool IDs, or raw Rust `os error` details.

use regex::Regex;
use serde_json::Value;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::OnceLock;

pub(super) const MAX_AUDIT_TAIL_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Default)]
pub(super) struct AuditFilter {
    pub(super) q: String,
    pub(super) agent: String,
    pub(super) category: String,
    pub(super) status: String,
}

const TOOL_LABELS: &[(&str, &str)] = &[
    ("about_this_machine", "Computer overview"),
    ("system_info", "System information"),
    ("shell_exec", "Run a command"),
    ("pty_start", "Start a terminal"),
    ("pty_io", "Terminal input or output"),
    ("pty_manage", "Manage terminals"),
    ("fs_read", "Read a file"),
    ("fs_write", "Change a file"),
    ("fs_edit", "Edit a file"),
    ("fs_search", "Search files"),
    ("fs_list", "List folder contents"),
    ("browser_tabs", "Manage browser tabs"),
    ("browser_snapshot", "Read a web page"),
    ("browser_act", "Interact with a web page"),
    ("browser_eval", "Run a browser script"),
    ("browser_inspect", "Inspect a web page"),
    ("desktop_observe", "View the screen"),
    ("desktop_act", "Click or type"),
    ("desktop_clipboard", "Use the clipboard"),
    ("desktop_advanced", "Desktop controls"),
    ("batch", "Run multiple actions"),
];

fn confirm_clause_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\s*(?:Review the command and re-run|Re-run|Pass)[^.]*confirm_destructive\s*=\s*true[^.]*\.?").unwrap()
    })
}

fn confirm_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)confirm_destructive\s*=\s*true").unwrap())
}

fn env_var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bMINI_MCP_[A-Z0-9_]+\b").unwrap())
}

fn os_error_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\s*\(os error \d+\)").unwrap())
}

fn raw_os_error_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bos error\s+\d+\b").unwrap())
}

fn is_unknown_tool_string(raw: &str) -> bool {
    let normalized = raw.trim().replace('_', " ").to_ascii_lowercase();
    normalized == "no such tool"
        || normalized == "unknown tool"
        || normalized.starts_with("no such tool:")
        || normalized.starts_with("unknown tool:")
}

/// Normalize a tool name for primary Activity row titles (mapping unrecognized/error
/// placeholders like `"no such tool"` to `"Unknown tool"`).
pub(super) fn humanize_tool_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_unknown_tool_string(trimmed) {
        return "Unknown tool".to_string();
    }
    let base = trimmed.strip_suffix("_blocked").unwrap_or(trimmed);
    for &(tool_id, label) in TOOL_LABELS {
        if base == tool_id {
            return label.to_string();
        }
    }
    humanize_admin_text(trimmed)
}

fn normalize_audit_entry_tool(entry: &mut Value) {
    let Some(raw_tool) = entry
        .get("tool")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return;
    };
    if !is_unknown_tool_string(&raw_tool) {
        return;
    }
    let normalized = humanize_tool_name(&raw_tool);
    if let Some(obj) = entry.as_object_mut() {
        let details = obj
            .entry("details")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(details_obj) = details.as_object_mut() {
            details_obj
                .entry("raw_tool".to_string())
                .or_insert_with(|| Value::String(raw_tool));
        }
        obj.insert("tool".to_string(), Value::String(normalized));
    }
}

fn replace_tool_ids(input: &str) -> String {
    let mut out = input.to_string();
    for &(tool_id, label) in TOOL_LABELS {
        let quoted = format!("'{tool_id}'");
        if out.contains(&quoted) {
            out = out.replace(&quoted, label);
        }
        if out.contains(tool_id) {
            out = out.replace(tool_id, label);
        }
    }
    out
}

/// Sanitize any admin-facing diagnostic or guard explanation so internal identifiers never leak.
pub(super) fn humanize_admin_text(raw: &str) -> String {
    let mut text = confirm_clause_re().replace_all(raw, "").into_owned();
    text = confirm_token_re()
        .replace_all(&text, "explicit confirmation")
        .into_owned();
    text = env_var_re()
        .replace_all(&text, "a server setting")
        .into_owned();
    text = text.replace("READ_ONLY", "read-only access");
    text = text.replace("(OFF)", "(turned off)");
    text = replace_tool_ids(&text);
    text = os_error_re().replace_all(&text, "").into_owned();
    text = raw_os_error_re()
        .replace_all(&text, "system error")
        .into_owned();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "Action blocked by safety checks.".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Format a guard-test block/allow reason for human display in the Admin UI.
pub(super) fn humanize_guard_reason(raw: &str) -> String {
    let cleaned = humanize_admin_text(raw);
    let cleaned = cleaned
        .strip_prefix("Protected Infrastructure Guard blocked this command:")
        .map(|rest| format!("Blocked by safety guard: {}", rest.trim()))
        .or_else(|| {
            cleaned
                .strip_prefix("Protected Infrastructure Guard:")
                .map(|rest| format!("Blocked by safety guard: {}", rest.trim()))
        })
        .or_else(|| {
            cleaned
                .strip_prefix("Protected Path Guard:")
                .map(|rest| format!("Blocked by protected-folder guard: {}", rest.trim()))
        })
        .unwrap_or(cleaned);
    cleaned.trim().to_string()
}

/// Format an admin HTTP error message so internal flags, env vars, tool IDs, and raw OS errors
/// never leak to the UI while preserving concise validation messages.
pub(super) fn humanize_admin_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Request could not be completed.".to_string();
    }
    humanize_admin_text(trimmed)
}

fn audit_entry_agent_id(entry: &Value) -> &str {
    if let Some(s) = entry.get("agent_id").and_then(Value::as_str) {
        return s;
    }
    if let Some(s) = entry.get("agent").and_then(Value::as_str) {
        return s;
    }
    if let Some(s) = entry
        .get("details")
        .and_then(|d| d.get("agent_id"))
        .and_then(Value::as_str)
    {
        return s;
    }
    if entry
        .get("action")
        .and_then(Value::as_str)
        .is_some_and(|a| a.starts_with("agent_"))
    {
        if let Some(s) = entry
            .get("details")
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
        {
            return s;
        }
    }
    ""
}

fn audit_entry_category(entry: &Value) -> &'static str {
    let action = entry.get("action").and_then(Value::as_str).unwrap_or("");
    if action.starts_with("agent_") {
        return "Access";
    }
    let key = entry
        .get("tool")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(action);
    if key.starts_with("browser_") {
        "Browser"
    } else if key.starts_with("desktop_") {
        "Desktop"
    } else if key.starts_with("fs_") {
        "Files"
    } else if key.starts_with("shell_") || key.starts_with("pty_") || key.starts_with("pid_") {
        "Terminal"
    } else {
        "System"
    }
}

fn audit_entry_status(entry: &Value) -> &'static str {
    let raw_status = entry
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| {
            entry
                .get("details")
                .and_then(|d| d.get("status"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    let action = entry.get("action").and_then(Value::as_str).unwrap_or("");
    let summary = entry.get("summary").and_then(Value::as_str).unwrap_or("");
    if raw_status.eq_ignore_ascii_case("blocked")
        || action.ends_with("_blocked")
        || summary
            .trim_start()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("blocked"))
    {
        return "blocked";
    }
    if entry.get("ok").and_then(Value::as_bool) == Some(false)
        || entry.get("error").is_some_and(|v| !v.is_null())
        || entry
            .get("details")
            .and_then(|d| d.get("error"))
            .is_some_and(|v| !v.is_null())
        || raw_status.eq_ignore_ascii_case("error")
    {
        return "error";
    }
    if entry.get("ok").and_then(Value::as_bool) == Some(true) {
        "ok"
    } else {
        "recorded"
    }
}

fn audit_matches_filter(entry: &Value, filter: &AuditFilter) -> bool {
    if !filter.agent.is_empty() && !audit_entry_agent_id(entry).eq_ignore_ascii_case(&filter.agent)
    {
        return false;
    }
    if !filter.category.is_empty()
        && !audit_entry_category(entry).eq_ignore_ascii_case(&filter.category)
    {
        return false;
    }
    if !filter.status.is_empty() {
        let st = audit_entry_status(entry);
        let matched = if filter.status.eq_ignore_ascii_case("issues") {
            matches!(st, "error" | "blocked")
        } else {
            st.eq_ignore_ascii_case(&filter.status)
        };
        if !matched {
            return false;
        }
    }
    true
}

pub(super) fn read_audit_entries_filtered(
    path: &Path,
    limit: usize,
    filter: &AuditFilter,
    max_tail_bytes: u64,
) -> Vec<Value> {
    let Ok((mut file, meta)) = crate::fs_ops::open_regular_file_nonblocking(path) else {
        return Vec::new();
    };
    let len = meta.len();
    let truncated = len > max_tail_bytes;
    let start = len.saturating_sub(max_tail_bytes);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity((len - start).min(max_tail_bytes) as usize);
    if file.take(max_tail_bytes).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let slice = if truncated {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => return Vec::new(),
        }
    } else {
        &buf[..]
    };
    let content = String::from_utf8_lossy(slice);
    let needle = filter.q.trim().to_ascii_lowercase();
    let mut entries = Vec::with_capacity(limit.min(128));
    for line in content.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !needle.is_empty() && !trimmed.to_ascii_lowercase().contains(&needle) {
            continue;
        }
        if let Ok(mut val) = serde_json::from_str::<Value>(trimmed) {
            if !audit_matches_filter(&val, filter) {
                continue;
            }
            normalize_audit_entry_tool(&mut val);
            entries.push(val);
            if entries.len() >= limit {
                break;
            }
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn humanizes_no_such_tool_to_unknown_tool() {
        assert_eq!(humanize_tool_name("no such tool"), "Unknown tool");
        assert_eq!(humanize_tool_name("no_such_tool"), "Unknown tool");
        assert_eq!(humanize_tool_name("No Such Tool: foo"), "Unknown tool");
        assert_eq!(humanize_tool_name("shell_exec"), "Run a command");
    }

    #[test]
    fn normalizes_unknown_tool_audit_entry_and_preserves_raw_detail() {
        let mut entry = json!({
            "tool": "no such tool",
            "ok": false,
            "summary": "no such tool: foo"
        });
        normalize_audit_entry_tool(&mut entry);
        assert_eq!(entry["tool"], "Unknown tool");
        assert_eq!(entry["details"]["raw_tool"], "no such tool");
    }

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn read_audit_entries_filtered_reads_regular_and_rejects_dir_and_unix_fifo() {
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "mini_mcp_audit_present_176_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        std::fs::create_dir_all(&dir.0).unwrap();

        let regular = dir.0.join("audit.jsonl");
        std::fs::write(
            &regular,
            "{\"tool\":\"fs_read\",\"ok\":true,\"summary\":\"ok\"}\n",
        )
        .unwrap();
        let rows = read_audit_entries_filtered(&regular, 10, &AuditFilter::default(), 1024);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["tool"], "fs_read");

        let sub = dir.0.join("subdir");
        std::fs::create_dir_all(&sub).unwrap();
        assert!(
            read_audit_entries_filtered(&sub, 10, &AuditFilter::default(), 1024).is_empty(),
            "directory must return empty audit list"
        );

        #[cfg(unix)]
        {
            let fifo = dir.0.join("audit.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo should run on unix");
            assert!(status.success(), "mkfifo must succeed");
            let fifo_clone = fifo.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let res =
                    read_audit_entries_filtered(&fifo_clone, 10, &AuditFilter::default(), 1024);
                let _ = tx.send(res);
            });
            let res = rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("read_audit_entries_filtered must not block on a Unix FIFO");
            assert!(res.is_empty(), "Unix FIFO must fail closed with empty Vec");
        }
    }
}
