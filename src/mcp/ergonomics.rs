#[path = "ergonomics_aliases.rs"]
pub(super) mod aliases;
#[path = "ergonomics_params.rs"]
pub(super) mod params;

pub(crate) use self::params::{
    attach_unknown_param_hint, enrich_unknown_param_hint, unknown_param_hint,
};

use self::aliases::{normalize_browser_act_obj, normalize_fs_edit_obj, promote_alias};
use super::protocol::{extract_result_error, result_is_blocked};
use super::tool_defs::tool_definitions;
use serde_json::{json, Value};

/// Normalizes unambiguous parameter aliases into canonical tool schema keys
/// before policy enforcement and Confirm Gate classification.
/// Never overwrites an explicit canonical key and never touches security flags.
pub(crate) fn normalize_tool_args(tool: &str, args: &mut Value) {
    let Some(obj) = args.as_object_mut() else {
        return;
    };
    match tool {
        "shell_exec" | "pty_start" => {
            promote_alias(obj, "command", &["cmd"]);
            promote_alias(obj, "timeout_ms", &["timeoutMs"]);
            promote_alias(
                obj,
                "cwd",
                &[
                    "working_dir",
                    "workingDir",
                    "workdir",
                    "working_directory",
                    "workingDirectory",
                    "dir",
                ],
            );
        }
        "pty_io" => {
            promote_alias(obj, "session_id", &["pty_id", "id"]);
            promote_alias(obj, "input", &["text", "data"]);
        }
        "fs_read" => {
            promote_alias(obj, "path", &["file_path", "filepath", "filePath", "file"]);
            promote_alias(obj, "max_chars", &["maxChars"]);
        }
        "fs_write" => {
            aliases::normalize_action_alias("fs_write", obj);
            promote_alias(obj, "path", &["file_path", "filepath", "filePath", "file"]);
            promote_alias(obj, "content", &["text", "body", "data"]);
            promote_alias(obj, "destination", &["dest", "target", "to"]);
        }
        "fs_edit" => {
            normalize_fs_edit_obj(obj);
            if let Some(edits) = obj.get_mut("edits").and_then(Value::as_array_mut) {
                for item in edits {
                    if let Some(item_obj) = item.as_object_mut() {
                        normalize_fs_edit_obj(item_obj);
                        aliases::coerce_common_scalars(item_obj);
                    }
                }
            }
        }
        "fs_search" => {
            promote_alias(obj, "pattern", &["query", "regex", "text"]);
            promote_alias(obj, "path", &["directory", "dir", "root"]);
            promote_alias(obj, "ignore_case", &["ignoreCase"]);
            promote_alias(obj, "max_results", &["maxResults"]);
            promote_alias(obj, "include_hidden", &["includeHidden"]);
        }
        "fs_list" => {
            promote_alias(obj, "path", &["directory", "dir", "root"]);
        }
        "browser_act" => {
            normalize_browser_act_obj(obj);
            if let Some(steps) = obj.get_mut("steps").and_then(Value::as_array_mut) {
                for step in steps {
                    if let Some(step_obj) = step.as_object_mut() {
                        normalize_browser_act_obj(step_obj);
                        aliases::coerce_common_scalars(step_obj);
                    }
                }
            }
        }
        "browser_eval" => {
            promote_alias(obj, "expression", &["code", "script", "js"]);
        }
        "browser_inspect" => {
            promote_alias(obj, "mode", &["type"]);
        }
        "browser_tabs" => aliases::normalize_action_alias("browser_tabs", obj),
        "desktop_clipboard" => aliases::normalize_action_alias("desktop_clipboard", obj),
        "pty_manage" => aliases::normalize_action_alias("pty_manage", obj),
        "desktop_act" => {
            aliases::normalize_action_alias("desktop_act", obj);
            promote_alias(obj, "app", &["app_name"]);
            if let Some(steps) = obj.get_mut("steps").and_then(Value::as_array_mut) {
                for step in steps {
                    if let Some(step_obj) = step.as_object_mut() {
                        aliases::normalize_action_alias("desktop_act", step_obj);
                        promote_alias(step_obj, "app", &["app_name"]);
                        aliases::coerce_common_scalars(step_obj);
                    }
                }
            }
        }
        "batch" => {
            promote_alias(obj, "continue_on_error", &["continueOnError"]);
            promote_alias(obj, "return_mode", &["returnMode"]);
            if let Some(calls) = obj.get_mut("calls").and_then(Value::as_array_mut) {
                for call in calls {
                    if let Some(call_obj) = call.as_object_mut() {
                        promote_alias(call_obj, "tool", &["name"]);
                        promote_alias(call_obj, "args", &["arguments", "params"]);
                        promote_alias(call_obj, "retry_delay_ms", &["retryDelayMs"]);
                        aliases::coerce_common_scalars(call_obj);
                        let sub_tool = call_obj
                            .get("tool")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("")
                            .to_string();
                        if !sub_tool.is_empty() && sub_tool != "batch" {
                            if let Some(sub_args) = call_obj.get_mut("args") {
                                normalize_tool_args(&sub_tool, sub_args);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    aliases::coerce_common_scalars(obj);
}

fn schema_param_hint(tool: &str) -> Option<String> {
    let defs = tool_definitions();
    let def = defs
        .as_array()?
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(tool))?;
    let schema = def.get("inputSchema")?;
    let mut props: Vec<&str> = schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();
    props.sort_unstable();
    let req: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if props.is_empty() {
        return None;
    }
    let req_part = if req.is_empty() {
        String::new()
    } else {
        format!(" (required: {})", req.join(", "))
    };
    Some(format!(
        "{tool} accepts params: [{}]{req_part}.",
        props.join(", ")
    ))
}

/// Returns a concise, single-line recovery hint for actionable tool failures.
/// Returns `None` for ordinary non-recoverable errors or messages already containing a hint.
pub(crate) fn recovery_hint_for_error(tool: &str, err: &str) -> Option<String> {
    let lower = err.to_ascii_lowercase();
    if lower.contains("hint:") || lower.contains("\"hint\":") || lower.contains("did you mean") {
        return None;
    }
    if (tool.starts_with("desktop_") || tool.starts_with("browser_"))
        && (lower.contains("stale")
            || lower.contains("element_token")
            || lower.contains("not found in snapshot")
            || lower.contains("root_ref_not_found")
            || lower.contains("detached"))
    {
        return Some(if tool.starts_with("desktop_") {
            "Call desktop_observe to refresh element tokens, then retry.".to_string()
        } else {
            "Call browser_snapshot to refresh element refs, then retry with the new ref."
                .to_string()
        });
    }
    if lower.contains("missing")
        || lower.contains("required")
        || lower.contains("must be")
        || lower.contains("must not be empty")
        || lower.contains("exceeds")
        || lower.contains("provide '")
        || lower.contains("invalid")
        || lower.contains("unknown action")
        || lower.contains("unknown mode")
        || lower.contains("expected string")
        || lower.contains("expected object")
        || lower.contains("expected array")
        || lower.contains("expected boolean")
        || lower.contains("expected integer")
    {
        if let Some(hint) = schema_param_hint(tool) {
            return Some(hint);
        }
    }
    if tool == "fs_edit"
        && (lower.contains("old_string")
            || lower.contains("expected_replacements")
            || lower.contains("ambiguous")
            || lower.contains("occurrences"))
    {
        return Some(
            "Call fs_read on the target line range to verify exact whitespace/content, or pass expected_replacements / replace_all: true."
                .to_string(),
        );
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("deadline") {
        return Some(if tool == "shell_exec" {
            "Increase timeout_ms, or run long commands in a background session via pty_start + pty_io."
                .to_string()
        } else {
            "Retry with a higher timeout_ms, or check whether the target process or page is still responsive."
                .to_string()
        });
    }
    if lower.contains("no such file")
        || lower.contains("enoent")
        || lower.contains("cannot find the path")
        || lower.contains("cannot find the file")
        || lower.contains("path does not exist")
        || (tool.starts_with("fs_") && lower.contains("not found"))
    {
        return Some(
            "Call fs_list or fs_search to verify the exact path before retrying.".to_string(),
        );
    }
    if lower.contains("extension not connected")
        || lower.contains("no browser")
        || lower.contains("devtoolsactiveport")
        || lower.contains("tab not found")
        || lower.contains("no active tab")
    {
        return Some(
            "Call browser_tabs(action=\"list\") to inspect open tabs, or pass profile=\"agent\" to launch an isolated browser."
                .to_string(),
        );
    }
    if lower.contains("not available for chrome") || lower.contains("use browser_") {
        return Some(
            "Use browser_snapshot/browser_act for Chrome and web pages; reserve desktop_act for native desktop apps."
                .to_string(),
        );
    }
    None
}

pub(crate) fn attach_recovery_hint(tool: &str, err: &str) -> String {
    match recovery_hint_for_error(tool, err) {
        Some(hint) => format!("{err}\nHint: {hint}"),
        None => err.to_string(),
    }
}

pub(crate) fn enrich_error_result(tool: &str, val: &mut Value) {
    if result_is_blocked(val) {
        return;
    }
    let Some(err) = extract_result_error(val) else {
        return;
    };
    let Some(hint) = recovery_hint_for_error(tool, &err) else {
        return;
    };
    if let Some(arr) = val.get_mut("content").and_then(Value::as_array_mut) {
        let already_has_hint = arr.iter().any(|b| {
            b.get("text").and_then(Value::as_str).is_some_and(|t| {
                let low = t.to_ascii_lowercase();
                low.contains("hint:") || low.contains("\"hint\":")
            })
        });
        if !already_has_hint {
            arr.push(json!({"type": "text", "text": format!("Hint: {hint}")}));
        }
    }
}

#[cfg(test)]
#[path = "ergonomics_hints_tests.rs"]
mod tests;
