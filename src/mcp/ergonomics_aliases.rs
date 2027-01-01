use serde_json::{json, Map, Value};

pub(super) fn promote_alias(obj: &mut Map<String, Value>, canonical: &str, aliases: &[&str]) {
    if obj.get(canonical).is_some_and(|v| !v.is_null()) {
        return;
    }
    for &alias in aliases {
        if obj.get(alias).is_some_and(|v| !v.is_null()) {
            if let Some(val) = obj.remove(alias) {
                obj.insert(canonical.to_string(), val);
                return;
            }
        }
    }
}

pub(super) fn normalize_fs_edit_obj(obj: &mut Map<String, Value>) {
    promote_alias(obj, "path", &["file_path", "filepath", "filePath", "file"]);
    promote_alias(
        obj,
        "old_string",
        &["old_text", "oldString", "search", "find"],
    );
    promote_alias(
        obj,
        "new_string",
        &["new_text", "newString", "replace", "replacement"],
    );
    promote_alias(obj, "replace_all", &["replaceAll"]);
    promote_alias(obj, "dry_run", &["dryRun"]);
    promote_alias(obj, "expected_replacements", &["expectedReplacements"]);
}

pub(super) fn normalize_browser_act_obj(obj: &mut Map<String, Value>) {
    normalize_action_alias("browser_act", obj);
    promote_alias(obj, "selector", &["css"]);
    let action = obj
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if action == "fill" || action == "type" {
        promote_alias(obj, "text", &["value"]);
    } else if action == "press_key" {
        promote_alias(obj, "key", &["key_name"]);
    }
}

/// Maps common external-agent tool names that fall outside edit-distance <= 4
/// to their canonical Mini MCP tool name. Callers MUST still verify the target
/// exists in the active (potentially permission-filtered) tool definitions.
pub(crate) fn semantic_tool_alias(needle: &str) -> Option<&'static str> {
    match needle {
        "bash" | "sh" | "exec" | "run" | "run_command" | "run_shell" | "execute"
        | "execute_command" | "command" | "terminal" => Some("shell_exec"),
        "read" | "read_file" | "cat" | "view_file" | "open_file" | "get_file" => Some("fs_read"),
        "write" | "write_file" | "create_file" | "save_file" | "delete_file" | "remove_file"
        | "mkdir" | "move_file" => Some("fs_write"),
        "edit" | "edit_file" | "replace" | "patch" | "str_replace" => Some("fs_edit"),
        "grep" | "rg" | "ripgrep" | "find_in_files" | "search_files" | "search_code" | "search" => {
            Some("fs_search")
        }
        "ls" | "dir" | "list_dir" | "list_files" | "list_directory" | "tree" => Some("fs_list"),
        "click" | "type" | "fill" | "navigate" | "goto" | "open_url" | "scroll" | "hover"
        | "press_key" => Some("browser_act"),
        "screenshot" | "snapshot" | "take_screenshot" | "inspect_page" | "get_dom" => {
            Some("browser_snapshot")
        }
        "tabs" | "list_tabs" | "open_tab" | "new_tab" | "close_tab" => Some("browser_tabs"),
        "eval" | "eval_js" | "run_js" | "execute_js" | "fetch_url" => Some("browser_eval"),
        "clipboard" | "get_clipboard" | "set_clipboard" | "copy" | "paste" => {
            Some("desktop_clipboard")
        }
        "sysinfo" | "system" | "host_info" | "machine_info" => Some("system_info"),
        _ => None,
    }
}

/// Normalizes unambiguous `action` string aliases into canonical schema enum
/// values before policy enforcement and Confirm Gate classification.
/// Never touches security flags (`sudo`, `confirm_destructive`).
pub(super) fn normalize_action_alias(tool: &str, obj: &mut Map<String, Value>) {
    let Some(raw) = obj.get("action").and_then(Value::as_str) else {
        return;
    };
    let lower = raw.trim().to_ascii_lowercase();
    let canonical = match tool {
        "fs_write" => match lower.as_str() {
            "create" | "overwrite" => Some("write"),
            "create_dir" | "create_directory" | "makedirs" => Some("mkdir"),
            "rename" | "mv" => Some("move"),
            "remove" | "rm" | "unlink" => Some("delete"),
            "pdf" => Some("write_pdf"),
            _ => None,
        },
        "browser_tabs" => match lower.as_str() {
            "new" | "new_tab" | "create" => Some("open"),
            "goto" | "visit" => Some("navigate"),
            "switch" | "activate" => Some("focus"),
            "close_tab" => Some("close"),
            _ => None,
        },
        "browser_act" => match lower.as_str() {
            "goto" | "open" | "visit" => Some("navigate"),
            "press" | "key" | "keypress" => Some("press_key"),
            "input" | "enter_text" => Some("fill"),
            "sleep" => Some("wait_ms"),
            "wait" => {
                if obj.get("ms").is_some_and(|v| !v.is_null()) {
                    Some("wait_ms")
                } else {
                    Some("wait_for")
                }
            }
            "dblclick" => Some("double_click"),
            "context_click" => Some("right_click"),
            _ => None,
        },
        "desktop_act" => match lower.as_str() {
            "type" => Some("type_text"),
            "press" | "keypress" => Some("press_key"),
            "shortcut" | "combo" => Some("hotkey"),
            "dblclick" => Some("double_click"),
            "context_click" => Some("right_click"),
            _ => None,
        },
        "desktop_clipboard" => match lower.as_str() {
            "get" | "paste" => Some("read"),
            "set" | "copy" => Some("write"),
            _ => None,
        },
        "pty_manage" => match lower.as_str() {
            "terminate" | "stop" => Some("kill"),
            "ps" | "top" => Some("processes"),
            _ => None,
        },
        _ => None,
    };
    if let Some(canon) = canonical {
        obj.insert("action".to_string(), json!(canon));
    }
}

/// Coerces stringified non-security numeric/boolean fields (e.g. `"5000"` -> `5000`,
/// `"true"` -> `true`) that weaker agents frequently emit. Never touches security
/// flags (`sudo`, `confirm_destructive`) and leaves unparseable strings intact.
pub(super) fn coerce_common_scalars(obj: &mut Map<String, Value>) {
    let keys: Vec<String> = obj.keys().cloned().collect();
    for key in keys {
        let Some(s) = obj.get(&key).and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        let coerced = match key.as_str() {
            "timeout_ms"
            | "limit"
            | "max_chars"
            | "max_results"
            | "expected_replacements"
            | "ms"
            | "depth"
            | "retries"
            | "retry_delay_ms" => s.parse::<u64>().ok().map(|n| json!(n)),
            "offset" => s.parse::<i64>().ok().map(|n| json!(n)),
            "ignore_case" | "literal" | "include_hidden" | "replace_all" | "dry_run"
            | "parallel" | "continue_on_error" => match s.to_ascii_lowercase().as_str() {
                "true" => Some(json!(true)),
                "false" => Some(json!(false)),
                _ => None,
            },
            _ => None,
        };
        if let Some(v) = coerced {
            obj.insert(key, v);
        }
    }
}

#[cfg(test)]
#[path = "ergonomics_aliases_tests.rs"]
mod tests;
