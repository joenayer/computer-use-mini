use crate::policy::{PermissionSet, ToolLevel};
use serde_json::{json, Value};
use std::sync::OnceLock;

fn ann(read_only: bool, destructive: bool, idempotent: bool, open_world: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world
    })
}

#[cfg(windows)]
const SHELL_EXEC_DESC: &str =
    "Run a PowerShell command (cwd, env, timeout_ms); guarded unless confirm_destructive=true.";
#[cfg(not(windows))]
const SHELL_EXEC_DESC: &str = "Run a /bin/bash command (sudo, cwd, env, timeout_ms); guarded unless confirm_destructive=true.";

pub fn tool_definitions() -> Value {
    static DEFS: OnceLock<Value> = OnceLock::new();
    DEFS.get_or_init(|| {
        let mut defs = build_tool_definitions();
        if let Some(arr) = defs.as_array_mut() {
            if let Some(shell) = arr.iter_mut().find(|t| t["name"] == "shell_exec") {
                shell["description"] = Value::String(SHELL_EXEC_DESC.to_string());
            }
        }
        defs
    })
    .clone()
}

pub fn filtered_tool_definitions(perms: &PermissionSet) -> Value {
    let all = tool_definitions();
    let filtered: Vec<Value> = all
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|t| {
            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
            perms.level_for(name) != ToolLevel::Off
        })
        .collect();
    Value::Array(filtered)
}

fn build_tool_definitions() -> Value {
    json!([
        {
            "name": "about_this_machine",
            "description": "READ FIRST: host briefing, tools, and guardrails.",
            "annotations": ann(true, false, true, false),
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "system_info",
            "description": "Host snapshot: CPU, RAM, disks, ports, services, Docker, Tailscale.",
            "annotations": ann(true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sections": {"type": "array", "items": {"type": "string"}, "description": "Filter: hardware, disks, ports, services, docker, tailscale, mcp"}
                }
            }
        },
        {
            "name": "shell_exec",
            "description": "Run a /bin/bash command (sudo, cwd, env, timeout_ms); guarded unless confirm_destructive=true.",
            "annotations": ann(false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "sudo": {"type": "boolean", "description": "Non-interactive sudo"},
                    "cwd": {"type": "string"},
                    "env": {"type": "object", "additionalProperties": {"type": "string"}},
                    "timeout_ms": {"type": "integer", "default": 30000},
                    "max_output_chars": {"type": "integer", "default": 24000},
                    "confirm_destructive": {"type": "boolean", "default": false}
                },
                "required": ["command"]
            }
        },
        {
            "name": "pty_start",
            "description": "Start a persistent PTY session (bash, python3, ssh, TUI, servers).",
            "annotations": ann(false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "default": "/bin/bash"},
                    "cwd": {"type": "string"},
                    "cols": {"type": "integer", "default": 120},
                    "rows": {"type": "integer", "default": 40},
                    "wait_ms": {"type": "integer", "default": 400},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "pty_io",
            "description": "Send input or read ANSI-cleaned PTY output.",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "input": {"type": "string"},
                    "send_enter": {"type": "boolean", "default": false},
                    "read_mode": {"type": "string", "enum": ["new", "tail", "all"], "default": "new"},
                    "wait_ms": {"type": "integer"},
                    "wait_for": {"type": "string", "description": "Regex early return"},
                    "wait_idle_ms": {"type": "integer", "description": "Idle ms early return"},
                    "signal": {"type": "string", "enum": ["SIGINT", "SIGTERM", "EOF"]},
                    "max_output_chars": {"type": "integer", "default": 16000},
                    "cols": {"type": "integer"},
                    "rows": {"type": "integer"},
                    "confirm_destructive": {"type": "boolean", "default": false}
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "pty_manage",
            "description": "List PTYs, top processes, or kill PTY/PID (guarded).",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "kill", "close", "processes"], "default": "list"},
                    "session_id": {"type": "string"},
                    "pid": {"type": "integer"},
                    "filter": {"type": "string"},
                    "limit": {"type": "integer", "default": 30},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "fs_read",
            "description": "Read text (negative offset=tail), PDF, DOCX, XLSX, images, batch, or URL.",
            "annotations": ann(true, false, true, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "url": {"type": "string"},
                    "offset": {"type": "integer", "default": 0},
                    "limit": {"type": "integer", "default": 500},
                    "max_chars": {"type": "integer", "default": 32000},
                    "mode": {"type": "string", "enum": ["full", "outline"], "default": "full", "description": "'outline' for code symbols"}
                }
            }
        },
        {
            "name": "fs_write",
            "description": "Write, append, mkdir, move, delete, or render PDF (write_pdf).",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["write", "append", "mkdir", "move", "delete", "write_pdf"], "default": "write"},
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "destination": {"type": "string"},
                    "confirm_destructive": {"type": "boolean", "default": false}
                },
                "required": ["path"]
            }
        },
        {
            "name": "fs_edit",
            "description": "Atomic search/replace (single or edits[]) with diff + rollback_id, or undo.",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old_string": {"type": "string"},
                    "new_string": {"type": "string"},
                    "expected_replacements": {"type": "integer", "default": 1},
                    "replace_all": {"type": "boolean", "default": false},
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string"},
                                "old_string": {"type": "string"},
                                "new_string": {"type": "string"},
                                "expected_replacements": {"type": "integer"},
                                "replace_all": {"type": "boolean"}
                            },
                            "required": ["old_string", "new_string"]
                        }
                    },
                    "rollback_id": {"type": "string"},
                    "dry_run": {"type": "boolean", "default": false},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "fs_search",
            "description": "Ripgrep file/content search with regex/literal and glob.",
            "annotations": ann(true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "default": "."},
                    "pattern": {"type": "string"},
                    "mode": {"type": "string", "enum": ["content", "files"], "default": "content"},
                    "glob": {"type": "string"},
                    "literal": {"type": "boolean", "default": false},
                    "ignore_case": {"type": "boolean", "default": true},
                    "include_hidden": {"type": "boolean", "default": false},
                    "max_results": {"type": "integer", "default": 100}
                },
                "required": ["pattern"]
            }
        },
        {
            "name": "fs_list",
            "description": "Directory tree listing or single-file metadata.",
            "annotations": ann(true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "default": "."},
                    "depth": {"type": "integer", "default": 2},
                    "max_items": {"type": "integer", "default": 200},
                    "include_hidden": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "browser_tabs",
            "description": "Manage browser tabs (extension-first, CDP fallback). Opens silent background tabs by default (zero flash). Always close tabs you opened when done: action='close' (or all=true), or 'release'/'finish' to leave open.",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "action": {"type": "string", "enum": ["list", "open", "navigate", "focus", "select", "claim", "release", "close", "finish"], "default": "list"},
                    "tab_id": {"type": "string"},
                    "url": {"type": "string"},
                    "expected_url": {"type": "string"},
                    "expected_title": {"type": "string"},
                    "agent_id": {"type": "string"},
                    "all": {"type": "boolean", "default": false},
                    "visibility": {
                        "type": "string",
                        "enum": ["headless", "background", "visible"],
                        "description": "headless (invisible --headless=new), background (silent background tab in existing window; default), or visible (active tab in user's current window)"
                    },
                    "current_window": {"type": "boolean", "default": false},
                    "isolated_window": {"type": "boolean", "default": false},
                    "wait_for_load": {"type": "boolean", "default": true},
                    "wait_ms": {"type": "integer", "default": 2500},
                    "filter": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer"}
                }
            }
        },
        {
            "name": "browser_snapshot",
            "description": "ARIA+DOM snapshot ([N]/[f<id>:<N>] refs), since='latest' diff, or hybrid SoM.",
            "annotations": ann(true, false, true, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "mode": {"type": "string", "enum": ["semantic", "hybrid", "visual"], "default": "semantic"},
                    "tab_id": {"type": "string"},
                    "query": {"type": "string"},
                    "since": {"type": "string", "description": "'latest' for diff"},
                    "max_elements": {"type": "integer", "default": 150},
                    "viewport_only": {"type": "boolean", "default": false},
                    "root_ref": {"anyOf": [{"type": "integer"}, {"type": "string"}], "description": "Scope walk to subtree ref"},
                    "interactive_only": {"type": "boolean", "default": false},
                    "include_screenshot": {"type": "boolean", "default": false},
                    "quality": {"type": "integer", "default": 55},
                    "screenshot_format": {"type": "string", "enum": ["jpeg", "webp"], "default": "jpeg"}
                }
            }
        },
        {
            "name": "browser_act",
            "description": "Act on a tab (click, fill, type, press_key, select, upload, dialog, hover, scroll, navigate, wait_for, emulate, block_urls, ask_user). Use steps[]+observe.",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "tab_id": {"type": "string"},
                    "action": {"type": "string", "enum": ["click", "double_click", "right_click", "drag", "fill", "type", "press_key", "select", "upload", "dialog", "hover", "scroll", "navigate", "wait_ms", "wait_for", "emulate", "block_urls", "ask_user"]},
                    "message": {"type": "string", "description": "Prompt for ask_user"},
                    "ref": {"anyOf": [{"type": "integer"}, {"type": "string"}]},
                    "selector": {"type": "string"},
                    "url": {"type": "string"},
                    "url_contains": {"type": "string"},
                    "x": {"type": "number"},
                    "y": {"type": "number"},
                    "from_x": {"type": "number"},
                    "from_y": {"type": "number"},
                    "to_x": {"type": "number"},
                    "to_y": {"type": "number"},
                    "text": {"type": "string"},
                    "value": {"type": "string"},
                    "key": {"type": "string"},
                    "modifiers": {"type": "array", "items": {"type": "string"}},
                    "files": {"type": "array", "items": {"type": "string"}},
                    "patterns": {"type": "array", "items": {"type": "string"}},
                    "width": {"type": "integer"},
                    "height": {"type": "integer"},
                    "mobile": {"type": "boolean"},
                    "dark_mode": {"type": "boolean"},
                    "reduced_motion": {"type": "boolean"},
                    "accept": {"type": "boolean"},
                    "prompt_text": {"type": "string"},
                    "submit": {"type": "boolean"},
                    "delta_x": {"type": "integer"},
                    "delta_y": {"type": "integer"},
                    "ms": {"type": "integer"},
                    "url_not_contains": {"type": "string"},
                    "blocker_cleared": {"type": "boolean"},
                    "force": {"type": "boolean"},
                    "timeout_ms": {"type": "integer"},
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"action": {"type": "string"}},
                            "required": ["action"],
                            "additionalProperties": true
                        }
                    },
                    "observe": {
                        "anyOf": [
                            {"type": "boolean"},
                            {"type": "string", "enum": ["diff", "semantic", "hybrid"]}
                        ],
                        "default": false
                    }
                }
            }
        },
        {
            "name": "browser_eval",
            "description": "Run async JS in a tab or authenticated fetch_url.",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "tab_id": {"type": "string"},
                    "expression": {"type": "string"},
                    "fetch_url": {"type": "string"},
                    "method": {"type": "string", "default": "GET"},
                    "body": {"type": "string"}
                }
            }
        },
        {
            "name": "browser_inspect",
            "description": "Inspect page text, fast_fetch, youtube_transcript, workspace_export, WebMCP, console/network, cookies, perf, PDF, or downloads.",
            "annotations": ann(false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "tab_id": {"type": "string"},
                    "mode": {"type": "string", "enum": ["text", "fast_fetch", "console", "network", "cookies", "set_cookies", "sync_cookies", "perf", "pdf", "youtube_transcript", "workspace_export", "webmcp", "downloads", "wait_download"], "default": "text"},
                    "bypass_sw": {"type": "boolean", "default": false},
                    "url": {"type": "string"},
                    "urls": {"type": "array", "items": {"type": "string"}},
                    "domain": {"type": "string"},
                    "cookies": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                    "source_profile": {"type": "string", "enum": ["user", "agent"], "default": "user"},
                    "filter": {"type": "string"},
                    "limit": {"type": "integer"},
                    "clear": {"type": "boolean", "default": false},
                    "max_chars": {"type": "integer", "default": 24000},
                    "output_path": {"type": "string"},
                    "dir": {"type": "string"},
                    "filename_contains": {"type": "string"},
                    "timeout_ms": {"type": "integer"},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "desktop_observe",
            "description": "Inspect desktop windows/apps via accessibility driver (windows, apps, window, hybrid, desktop, zoom, screen, cursor, health).",
            "annotations": ann(true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["windows", "apps", "window", "hybrid", "desktop", "zoom", "screen", "cursor", "health"], "default": "windows"},
                    "app": {"type": "string"},
                    "pid": {"type": "integer"},
                    "window_id": {"type": "integer"},
                    "query": {"type": "string"},
                    "since": {"type": "string"},
                    "include_screenshot": {"type": "boolean"},
                    "include_accessibility_tree": {"type": "boolean"},
                    "max_elements": {"type": "integer"},
                    "max_image_dimension": {"type": "integer"},
                    "filter": {"type": "string", "description": "Filter windows/apps"},
                    "limit": {"type": "integer", "default": 50},
                    "x1": {"type": "number"}, "y1": {"type": "number"}, "x2": {"type": "number"}, "y2": {"type": "number"}
                }
            }
        },
        {
            "name": "desktop_act",
            "description": "Background desktop actions for native apps only (NEVER use on Chrome/browsers—use browser_* instead). Single or steps[]+observe; never steals focus. Supports expected_frame_id, resume, and select_tab.",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["click", "double_click", "right_click", "type_text", "press_key", "hotkey", "scroll", "drag", "parallel_drag", "mouse_down", "mouse_drag", "mouse_up", "move_cursor", "set_value", "select_tab", "invoke_menu", "launch_app", "kill_app", "set_window_frame", "bring_to_front", "verify_state", "wait_ms", "resume"]},
                    "pid": {"type": "integer"},
                    "window_id": {"type": "integer"},
                    "window_title": {"type": "string"},
                    "expected_title": {"type": "string"},
                    "expected_frame_id": {"type": "string", "description": "frame_id from desktop_observe"},
                    "tab": {"type": "string"},
                    "index": {"type": "integer"},
                    "ms": {"type": "integer"},
                    "element_token": {"type": "string"},
                    "x": {"type": "number"},
                    "y": {"type": "number"},
                    "from_x": {"type": "number"},
                    "from_y": {"type": "number"},
                    "to_x": {"type": "number"},
                    "to_y": {"type": "number"},
                    "width": {"type": "number"},
                    "height": {"type": "number"},
                    "delta": {"type": "integer"},
                    "text": {"type": "string"},
                    "key": {"type": "string"},
                    "keys": {"type": "array", "items": {"type": "string"}},
                    "value": {"type": "string"},
                    "direction": {"type": "string"},
                    "name": {"type": "string"},
                    "path": {"type": "array", "items": {"type": "string"}},
                    "steps": {"type": "array", "items": {"type": "object", "required": ["action"], "additionalProperties": true}},
                    "observe": {"type": "object", "additionalProperties": true},
                    "delivery_mode": {"type": "string", "enum": ["background", "foreground"]},
                    "allow_browser_desktop": {"type": "boolean", "default": false, "description": "Escape hatch to allow OS-level interaction with browser windows (e.g. native file picker)"},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "desktop_clipboard",
            "description": "Read or write clipboard (text, image_path, file_path).",
            "annotations": ann(false, false, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["read", "write"], "default": "read"},
                    "text": {"type": "string"},
                    "image_path": {"type": "string"},
                    "file_path": {"type": "string"},
                    "include_text": {"type": "boolean", "default": true}
                }
            }
        },
        {
            "name": "desktop_advanced",
            "description": "Driver ops: run_script, parse_visual_regions, recording, config, permissions, browser_prepare, takeover_status, resume_takeover, trigger_takeover_stop.",
            "annotations": ann(false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "op": {"type": "string"},
                    "params": {"type": "object", "additionalProperties": true},
                    "confirm_destructive": {"type": "boolean", "default": false}
                },
                "required": ["op"]
            }
        },
        {
            "name": "batch",
            "description": "Run sequential/parallel calls with ${{steps.<id>.<field>}} chaining and retries (0..3).",
            "annotations": ann(false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "calls": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                                "tool": {"type": "string"},
                                "args": {"type": "object", "additionalProperties": true},
                                "retries": {"type": "integer", "minimum": 0, "maximum": 3, "default": 0},
                                "retry_delay_ms": {"type": "integer", "minimum": 50, "maximum": 3000, "default": 250}
                            },
                            "required": ["tool"]
                        }
                    },
                    "parallel": {"type": "boolean", "default": false},
                    "continue_on_error": {"type": "boolean", "default": false},
                    "return_mode": {"type": "string", "enum": ["all", "last", "errors_only"], "default": "all"}
                },
                "required": ["calls"]
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_surface_stays_strictly_21_with_tab_claim_and_inspect_fast_paths() {
        let defs = tool_definitions();
        let arr = defs.as_array().expect("tool definitions array");
        assert_eq!(arr.len(), 21, "MCP tool surface must remain strictly 21");

        let tabs = arr
            .iter()
            .find(|t| t["name"] == "browser_tabs")
            .expect("browser_tabs");
        let tabs_props = &tabs["inputSchema"]["properties"];
        assert!(tabs_props.get("expected_url").is_some());
        assert!(tabs_props.get("expected_title").is_some());
        assert!(tabs_props.get("filter").is_some());
        assert!(tabs_props.get("query").is_some());
        assert!(tabs_props.get("limit").is_some());

        let obs = arr
            .iter()
            .find(|t| t["name"] == "desktop_observe")
            .expect("desktop_observe");
        let obs_filter_desc = obs["inputSchema"]["properties"]["filter"]["description"]
            .as_str()
            .expect("desktop_observe filter description");
        assert!(obs_filter_desc.contains("windows"));
        assert!(obs_filter_desc.contains("apps"));

        let shell = arr
            .iter()
            .find(|t| t["name"] == "shell_exec")
            .expect("shell_exec");
        let shell_desc = shell["description"].as_str().expect("shell_exec desc");
        if cfg!(windows) {
            assert!(shell_desc.contains("PowerShell"));
            assert!(!shell_desc.contains("/bin/bash"));
            assert!(!shell_desc.contains("sudo=true"));
        } else {
            assert!(shell_desc.contains("/bin/bash"));
        }
        let tab_actions = tabs_props["action"]["enum"]
            .as_array()
            .expect("action enum");
        assert!(tab_actions.iter().any(|v| v == "select"));
        assert!(tab_actions.iter().any(|v| v == "claim"));

        let inspect = arr
            .iter()
            .find(|t| t["name"] == "browser_inspect")
            .expect("browser_inspect");
        let inspect_props = &inspect["inputSchema"]["properties"];
        assert!(inspect_props.get("bypass_sw").is_some());
        let modes = inspect_props["mode"]["enum"].as_array().expect("mode enum");
        for m in ["youtube_transcript", "workspace_export", "webmcp"] {
            assert!(modes.iter().any(|v| v == m), "missing inspect mode {m}");
        }
    }

    #[test]
    fn tool_definitions_match_policy_all_tools_with_valid_schemas_and_token_budget() {
        use std::collections::BTreeSet;

        let defs = tool_definitions();
        let arr = defs.as_array().expect("tool definitions array");

        let def_names: BTreeSet<&str> = arr
            .iter()
            .map(|t| t["name"].as_str().expect("tool name string"))
            .collect();
        let policy_names: BTreeSet<&str> = crate::policy::ALL_TOOLS.iter().copied().collect();
        assert_eq!(
            def_names, policy_names,
            "tool_definitions() and policy::ALL_TOOLS must stay in exact 1:1 parity"
        );

        fn check_schema_properties(tool: &str, path: &str, schema: &Value) {
            if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                for (prop_name, prop_schema) in props {
                    let has_type = prop_schema.get("type").is_some()
                        || prop_schema.get("anyOf").is_some()
                        || prop_schema.get("oneOf").is_some();
                    assert!(
                        has_type,
                        "tool '{tool}' property '{path}.{prop_name}' must declare explicit 'type' or 'anyOf' (CONSTRAINTS.md #9)"
                    );
                    check_schema_properties(tool, &format!("{path}.{prop_name}"), prop_schema);
                }
            }
            if let Some(items) = schema.get("items") {
                check_schema_properties(tool, &format!("{path}[]"), items);
            }
        }

        for t in arr {
            let name = t["name"].as_str().expect("tool name");
            let schema = &t["inputSchema"];
            assert_eq!(
                schema["type"].as_str(),
                Some("object"),
                "tool '{name}' inputSchema must be an object"
            );
            check_schema_properties(name, "inputSchema", schema);
        }

        let serialized = serde_json::to_string(&defs).expect("serialize tool definitions");
        let est_tokens = serialized.len() / 4;
        assert!(
            est_tokens < 5000,
            "MCP tool schema budget exceeded: {est_tokens} est. tokens (>= 5000)"
        );
    }
}
