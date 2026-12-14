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
const SHELL_EXEC_DESC: &str = "Run a PowerShell command with optional cwd, env, timeout_ms. Protected Infrastructure Guard blocks accidental stops/wipes unless confirm_destructive=true.";
#[cfg(not(windows))]
const SHELL_EXEC_DESC: &str = "Run a /bin/bash command with optional sudo=true, cwd, env, timeout_ms. Protected Infrastructure Guard blocks accidental stops/wipes unless confirm_destructive=true.";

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
            "description": "READ FIRST: briefing on this host machine, available tool groups, and shared-infrastructure guardrails.",
            "annotations": ann(true, false, true, false),
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "system_info",
            "description": "Live hardware/OS/infra snapshot: CPU, RAM, disks, listening ports, systemd services, Docker containers, Tailscale IP.",
            "annotations": ann(true, false, true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sections": {"type": "array", "items": {"type": "string"}, "description": "Optional filter: hardware, disks, ports, services, docker, tailscale, mcp"}
                }
            }
        },
        {
            "name": "shell_exec",
            "description": "Run a /bin/bash command with optional sudo=true, cwd, env, timeout_ms. Protected Infrastructure Guard blocks accidental stops/wipes unless confirm_destructive=true.",
            "annotations": ann(false, true, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "sudo": {"type": "boolean", "description": "Run as root via non-interactive sudo (audited)"},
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
            "description": "Start a persistent interactive PTY terminal session (bash, python3, psql, ssh, TUI, long-running servers) that survives across calls.",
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
            "description": "Send input to and/or read ANSI-cleaned output from a persistent PTY session.",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "input": {"type": "string"},
                    "send_enter": {"type": "boolean", "default": false},
                    "read_mode": {"type": "string", "enum": ["new", "tail", "all"], "default": "new"},
                    "wait_ms": {"type": "integer"},
                    "wait_for": {"type": "string", "description": "Regex to return immediately when output matches"},
                    "wait_idle_ms": {"type": "integer", "description": "Return early once output is idle for this many ms"},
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
            "description": "List active PTY sessions, inspect top OS processes, or terminate a PTY session / PID (guarded against protected infra).",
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
            "description": "Read text files (offset/limit, negative offset=tail), PDFs, DOCX, XLSX, images (as native MCP image blocks), batch multiple paths, or fetch a URL.",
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
                    "mode": {"type": "string", "enum": ["full", "outline"], "default": "full", "description": "Use 'outline' for code symbols & line numbers"}
                }
            }
        },
        {
            "name": "fs_write",
            "description": "Write (atomic), append, mkdir, move/rename, delete, or render HTML/text to PDF (write_pdf) with symlink-aware Protected Path Guard.",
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
            "description": "Atomic surgical search/replace (single or multi-file edits array) returning unified diff + rollback_id, or undo via rollback_id.",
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
            "description": "Native ripgrep-speed file-name or content search with gitignore awareness, regex/literal mode, and glob filter.",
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
            "description": "Fast directory tree listing or single-file metadata (size, kind, mode).",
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
            "description": "Manage browser tabs (extension-first, CDP fallback). Supports fail-closed expected_url/expected_title on focus/select/claim. When done: action='release' disconnects & clears indicator/group (leaves tab open), action='close' closes with no trace, action='finish' uses user default; all=true targets all agent tabs.",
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
            "description": "Semantic ARIA+DOM snapshot (Shadow DOM, iframes, [N]/[f<id>:<N>] refs), since='latest' diff, and hybrid SoM mode.",
            "annotations": ann(true, false, true, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "mode": {"type": "string", "enum": ["semantic", "hybrid", "visual"], "default": "semantic"},
                    "tab_id": {"type": "string"},
                    "query": {"type": "string"},
                    "since": {"type": "string", "description": "Pass 'latest' for +/- diff"},
                    "max_elements": {"type": "integer", "default": 150},
                    "viewport_only": {"type": "boolean", "default": false},
                    "include_screenshot": {"type": "boolean", "default": false},
                    "quality": {"type": "integer", "default": 55},
                    "screenshot_format": {"type": "string", "enum": ["jpeg", "webp"], "default": "jpeg"}
                }
            }
        },
        {
            "name": "browser_act",
            "description": "Interact with a browser tab (click, fill, type, press_key, select, upload, dialog, hover, scroll, navigate, wait_for, emulate, block_urls, ask_user). Prefer steps[] with observe to batch actions in 1 call.",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "tab_id": {"type": "string"},
                    "action": {"type": "string", "enum": ["click", "double_click", "right_click", "drag", "fill", "type", "press_key", "select", "upload", "dialog", "hover", "scroll", "navigate", "wait_ms", "wait_for", "emulate", "block_urls", "ask_user"]},
                    "message": {"type": "string", "description": "Prompt shown to the human in /ui and desktop notification when action='ask_user' (e.g. 2FA code, CAPTCHA, or approval)"},
                    "ref": {"type": "integer"},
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
                    "url_not_contains": {"type": "string", "description": "wait_for: URL no longer contains substring"},
                    "blocker_cleared": {"type": "boolean", "description": "wait_for: resolve when blockers clear"},
                    "force": {"type": "boolean", "description": "Bypass click occlusion guard"},
                    "timeout_ms": {"type": "integer", "description": "Timeout ms for wait_for (5000) or selector auto-wait (1500)"},
                    "steps": {
                        "type": "array",
                        "description": "Batch sequential actions in one call",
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
                        "default": false,
                        "description": "Post-action observe: false, true|'diff', 'semantic', or 'hybrid'"
                    }
                }
            }
        },
        {
            "name": "browser_eval",
            "description": "Evaluate async JavaScript in a tab or run an authenticated fetch_url using the tab's live cookies/session.",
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
                    "body": {"type": "string", "description": "Optional request body string (e.g. JSON string)"}
                }
            }
        },
        {
            "name": "browser_inspect",
            "description": "Extract clean page text, fast_fetch URLs, youtube_transcript, Google workspace_export, WebMCP tools, live console/network events, cookies, perf, or PDF (optional bypass_sw).",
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
                    "urls": {"type": "array", "items": {"type": "string"}, "description": "Up to 8 URLs to fetch concurrently in fast_fetch mode"},
                    "domain": {"type": "string", "description": "Optional cookie domain filter"},
                    "cookies": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                    "source_profile": {"type": "string", "enum": ["user", "agent"], "default": "user"},
                    "filter": {"type": "string"},
                    "limit": {"type": "integer"},
                    "clear": {"type": "boolean", "default": false},
                    "max_chars": {"type": "integer", "default": 24000},
                    "output_path": {"type": "string"},
                    "dir": {"type": "string", "description": "Downloads dir override"},
                    "filename_contains": {"type": "string", "description": "Download name filter"},
                    "timeout_ms": {"type": "integer", "description": "Wait timeout ms (max 30000)"},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "desktop_observe",
            "description": "Inspect desktop apps/windows via background accessibility driver (windows, apps, window, hybrid, desktop, zoom, screen, cursor, health).",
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
                    "filter": {"type": "string", "description": "Substring filter for mode='windows' or 'apps'"},
                    "limit": {"type": "integer", "default": 50},
                    "x1": {"type": "number"}, "y1": {"type": "number"}, "x2": {"type": "number"}, "y2": {"type": "number"}
                }
            }
        },
        {
            "name": "desktop_act",
            "description": "Background desktop actions (single or steps[] with observe; never steals focus). Use select_tab for WinForms/WPF tabs.",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["click", "double_click", "right_click", "type_text", "press_key", "hotkey", "scroll", "drag", "parallel_drag", "mouse_down", "mouse_drag", "mouse_up", "move_cursor", "set_value", "select_tab", "invoke_menu", "launch_app", "kill_app", "set_window_frame", "bring_to_front", "verify_state", "wait_ms"]},
                    "pid": {"type": "integer"},
                    "window_id": {"type": "integer"},
                    "window_title": {"type": "string"},
                    "expected_title": {"type": "string", "description": "Fail closed if target window title mismatches"},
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
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "desktop_clipboard",
            "description": "Read or write the system clipboard (plain text, image_path, or file_path).",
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
            "description": "Direct access to all remaining GUI/driver ops (zero capability loss): run_script, parse_visual_regions, recording, session/cursor config, permissions, and existing-profile browser_prepare/get_browser_state.",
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
            "description": "Run a sequence or parallel fan-out of tools in 1 call with ${{steps.<id>.<field>}} interpolation and retries (0..3).",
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
}
