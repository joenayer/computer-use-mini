use crate::browser::BrowserEngine;
use crate::desktop::CuaClient;
use crate::fs_ops::{self, RollbackStore};
use crate::metrics::Metrics;
use crate::policy::{self, PermissionSet, PolicyStore, ToolLevel};
use crate::shell::{self, PtyManager};
use crate::sysinfo_mod::{self, SysMonitor};
use futures_util::future::join_all;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Instant;

const MAX_BATCH_CALLS: usize = 32;
const MAX_INTERPOLATED_BYTES: usize = 256 * 1024;
const MAX_INTERPOLATE_DEPTH: usize = 32;

#[derive(Clone)]
pub struct AppState {
    pub pty: PtyManager,
    pub rollbacks: RollbackStore,
    pub browser: BrowserEngine,
    pub ext_bridge: crate::ext_bridge::ExtensionBridge,
    pub desktop: CuaClient,
    pub sysmon: SysMonitor,
    pub metrics: Metrics,
    pub policy: PolicyStore,
    pub secret_path: String,
    pub oauth_upstream: Option<String>,
    pub http_client: reqwest::Client,
}

fn ann(read_only: bool, destructive: bool, idempotent: bool, open_world: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world
    })
}

pub fn tool_definitions() -> Value {
    static DEFS: OnceLock<Value> = OnceLock::new();
    DEFS.get_or_init(build_tool_definitions).clone()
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
            "description": "List, open, navigate, focus, or close browser tabs (extension-first with native CDP fallback). Supports transport='auto'|'extension'|'cdp', profile='auto'|'user'|'agent', agent_id, and isolated_window (per-agent dedicated window).",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transport": {"type": "string", "enum": ["auto", "extension", "cdp"], "default": "auto"},
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "action": {"type": "string", "enum": ["list", "open", "navigate", "focus", "close"], "default": "list"},
                    "tab_id": {"type": "string"},
                    "url": {"type": "string"},
                    "agent_id": {"type": "string"},
                    "isolated_window": {"type": "boolean", "default": false},
                    "wait_for_load": {"type": "boolean", "default": true},
                    "wait_ms": {"type": "integer", "default": 2500}
                }
            }
        },
        {
            "name": "browser_snapshot",
            "description": "Semantic ARIA+DOM snapshot (Shadow DOM & same-origin iframes) with [N] refs, since='latest' diff, and Set-of-Mark hybrid mode. Supports mode='semantic'|'hybrid'|'visual', transport='auto'|'extension'|'cdp', and JPEG quality (default 55).",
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
                    "screenshot_quality": {"type": "integer", "default": 65},
                    "screenshot_format": {"type": "string", "enum": ["jpeg", "webp"], "default": "jpeg"}
                }
            }
        },
        {
            "name": "browser_act",
            "description": "Interact with a browser tab (click, double_click, right_click, drag, fill, type, press_key, select, upload, dialog, hover, scroll, navigate, wait_ms, wait_for, emulate, block_urls). Prefer passing a 'steps' array to batch multiple navigate/fill/select/click/wait actions in 1 call (with optional observe=true|'diff'|'semantic'|'hybrid') to minimize agent turns.",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "tab_id": {"type": "string"},
                    "action": {"type": "string", "enum": ["click", "double_click", "right_click", "drag", "fill", "type", "press_key", "select", "upload", "dialog", "hover", "scroll", "navigate", "wait_ms", "wait_for", "emulate", "block_urls"]},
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
                    "timeout_ms": {"type": "integer", "description": "Timeout in ms for wait_for (default 5000) or CSS selector auto-wait (default 1500, max 10000)"},
                    "steps": {
                        "type": "array",
                        "description": "Batch multiple sequential actions (e.g. fill, select, click, wait_for) in a single call to minimize round-trips",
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
                        "description": "Post-action observation: false (none), true or 'diff' (semantic +/- diff), 'semantic' (full semantic map), or 'hybrid' (Set-of-Mark screenshot + semantic map)"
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
            "description": "Extract clean page text, fast_fetch a URL without launching a browser, inspect live console/network events, read cookies, or print tab to PDF.",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "tab_id": {"type": "string"},
                    "mode": {"type": "string", "enum": ["text", "fast_fetch", "console", "network", "cookies", "set_cookies", "sync_cookies", "perf", "pdf"], "default": "text"},
                    "url": {"type": "string"},
                    "urls": {"type": "array", "items": {"type": "string"}, "description": "Up to 8 URLs to fetch concurrently in fast_fetch mode"},
                    "domain": {"type": "string", "description": "Optional cookie domain filter"},
                    "cookies": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                    "source_profile": {"type": "string", "enum": ["user", "agent"], "default": "user"},
                    "filter": {"type": "string"},
                    "clear": {"type": "boolean", "default": false},
                    "max_chars": {"type": "integer", "default": 24000},
                    "output_path": {"type": "string"},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "desktop_observe",
            "description": "Inspect KDE desktop via dedicated background X11/AT-SPI2 driver: windows, apps, window tree, hybrid (semantic AT-SPI2 map + lightweight 1024px screenshot in 1 call), full desktop, zoom crop, screen size, cursor, or health.",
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
                    "filter": {"type": "string", "description": "Substring filter for mode='apps'"},
                    "limit": {"type": "integer", "default": 50},
                    "x1": {"type": "number"}, "y1": {"type": "number"}, "x2": {"type": "number"}, "y2": {"type": "number"}
                }
            }
        },
        {
            "name": "desktop_act",
            "description": "Act on KDE desktop apps using dedicated background virtual keyboard & mouse (never steals focus): single action or multi-step 'steps' batch with observe.",
            "annotations": ann(false, true, false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["click", "double_click", "right_click", "type_text", "press_key", "hotkey", "scroll", "drag", "parallel_drag", "mouse_down", "mouse_drag", "mouse_up", "move_cursor", "set_value", "invoke_menu", "launch_app", "kill_app", "set_window_frame", "bring_to_front", "verify_state"]},
                    "pid": {"type": "integer"},
                    "window_id": {"type": "integer"},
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
                    "steps": {"type": "array", "items": {"type": "object", "additionalProperties": true}},
                    "observe": {"type": "object", "additionalProperties": true},
                    "delivery_mode": {"type": "string", "enum": ["background", "foreground"]},
                    "confirm_destructive": {"type": "boolean", "default": false}
                }
            }
        },
        {
            "name": "desktop_clipboard",
            "description": "Read or write the KDE system clipboard (plain text, image_path, or file_path).",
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
                    "params": {"type": "object", "additionalProperties": true}
                },
                "required": ["op"]
            }
        },
        {
            "name": "batch",
            "description": "Execute a mixed sequence (or parallel fan-out) of any tools in ONE round-trip. Supports step 'id', '${{steps.<id>.<field>}}' template interpolation, per-step 'retries' (0..3), parallel=true, and return_mode='all'|'last'|'errors_only'.",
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

fn lookup_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    let mut cur = val;
    for part in path.split('.') {
        if part.is_empty() {
            return None;
        }
        if cur.is_array() {
            let idx = part.parse::<usize>().ok()?;
            cur = cur.get(idx)?;
        } else {
            cur = cur.get(part)?;
        }
    }
    Some(cur)
}

fn push_capped_utf8(out: &mut String, piece: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    if piece.len() <= remaining {
        out.push_str(piece);
    } else {
        let mut end = remaining;
        while end > 0 && !piece.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&piece[..end]);
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn interpolate_value(v: &Value, ctx: &HashMap<String, Value>) -> Value {
    interpolate_value_depth(v, ctx, 0)
}

fn interpolate_value_depth(v: &Value, ctx: &HashMap<String, Value>, depth: usize) -> Value {
    if depth >= MAX_INTERPOLATE_DEPTH {
        return v.clone();
    }

    static RE: OnceLock<Regex> = OnceLock::new();
    static EXACT_RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\$\{\{steps\.([a-zA-Z0-9_-]+)\.([^}]+)\}\}").unwrap());
    let exact_re = EXACT_RE
        .get_or_init(|| Regex::new(r"^\$\{\{steps\.([a-zA-Z0-9_-]+)\.([^}]+)\}\}$").unwrap());

    match v {
        Value::String(s) => {
            if !s.contains("${{steps.") {
                return Value::String(s.clone());
            }
            if let Some(caps) = exact_re.captures(s) {
                if let Some(step_val) = ctx.get(&caps[1]) {
                    if let Some(found) = lookup_dot_path(step_val, &caps[2]) {
                        return match found {
                            Value::String(st) if st.len() > MAX_INTERPOLATED_BYTES => {
                                Value::String(truncate_utf8(st, MAX_INTERPOLATED_BYTES))
                            }
                            other => other.clone(),
                        };
                    }
                }
            }
            let mut out = String::with_capacity(s.len().min(MAX_INTERPOLATED_BYTES));
            let mut last_end = 0;
            for caps in re.captures_iter(s) {
                let m = caps.get(0).unwrap();
                push_capped_utf8(&mut out, &s[last_end..m.start()], MAX_INTERPOLATED_BYTES);
                if out.len() >= MAX_INTERPOLATED_BYTES {
                    last_end = s.len();
                    break;
                }
                let step_id = &caps[1];
                let field_path = &caps[2];
                let replacement = ctx
                    .get(step_id)
                    .and_then(|step_val| lookup_dot_path(step_val, field_path))
                    .map(|found| match found {
                        Value::String(st) => st.clone(),
                        other => other.to_string(),
                    });
                match replacement {
                    Some(rep) => push_capped_utf8(&mut out, &rep, MAX_INTERPOLATED_BYTES),
                    None => push_capped_utf8(&mut out, m.as_str(), MAX_INTERPOLATED_BYTES),
                }
                last_end = m.end();
                if out.len() >= MAX_INTERPOLATED_BYTES {
                    last_end = s.len();
                    break;
                }
            }
            if last_end < s.len() && out.len() < MAX_INTERPOLATED_BYTES {
                push_capped_utf8(&mut out, &s[last_end..], MAX_INTERPOLATED_BYTES);
            }
            Value::String(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|x| interpolate_value_depth(x, ctx, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                out.insert(k.clone(), interpolate_value_depth(val, ctx, depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn result_is_blocked(v: &Value) -> bool {
    v.get("blocked").and_then(|b| b.as_bool()) == Some(true)
        || v.get("policy_denied").and_then(|b| b.as_bool()) == Some(true)
}

fn result_is_error(v: &Value) -> bool {
    result_is_blocked(v) || v.get("isError").and_then(|b| b.as_bool()) == Some(true)
}

fn batch_should_set_is_error(had_error: bool, had_blocked: bool, continue_on_error: bool) -> bool {
    had_blocked || (had_error && !continue_on_error)
}

fn is_valid_jsonrpc_id(v: &Value) -> bool {
    v.is_string() || v.is_number() || v.is_null()
}

fn inject_browser_agent_identity(
    policy: &PolicyStore,
    agent_id: Option<&str>,
    effective_args: &mut Value,
) {
    if let Some(obj) = effective_args.as_object_mut() {
        if let Some(aid) = agent_id {
            obj.insert("agent_id".to_string(), Value::String(aid.to_string()));
        }
        let effective_aid = obj.get("agent_id").and_then(|v| v.as_str()).or(agent_id);
        obj.insert("_visual".to_string(), policy.visual_identity(effective_aid));
    }
}

use crate::mcp_activity::summarize_tool_call;

async fn dispatch_single(
    state: &AppState,
    perms: &PermissionSet,
    agent_id: Option<&str>,
    name: &str,
    args: &Value,
) -> anyhow::Result<Value> {
    let t0 = Instant::now();
    let mut effective_args = args.clone();
    if let Err(reason) = policy::enforce_tool_policy(perms, name, &mut effective_args) {
        let elapsed_us = t0.elapsed().as_micros() as u64;
        state.metrics.record_call(name, false, true, elapsed_us);
        state.metrics.record_activity(
            agent_id,
            name,
            false,
            elapsed_us / 1000,
            &summarize_tool_call(name, args, true, Some(&reason)),
        );
        return Ok(json!({
            "blocked": true,
            "policy_denied": true,
            "tool": name,
            "reason": reason
        }));
    }
    if name.starts_with("browser_") {
        inject_browser_agent_identity(&state.policy, agent_id, &mut effective_args);
    }
    let args = &effective_args;
    let res = match name {
        "about_this_machine" => Ok(Value::String(sysinfo_mod::about_text())),
        "system_info" => {
            let sections = args.get("sections").and_then(|v| v.as_array()).map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<String>>()
            });
            let want_mcp = match &sections {
                None => true,
                Some(list) if list.is_empty() => true,
                Some(list) => list.iter().any(|s| s.eq_ignore_ascii_case("mcp")),
            };
            let mut val = sysinfo_mod::get_system_info(&state.sysmon, sections).await;
            if want_mcp {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "mcp".into(),
                        state.metrics.snapshot(
                            state.pty.active_count(),
                            state.browser.active_session_count().await,
                        ),
                    );
                }
            }
            Ok(val)
        }
        "shell_exec" => shell::shell_exec(args).await,
        "pty_start" => state.pty.start(args).await,
        "pty_io" => state.pty.io(args).await,
        "pty_manage" => state.pty.manage(args).await,
        "fs_read" => fs_ops::fs_read(args, &state.http_client).await,
        "fs_write" => fs_ops::fs_write(args, &state.browser).await,
        "fs_edit" => fs_ops::fs_edit(args, &state.rollbacks).await,
        "fs_search" => fs_ops::fs_search(args).await,
        "fs_list" => fs_ops::fs_list(args).await,
        "browser_tabs" => state.browser.tabs(args).await,
        "browser_snapshot" => state.browser.snapshot(args).await,
        "browser_act" => state.browser.act(args).await,
        "browser_eval" => state.browser.eval(args).await,
        "browser_inspect" => state.browser.inspect(args).await,
        "desktop_observe" => state.desktop.observe(args).await,
        "desktop_act" => state.desktop.act(args).await,
        "desktop_clipboard" => state.desktop.clipboard(args).await,
        "desktop_advanced" => state.desktop.advanced(args).await,
        _ => Err(anyhow::anyhow!("unknown tool '{name}'")),
    };
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let blocked = res
        .as_ref()
        .ok()
        .and_then(|v| v.get("blocked").and_then(|b| b.as_bool()))
        .unwrap_or(false);
    let ok = res.is_ok() && !blocked;
    let reason_or_err = match &res {
        Ok(v) if blocked => v
            .get("reason")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
        Err(e) => Some(e.to_string()),
        _ => None,
    };
    state
        .metrics
        .record_call(name, res.is_ok(), blocked, elapsed_us);
    state.metrics.record_activity(
        agent_id,
        name,
        ok,
        elapsed_us / 1000,
        &summarize_tool_call(name, args, blocked, reason_or_err.as_deref()),
    );
    res
}

fn hoist_batch_images(results: &mut [Value]) -> Vec<Value> {
    let mut hoisted = Vec::new();
    for item in results.iter_mut() {
        let Some(res) = item.get_mut("result") else {
            continue;
        };
        let Some(content) = res.get_mut("content").and_then(|c| c.as_array_mut()) else {
            continue;
        };
        let mut kept = Vec::with_capacity(content.len());
        for block in content.drain(..) {
            if block.get("type").and_then(|t| t.as_str()) == Some("image") {
                hoisted.push(block);
            } else {
                kept.push(block);
            }
        }
        *content = kept;
    }
    hoisted
}

async fn dispatch_with_retries(
    state: &AppState,
    perms: &PermissionSet,
    agent_id: Option<&str>,
    tool: &str,
    args: &Value,
    retries: u64,
    retry_delay_ms: u64,
) -> (anyhow::Result<Value>, u64) {
    let max_attempts = retries.min(3) + 1;
    let delay = std::time::Duration::from_millis(retry_delay_ms.clamp(50, 3_000));
    let mut attempt = 0u64;
    loop {
        attempt += 1;
        let res = dispatch_single(state, perms, agent_id, tool, args).await;
        let should_retry = match &res {
            Ok(v) => result_is_error(v) && !result_is_blocked(v),
            Err(_) => true,
        };
        if !should_retry || attempt >= max_attempts {
            return (res, attempt);
        }
        tokio::time::sleep(delay).await;
    }
}

async fn handle_batch(
    state: &AppState,
    perms: &PermissionSet,
    agent_id: Option<&str>,
    args: &Value,
) -> (Value, Vec<Value>, bool, bool) {
    let Some(calls) = args.get("calls").and_then(|v| v.as_array()).cloned() else {
        return (
            json!({
                "batch_results": [],
                "had_error": true,
                "had_blocked": false,
                "error": "missing or invalid 'calls' array"
            }),
            Vec::new(),
            true,
            false,
        );
    };
    if calls.len() > MAX_BATCH_CALLS {
        return (
            json!({
                "batch_results": [],
                "had_error": true,
                "had_blocked": false,
                "error": format!(
                    "batch exceeds maximum of {MAX_BATCH_CALLS} calls (got {})",
                    calls.len()
                )
            }),
            Vec::new(),
            true,
            false,
        );
    }
    let parallel = args
        .get("parallel")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let cont = args
        .get("continue_on_error")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let return_mode = args
        .get("return_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("all");

    let mut had_error = false;
    let mut had_blocked = false;
    let results: Vec<Value> = if parallel {
        let futs = calls.iter().enumerate().map(|(i, c)| async move {
            let t = c.get("tool").and_then(|v| v.as_str()).unwrap_or("");
            let a = c.get("args").cloned().unwrap_or_else(|| json!({}));
            let step_id = c.get("id").and_then(|v| v.as_str());
            if t == "batch" {
                return (
                    json!({"index": i, "id": step_id, "tool": t, "ok": false, "error": "nested batch not allowed"}),
                    true,
                    false,
                );
            }
            let retries = c.get("retries").and_then(|v| v.as_u64()).unwrap_or(0);
            let retry_delay_ms = c
                .get("retry_delay_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(250);
            match dispatch_with_retries(state, perms, agent_id, t, &a, retries, retry_delay_ms)
                .await
            {
                (Ok(v), attempts) => {
                    let is_blocked = result_is_blocked(&v);
                    let is_err = result_is_error(&v);
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": !is_err, "result": v});
                    if attempts > 1 {
                        entry["attempts"] = json!(attempts);
                    }
                    (entry, is_err, is_blocked)
                }
                (Err(e), attempts) => {
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": false, "error": e.to_string()});
                    if attempts > 1 {
                        entry["attempts"] = json!(attempts);
                    }
                    (entry, true, false)
                }
            }
        });
        let joined = join_all(futs).await;
        let mut out = Vec::with_capacity(joined.len());
        for (val, err, blocked) in joined {
            if err {
                had_error = true;
            }
            if blocked {
                had_blocked = true;
            }
            out.push(val);
        }
        out
    } else {
        let mut out = Vec::new();
        let mut ctx: HashMap<String, Value> = HashMap::new();
        for (i, c) in calls.iter().enumerate() {
            let t = c.get("tool").and_then(|v| v.as_str()).unwrap_or("");
            let raw_args = c.get("args").cloned().unwrap_or_else(|| json!({}));
            let a = interpolate_value(&raw_args, &ctx);
            let step_id = c.get("id").and_then(|v| v.as_str()).map(|s| s.to_string());

            if t == "batch" {
                had_error = true;
                out.push(json!({"index": i, "id": step_id, "tool": t, "ok": false, "error": "nested batch not allowed"}));
                if !cont {
                    break;
                }
                continue;
            }
            let retries = c.get("retries").and_then(|v| v.as_u64()).unwrap_or(0);
            let retry_delay_ms = c
                .get("retry_delay_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(250);
            match dispatch_with_retries(state, perms, agent_id, t, &a, retries, retry_delay_ms)
                .await
            {
                (Ok(v), attempts) => {
                    let is_blocked = result_is_blocked(&v);
                    let is_err = result_is_error(&v);
                    if is_err {
                        had_error = true;
                    }
                    if is_blocked {
                        had_blocked = true;
                    }
                    let ctx_val = v
                        .get("content")
                        .and_then(|c| c.as_array())
                        .and_then(|arr| arr.first())
                        .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
                        .and_then(|b| b.get("text").and_then(|t| t.as_str()))
                        .and_then(|txt| serde_json::from_str::<Value>(txt).ok())
                        .filter(|parsed| parsed.is_object())
                        .unwrap_or_else(|| v.clone());
                    ctx.entry(i.to_string()).or_insert_with(|| ctx_val.clone());
                    if let Some(ref sid) = step_id {
                        ctx.insert(sid.clone(), ctx_val);
                    }
                    let mut entry =
                        json!({"index": i, "id": step_id, "tool": t, "ok": !is_err, "result": v});
                    if attempts > 1 {
                        entry["attempts"] = json!(attempts);
                    }
                    out.push(entry);
                    if is_err && !cont {
                        break;
                    }
                }
                (Err(e), attempts) => {
                    had_error = true;
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": false, "error": e.to_string()});
                    if attempts > 1 {
                        entry["attempts"] = json!(attempts);
                    }
                    out.push(entry);
                    if !cont {
                        break;
                    }
                }
            }
        }
        out
    };

    let mut filtered = match return_mode {
        "last" => results.last().cloned().map(|x| vec![x]).unwrap_or_default(),
        "errors_only" => results
            .into_iter()
            .filter(|r| r.get("ok").and_then(|v| v.as_bool()) == Some(false))
            .collect(),
        _ => results,
    };

    let hoisted_images = hoist_batch_images(&mut filtered);
    let is_err = batch_should_set_is_error(had_error, had_blocked, cont);

    (
        json!({"batch_results": filtered, "had_error": had_error, "had_blocked": had_blocked}),
        hoisted_images,
        is_err,
        had_blocked,
    )
}

enum RpcEnvelope<'a> {
    Notification,
    Error(Value),
    Request {
        id: Value,
        method: &'a str,
        params: Value,
    },
}

fn parse_rpc_envelope(req: &Value) -> RpcEnvelope<'_> {
    if !req.is_object() {
        return RpcEnvelope::Error(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}
        }));
    }

    let raw_id = req.get("id");
    if let Some(id_val) = raw_id {
        if !is_valid_jsonrpc_id(id_val) {
            return RpcEnvelope::Error(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {"code": -32600, "message": "Invalid Request: 'id' must be string, number, or null"}
            }));
        }
    }
    let id_for_err = raw_id.cloned().unwrap_or(Value::Null);

    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return RpcEnvelope::Error(json!({
            "jsonrpc": "2.0",
            "id": id_for_err,
            "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"}
        }));
    }

    let Some(method) = req.get("method").and_then(|v| v.as_str()) else {
        return RpcEnvelope::Error(json!({
            "jsonrpc": "2.0",
            "id": id_for_err,
            "error": {"code": -32600, "message": "Invalid Request: missing 'method'"}
        }));
    };

    if let Some(p) = req.get("params") {
        if !p.is_object() && !p.is_array() && !p.is_null() {
            return RpcEnvelope::Error(json!({
                "jsonrpc": "2.0",
                "id": id_for_err,
                "error": {"code": -32600, "message": "Invalid Request: 'params' must be structured"}
            }));
        }
    }

    // JSON-RPC 2.0 §4.1: any valid request object without an `id` is a notification.
    let Some(id) = raw_id.cloned() else {
        return RpcEnvelope::Notification;
    };

    let params = match req.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(p) if p.is_object() => p.clone(),
        Some(_) => {
            return RpcEnvelope::Error(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"}
            }));
        }
    };

    RpcEnvelope::Request { id, method, params }
}

pub async fn handle_rpc_for_agent(
    state: &AppState,
    perms: &PermissionSet,
    agent_id: Option<&str>,
    req: Value,
) -> Option<Value> {
    let (id, method, params) = match parse_rpc_envelope(&req) {
        RpcEnvelope::Notification => return None,
        RpcEnvelope::Error(err) => return Some(err),
        RpcEnvelope::Request { id, method, params } => (id, method.to_string(), params),
    };

    let result = match method.as_str() {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-06-18");
            let supported = ["2025-06-18", "2025-03-26", "2024-11-05"];
            let negotiated = if supported.contains(&client_ver) {
                client_ver
            } else {
                "2025-06-18"
            };
            Ok(json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": false}
                },
                "serverInfo": {
                    "name": "computer-use-mini",
                    "title": "Computer Use Mini",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": sysinfo_mod::server_instructions()
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": filtered_tool_definitions(perms)})),
        "tools/call" => {
            let Some(name) = params
                .get("name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32602, "message": "Invalid params: missing tool 'name'"}
                }));
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32602, "message": "Invalid params: 'arguments' must be a JSON object"}
                    }));
                }
            };

            if name == "batch" {
                let t0 = Instant::now();
                let mut batch_args = args.clone();
                if let Err(reason) = policy::enforce_tool_policy(perms, "batch", &mut batch_args) {
                    let elapsed_us = t0.elapsed().as_micros() as u64;
                    state.metrics.record_call("batch", false, true, elapsed_us);
                    state.metrics.record_activity(
                        agent_id,
                        "batch",
                        false,
                        elapsed_us / 1000,
                        &summarize_tool_call("batch", &args, true, Some(&reason)),
                    );
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{"type": "text", "text": json!({"blocked": true, "policy_denied": true, "tool": "batch", "reason": reason}).to_string()}],
                            "isError": true
                        }
                    }));
                }
                let (val, hoisted_images, is_err, had_blocked) =
                    handle_batch(state, perms, agent_id, &batch_args).await;
                let elapsed_us = t0.elapsed().as_micros() as u64;
                state
                    .metrics
                    .record_call("batch", !is_err, had_blocked, elapsed_us);
                state.metrics.record_activity(
                    agent_id,
                    "batch",
                    !is_err && !had_blocked,
                    elapsed_us / 1000,
                    &summarize_tool_call(
                        "batch",
                        &batch_args,
                        had_blocked,
                        if is_err && !had_blocked {
                            Some("step failed")
                        } else {
                            None
                        },
                    ),
                );
                let mut content = vec![json!({
                    "type": "text",
                    "text": serde_json::to_string(&val).unwrap_or_default()
                })];
                content.extend(hoisted_images);
                Ok(json!({
                    "content": content,
                    "isError": is_err
                }))
            } else {
                match dispatch_single(state, perms, agent_id, name, &args).await {
                    Ok(mut val) => {
                        let is_blocked = result_is_blocked(&val);
                        if val.get("content").and_then(|c| c.as_array()).is_some() {
                            if is_blocked {
                                if let Some(obj) = val.as_object_mut() {
                                    obj.insert("isError".to_string(), json!(true));
                                }
                            }
                            Ok(val)
                        } else {
                            let text = match val {
                                Value::String(s) => s,
                                other => serde_json::to_string(&other).unwrap_or_default(),
                            };
                            Ok(json!({
                                "content": [{"type": "text", "text": text}],
                                "isError": is_blocked
                            }))
                        }
                    }
                    Err(e) => Ok(json!({
                        "content": [{"type": "text", "text": format!("Error: {e}")}],
                        "isError": true
                    })),
                }
            }
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    let resp = match result {
        Ok(res) => json!({"jsonrpc": "2.0", "id": id, "result": res}),
        Err((code, msg)) => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}})
        }
    };
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpolates_step_templates() {
        let mut ctx = HashMap::new();
        ctx.insert(
            "s1".to_string(),
            json!({"stdout": "world", "pid": 1234, "alive": true, "nested": {"count": 42, "0": "zero_key"}}),
        );
        let input = json!({
            "cmd": "echo hello ${{steps.s1.stdout}} ${{steps.s1.nested.count}}",
            "pid": "${{steps.s1.pid}}",
            "alive": "${{steps.s1.alive}}",
            "num_key": "${{steps.s1.nested.0}}",
            "unchanged": "${{steps.missing.field}}"
        });
        let out = interpolate_value(&input, &ctx);
        assert_eq!(out["cmd"], "echo hello world 42");
        assert_eq!(out["pid"], json!(1234));
        assert_eq!(out["alive"], json!(true));
        assert_eq!(out["num_key"], json!("zero_key"));
        assert_eq!(out["unchanged"], "${{steps.missing.field}}");
    }

    fn value_matches_schema_branch(val: &Value, schema: &Value) -> bool {
        let Some(ty) = schema.get("type").and_then(|v| v.as_str()) else {
            return false;
        };
        let matches_type = match ty {
            "string" => val.is_string(),
            "boolean" => val.is_boolean(),
            "integer" => val.is_i64() || val.is_u64(),
            "number" => val.is_number(),
            "array" => val.is_array(),
            "object" => val.is_object(),
            _ => false,
        };
        if !matches_type {
            return false;
        }
        if let Some(en) = schema.get("enum").and_then(|v| v.as_array()) {
            return en.contains(val);
        }
        true
    }

    #[test]
    fn schemas_are_strict_and_annotated() {
        let defs = tool_definitions();
        let arr = defs.as_array().unwrap();
        assert_eq!(arr.len(), 21);
        for t in arr {
            assert!(t["annotations"].is_object());
            for (pname, prop) in t["inputSchema"]["properties"].as_object().unwrap() {
                let has_type = prop.get("type").is_some();
                let has_valid_any_of =
                    prop.get("anyOf")
                        .and_then(|v| v.as_array())
                        .is_some_and(|branches| {
                            !branches.is_empty() && branches.iter().all(|b| b.get("type").is_some())
                        });
                assert!(
                    has_type || has_valid_any_of,
                    "untyped prop '{pname}' in {}",
                    t["name"]
                );
            }
        }
    }

    #[test]
    fn schemas_match_policy_all_tools_and_valid_defaults() {
        let defs = tool_definitions();
        let arr = defs.as_array().unwrap();
        let mut names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
        let mut expected: Vec<&str> = policy::ALL_TOOLS.to_vec();
        names.sort_unstable();
        expected.sort_unstable();
        assert_eq!(names, expected, "tool_definitions drifted from ALL_TOOLS");

        for t in arr {
            let tname = t["name"].as_str().unwrap();
            let schema = &t["inputSchema"];
            let props = schema["properties"].as_object().unwrap();
            if let Some(req) = schema.get("required").and_then(|v| v.as_array()) {
                for r in req {
                    let key = r.as_str().unwrap();
                    assert!(
                        props.contains_key(key),
                        "required field '{key}' missing from properties in '{tname}'"
                    );
                }
            }
            for (pname, prop) in props {
                if let Some(def) = prop.get("default") {
                    let valid_default =
                        if let Some(branches) = prop.get("anyOf").and_then(|v| v.as_array()) {
                            branches.iter().any(|b| value_matches_schema_branch(def, b))
                        } else {
                            value_matches_schema_branch(def, prop)
                        };
                    assert!(
                        valid_default,
                        "default for '{tname}.{pname}' does not match schema"
                    );
                }
            }
        }

        let ro = PermissionSet::from_preset("readonly");
        let ro_defs = filtered_tool_definitions(&ro);
        let ro_names: Vec<&str> = ro_defs
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(ro_names.contains(&"fs_read"));
        assert!(!ro_names.contains(&"shell_exec"));
        assert!(!ro_names.contains(&"pty_start"));
        assert!(!ro_names.contains(&"fs_write"));
    }

    #[test]
    fn browser_act_observe_schema_accepts_bool_or_mode_string() {
        let defs = tool_definitions();
        let browser_act = defs
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "browser_act")
            .expect("browser_act schema present");
        let observe = &browser_act["inputSchema"]["properties"]["observe"];
        assert_eq!(observe["default"], json!(false));
        let branches = observe["anyOf"]
            .as_array()
            .expect("observe should use anyOf");
        assert_eq!(branches.len(), 2);
        assert!(branches
            .iter()
            .any(|b| value_matches_schema_branch(&json!(true), b)));
        assert!(branches
            .iter()
            .any(|b| value_matches_schema_branch(&json!(false), b)));
        for mode in ["diff", "semantic", "hybrid"] {
            assert!(
                branches
                    .iter()
                    .any(|b| value_matches_schema_branch(&json!(mode), b)),
                "observe schema should accept '{mode}'"
            );
        }
        for invalid in [json!("visual"), json!("invalid"), json!(123), json!([])] {
            assert!(
                !branches
                    .iter()
                    .any(|b| value_matches_schema_branch(&invalid, b)),
                "observe schema should reject {invalid}"
            );
        }
    }

    #[test]
    fn interpolates_step_templates_edge_cases() {
        let mut ctx = HashMap::new();
        ctx.insert(
            "0".to_string(),
            json!({
                "stdout": "${{steps.s2.secret}}",
                "self_ref": "${{steps.0.self_ref}}",
                "items": ["alpha", "beta"]
            }),
        );
        ctx.insert(
            "s2".to_string(),
            json!({"secret": "TOP_SECRET", "key": "items"}),
        );

        let input = json!({
            "by_idx": "${{steps.0.items.1}}",
            "oob": "${{steps.0.items.99}}",
            "neg": "${{steps.0.items.-1}}",
            "missing_idx": "${{steps.99.stdout}}",
            "empty_seg": "${{steps.0..items}}",
            "trailing_dot": "${{steps.0.items.}}",
            "second_order": "val=${{steps.0.stdout}}",
            "cyclic": "val=${{steps.0.self_ref}}",
            "nested": "${{steps.0.${{steps.s2.key}}}}"
        });

        let out = interpolate_value(&input, &ctx);
        assert_eq!(out["by_idx"], "beta");
        assert_eq!(out["oob"], "${{steps.0.items.99}}");
        assert_eq!(out["neg"], "${{steps.0.items.-1}}");
        assert_eq!(out["missing_idx"], "${{steps.99.stdout}}");
        assert_eq!(out["empty_seg"], "${{steps.0..items}}");
        assert_eq!(out["trailing_dot"], "${{steps.0.items.}}");
        // Single-pass: must NOT re-expand template syntax inside a step's output
        assert_eq!(out["second_order"], "val=${{steps.s2.secret}}");
        assert_eq!(out["cyclic"], "val=${{steps.0.self_ref}}");
        assert_eq!(out["nested"], "${{steps.0.${{steps.s2.key}}}}");
    }

    #[test]
    fn interpolates_oversized_multibyte_payload_without_oom_or_panic() {
        let mut ctx = HashMap::new();
        // ~100 KiB of 4-byte emoji
        let big = "🚀".repeat(25_000);
        ctx.insert("s1".to_string(), json!({"blob": big}));

        // Amplification attempt: 20x 100 KiB = 2 MiB
        let repeated = "${{steps.s1.blob}}".repeat(20);
        let out = interpolate_value(&json!({"data": repeated}), &ctx);
        let s = out["data"].as_str().unwrap();
        assert!(s.len() <= MAX_INTERPOLATED_BYTES);
        assert!(std::str::from_utf8(s.as_bytes()).is_ok());

        // Exact match on oversized string (> MAX_INTERPOLATED_BYTES)
        let huge = "日".repeat(MAX_INTERPOLATED_BYTES); // 3x limit
        ctx.insert("s2".to_string(), json!({"huge": huge}));
        let out_exact = interpolate_value(&json!({"data": "${{steps.s2.huge}}"}), &ctx);
        let s_exact = out_exact["data"].as_str().unwrap();
        assert!(s_exact.len() <= MAX_INTERPOLATED_BYTES);
        assert!(std::str::from_utf8(s_exact.as_bytes()).is_ok());

        // Deeply nested JSON does not stack overflow
        let mut deep = json!("${{steps.s1.blob}}");
        for _ in 0..64 {
            deep = json!([deep]);
        }
        let _ = interpolate_value(&deep, &ctx);
    }

    #[test]
    fn batch_is_error_propagates_blocked_and_policy_denied() {
        assert!(result_is_blocked(&json!({"blocked": true})));
        assert!(result_is_blocked(&json!({"policy_denied": true})));
        assert!(!result_is_blocked(&json!({"ok": true})));
        assert!(result_is_error(&json!({"isError": true})));
        assert!(result_is_error(&json!({"blocked": true})));

        // Blocked / policy-denied step MUST propagate isError even when continue_on_error=true
        assert!(batch_should_set_is_error(true, true, true));
        assert!(batch_should_set_is_error(true, true, false));
        // Non-blocked step error respects continue_on_error
        assert!(!batch_should_set_is_error(true, false, true));
        assert!(batch_should_set_is_error(true, false, false));
        assert!(!batch_should_set_is_error(false, false, false));
    }

    #[test]
    fn jsonrpc_envelope_validation_handles_spec_edge_cases() {
        // Non-object -> -32600
        match parse_rpc_envelope(&json!([1, 2, 3])) {
            RpcEnvelope::Error(e) => {
                assert_eq!(e["error"]["code"], -32600);
                assert_eq!(e["id"], Value::Null);
            }
            _ => panic!("expected -32600 for non-object"),
        }

        // Invalid id types -> -32600 with id=null
        for bad_id in [json!({"a": 1}), json!([1]), json!(true)] {
            match parse_rpc_envelope(&json!({"jsonrpc": "2.0", "id": bad_id, "method": "ping"})) {
                RpcEnvelope::Error(e) => {
                    assert_eq!(e["error"]["code"], -32600);
                    assert_eq!(e["id"], Value::Null);
                }
                _ => panic!("expected -32600 for invalid id"),
            }
        }

        // Notification (missing id)
        assert!(matches!(
            parse_rpc_envelope(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
            RpcEnvelope::Notification
        ));

        // Explicit id=null is a Request, not a Notification
        match parse_rpc_envelope(&json!({"jsonrpc": "2.0", "id": null, "method": "ping"})) {
            RpcEnvelope::Request { id, method, .. } => {
                assert_eq!(id, Value::Null);
                assert_eq!(method, "ping");
            }
            _ => panic!("expected Request for explicit id=null"),
        }

        // Scalar params -> -32600
        match parse_rpc_envelope(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": 42}),
        ) {
            RpcEnvelope::Error(e) => assert_eq!(e["error"]["code"], -32600),
            _ => panic!("expected -32600 for scalar params"),
        }

        // Array params -> -32602 (MCP methods expect object params)
        match parse_rpc_envelope(
            &json!({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": [1, 2]}),
        ) {
            RpcEnvelope::Error(e) => {
                assert_eq!(e["error"]["code"], -32602);
                assert_eq!(e["id"], 2);
            }
            _ => panic!("expected -32602 for array params"),
        }
    }

    #[test]
    fn provisioned_agent_cannot_spoof_browser_agent_id() {
        let tmp_path = std::env::temp_dir().join(format!(
            "mini_mcp_agent_id_test_{}.json",
            uuid::Uuid::new_v4().simple()
        ));
        let store = PolicyStore::load_from(tmp_path.clone());

        let mut spoofed_args = json!({"action": "list", "agent_id": "agent-b"});
        inject_browser_agent_identity(&store, Some("agent-a"), &mut spoofed_args);
        assert_eq!(spoofed_args["agent_id"], json!("agent-a"));
        assert_eq!(spoofed_args["_visual"]["id"], json!("agent-a"));

        // Primary agent (agent_id = None) retains explicit caller-supplied agent_id if provided.
        let mut primary_args = json!({"action": "list", "agent_id": "agent-b"});
        inject_browser_agent_identity(&store, None, &mut primary_args);
        assert_eq!(primary_args["agent_id"], json!("agent-b"));
        assert_eq!(primary_args["_visual"]["id"], json!("agent-b"));

        let _ = std::fs::remove_file(&tmp_path);
    }
}
