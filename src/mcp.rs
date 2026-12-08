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
                    "sections": {"type": "array", "items": {"type": "string"}, "description": "Optional filter: hardware, disks, ports, services, docker, tailscale"}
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
            "annotations": ann(false, false, false, false),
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
            "description": "Interact with a browser tab (click, double_click, right_click, drag, fill, type, press_key, select, upload, dialog, hover, scroll, wait_ms, wait_for, emulate, block_urls). Prefer passing a 'steps' array to batch multiple fill/select/click/wait actions in 1 call (with optional observe=true) to minimize agent turns.",
            "annotations": ann(false, false, false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "enum": ["auto", "user", "agent"], "default": "auto"},
                    "tab_id": {"type": "string"},
                    "action": {"type": "string", "enum": ["click", "double_click", "right_click", "drag", "fill", "type", "press_key", "select", "upload", "dialog", "hover", "scroll", "wait_ms", "wait_for", "emulate", "block_urls"]},
                    "ref": {"type": "integer"},
                    "selector": {"type": "string"},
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
                    "timeout_ms": {"type": "integer", "description": "Timeout in ms for wait_for"},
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
                    "observe": {"type": "boolean", "default": false}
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
            "annotations": ann(true, false, false, true),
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
            "description": "Execute a mixed sequence (or parallel fan-out) of any tools in ONE round-trip. Supports step 'id' and '${{steps.<id>.<field>}}' template interpolation, parallel=true, and return_mode='all'|'last'|'errors_only'.",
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
                                "args": {"type": "object", "additionalProperties": true}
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
    let mut cur = val;
    for part in path.split('.') {
        if cur.is_array() {
            let idx = part.parse::<usize>().ok()?;
            cur = cur.get(idx)?;
        } else {
            cur = cur.get(part)?;
        }
    }
    Some(cur)
}

fn interpolate_value(v: &Value, ctx: &HashMap<String, Value>) -> Value {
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
                        return found.clone();
                    }
                }
            }
            let replaced = re.replace_all(s, |caps: &regex::Captures| {
                let step_id = &caps[1];
                let field_path = &caps[2];
                if let Some(step_val) = ctx.get(step_id) {
                    if let Some(found) = lookup_dot_path(step_val, field_path) {
                        return match found {
                            Value::String(st) => st.clone(),
                            other => other.to_string(),
                        };
                    }
                }
                caps[0].to_string()
            });
            Value::String(replaced.into_owned())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|x| interpolate_value(x, ctx)).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                out.insert(k.clone(), interpolate_value(val, ctx));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

async fn dispatch_single(
    state: &AppState,
    perms: &PermissionSet,
    name: &str,
    args: &Value,
) -> anyhow::Result<Value> {
    let t0 = Instant::now();
    let mut effective_args = args.clone();
    if let Err(reason) = policy::enforce_tool_policy(perms, name, &mut effective_args) {
        let elapsed_us = t0.elapsed().as_micros() as u64;
        state.metrics.record_call(name, false, true, elapsed_us);
        return Ok(json!({
            "blocked": true,
            "policy_denied": true,
            "tool": name,
            "reason": reason
        }));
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
    state
        .metrics
        .record_call(name, res.is_ok(), blocked, elapsed_us);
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

async fn handle_batch(
    state: &AppState,
    perms: &PermissionSet,
    args: &Value,
) -> (Value, Vec<Value>, bool) {
    let calls = args
        .get("calls")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if calls.len() > MAX_BATCH_CALLS {
        return (
            json!({
                "batch_results": [],
                "had_error": true,
                "error": format!(
                    "batch exceeds maximum of {MAX_BATCH_CALLS} calls (got {})",
                    calls.len()
                )
            }),
            Vec::new(),
            true,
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
    let results: Vec<Value> = if parallel {
        let futs = calls.iter().enumerate().map(|(i, c)| async move {
            let t = c.get("tool").and_then(|v| v.as_str()).unwrap_or("");
            let a = c.get("args").cloned().unwrap_or_else(|| json!({}));
            let step_id = c.get("id").and_then(|v| v.as_str());
            if t == "batch" {
                return (
                    json!({"index": i, "id": step_id, "tool": t, "ok": false, "error": "nested batch not allowed"}),
                    true,
                );
            }
            match dispatch_single(state, perms, t, &a).await {
                Ok(v) => {
                    let is_blocked = v.get("blocked").and_then(|b| b.as_bool()) == Some(true);
                    (
                        json!({"index": i, "id": step_id, "tool": t, "ok": !is_blocked, "result": v}),
                        is_blocked,
                    )
                }
                Err(e) => (
                    json!({"index": i, "id": step_id, "tool": t, "ok": false, "error": e.to_string()}),
                    true,
                ),
            }
        });
        let joined = join_all(futs).await;
        let mut out = Vec::with_capacity(joined.len());
        for (val, err) in joined {
            if err {
                had_error = true;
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
            match dispatch_single(state, perms, t, &a).await {
                Ok(v) => {
                    let is_blocked = v.get("blocked").and_then(|b| b.as_bool()) == Some(true);
                    if is_blocked {
                        had_error = true;
                    }
                    if let Some(ref sid) = step_id {
                        let ctx_val = v
                            .get("content")
                            .and_then(|c| c.as_array())
                            .and_then(|arr| arr.first())
                            .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
                            .and_then(|b| b.get("text").and_then(|t| t.as_str()))
                            .and_then(|txt| serde_json::from_str::<Value>(txt).ok())
                            .filter(|parsed| parsed.is_object())
                            .unwrap_or_else(|| v.clone());
                        ctx.insert(sid.clone(), ctx_val);
                    }
                    out.push(
                        json!({"index": i, "id": step_id, "tool": t, "ok": !is_blocked, "result": v}),
                    );
                    if is_blocked && !cont {
                        break;
                    }
                }
                Err(e) => {
                    had_error = true;
                    out.push(json!({"index": i, "id": step_id, "tool": t, "ok": false, "error": e.to_string()}));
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

    (
        json!({"batch_results": filtered, "had_error": had_error}),
        hoisted_images,
        had_error && !cont,
    )
}

pub async fn handle_rpc(state: &AppState, perms: &PermissionSet, req: Value) -> Option<Value> {
    if !req.is_object() {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}
        }));
    }

    let id = req.get("id").cloned();
    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"}
        }));
    }

    let Some(method) = req.get("method").and_then(|v| v.as_str()) else {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": {"code": -32600, "message": "Invalid Request: missing 'method'"}
        }));
    };

    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // JSON-RPC 2.0 §4.1: any request object without an `id` is a notification.
    id.as_ref()?;

    let result = match method {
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
                    "id": id.unwrap_or(Value::Null),
                    "error": {"code": -32602, "message": "Invalid params: missing tool 'name'"}
                }));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            if name == "batch" {
                let t0 = Instant::now();
                let mut batch_args = args.clone();
                if let Err(reason) = policy::enforce_tool_policy(perms, "batch", &mut batch_args) {
                    state.metrics.record_call(
                        "batch",
                        false,
                        true,
                        t0.elapsed().as_micros() as u64,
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
                let (val, hoisted_images, is_err) = handle_batch(state, perms, &batch_args).await;
                state
                    .metrics
                    .record_call("batch", !is_err, false, t0.elapsed().as_micros() as u64);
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
                match dispatch_single(state, perms, name, &args).await {
                    Ok(val) => {
                        let is_blocked = val.get("blocked").and_then(|b| b.as_bool()) == Some(true);
                        if val.get("content").and_then(|c| c.as_array()).is_some() {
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
            json!({"jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "error": {"code": code, "message": msg}})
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

    #[test]
    fn schemas_are_strict_and_annotated() {
        let defs = tool_definitions();
        let arr = defs.as_array().unwrap();
        assert_eq!(arr.len(), 21);
        for t in arr {
            assert!(t["annotations"].is_object());
            for (_, prop) in t["inputSchema"]["properties"].as_object().unwrap() {
                assert!(prop.get("type").is_some(), "untyped prop in {}", t["name"]);
            }
        }
    }
}
