mod batch;
pub mod prompts;
mod tool_defs;

pub use tool_defs::{filtered_tool_definitions, tool_definitions};

use self::batch::*;
use crate::browser::BrowserEngine;
use crate::desktop::CuaClient;
use crate::fs_ops::{self, RollbackStore};
use crate::metrics::Metrics;
use crate::policy::{self, PermissionSet, PolicyStore};
use crate::shell::{self, PtyManager};
use crate::sysinfo_mod::{self, SysMonitor};
use serde_json::{json, Value};
use std::time::Instant;

#[derive(Clone)]
pub struct AppState {
    pub pty: PtyManager,
    pub rollbacks: RollbackStore,
    pub browser: BrowserEngine,
    pub ext_bridge: crate::ext_bridge::ExtensionBridge,
    pub handoffs: crate::handoff::HandoffHub,
    pub confirm_gate: crate::confirm_gate::ConfirmGate,
    pub desktop: CuaClient,
    pub sysmon: SysMonitor,
    pub metrics: Metrics,
    pub policy: PolicyStore,
    pub updater: std::sync::Arc<crate::updater::UpdateManager>,
    pub secret_path: String,
    pub oauth_upstream: Option<String>,
    pub http_client: reqwest::Client,
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, ca) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

fn suggest_closest_tool_in(name: &str, defs: &Value) -> Option<String> {
    let needle = name.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    let arr = defs.as_array()?;
    let mut best: Option<(usize, usize, &str)> = None;
    for t in arr {
        let Some(cand) = t.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let cand_lower = cand.to_ascii_lowercase();
        let dist = levenshtein(&needle, &cand_lower);
        let is_substr =
            needle.len() >= 3 && (cand_lower.contains(&needle) || needle.contains(&cand_lower));
        if dist <= 4 || is_substr {
            let tier = if dist <= 4 { 0 } else { 1 };
            let key = (tier, dist, cand);
            match best {
                Some(b) if key >= b => {}
                _ => best = Some(key),
            }
        }
    }
    best.map(|(_, _, cand)| cand.to_string())
}

#[cfg(test)]
fn suggest_closest_tool(name: &str) -> Option<String> {
    let defs = tool_definitions();
    suggest_closest_tool_in(name, &defs)
}

fn unknown_tool_error(name: &str) -> String {
    let defs = tool_definitions();
    let total = defs.as_array().map(|a| a.len()).unwrap_or(21);
    if let Some(best) = suggest_closest_tool_in(name, &defs) {
        format!(
            "unknown tool '{name}' (did you mean '{best}'? Call tools/list to see all {total} tools)"
        )
    } else {
        format!("unknown tool '{name}' (call tools/list to see available tools)")
    }
}

fn result_is_blocked(v: &Value) -> bool {
    v.get("blocked").and_then(|b| b.as_bool()) == Some(true)
        || v.get("policy_denied").and_then(|b| b.as_bool()) == Some(true)
}

fn result_is_error(v: &Value) -> bool {
    result_is_blocked(v) || v.get("isError").and_then(|b| b.as_bool()) == Some(true)
}

fn extract_result_error(v: &Value) -> Option<String> {
    for key in ["error", "reason", "message"] {
        if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(arr) = v.get("content").and_then(|c| c.as_array()) {
        for block in arr {
            if block.get("type").and_then(|t| t.as_str()) != Some("text") {
                continue;
            }
            let Some(txt) = block.get("text").and_then(|t| t.as_str()) else {
                continue;
            };
            let trimmed = txt.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                for key in ["error", "reason", "message"] {
                    if let Some(s) = parsed.get(key).and_then(|x| x.as_str()) {
                        let inner = s.trim();
                        if !inner.is_empty() {
                            return Some(inner.to_string());
                        }
                    }
                }
            }
            return Some(trimmed.to_string());
        }
    }
    None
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

use crate::mcp_activity::{summarize_handoff_outcome, summarize_tool_call};

async fn dispatch_single(
    state: &AppState,
    perms: &PermissionSet,
    agent_id: Option<&str>,
    name: &str,
    args: &Value,
) -> anyhow::Result<Value> {
    let t0 = Instant::now();
    if !policy::ALL_TOOLS.contains(&name) {
        let msg = unknown_tool_error(name);
        let elapsed_us = t0.elapsed().as_micros() as u64;
        state.metrics.record_call(name, false, false, elapsed_us);
        state.metrics.record_activity(
            agent_id,
            name,
            false,
            elapsed_us / 1000,
            &summarize_tool_call(name, args, false, Some(&msg)),
        );
        return Err(anyhow::anyhow!("{msg}"));
    }
    let mut effective_args = args.clone();
    if let Err(reason) = policy::enforce_tool_policy(perms, name, &mut effective_args) {
        crate::guard::log_audit(
            "tool_policy_blocked",
            json!({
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
            &summarize_tool_call(name, args, true, Some(&reason)),
        );
        return Ok(json!({
            "blocked": true,
            "policy_denied": true,
            "tool": name,
            "reason": reason
        }));
    }
    let tool_level = perms.level_for(name);
    if state.handoffs.has_pending_confirm_gate()
        && crate::confirm_gate::is_locked_during_confirm_gate(name, &effective_args, tool_level)
    {
        let reason = "A local Confirm Gate prompt is awaiting hardware-verified user approval in /ui; input, browser, and shell tools are locked until it is resolved.";
        crate::guard::log_audit(
            "confirm_gate_concurrent_locked",
            json!({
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
            &summarize_tool_call(name, args, true, Some(reason)),
        );
        return Ok(json!({
            "blocked": true,
            "confirm_gate_locked": true,
            "tool": name,
            "reason": reason
        }));
    }
    if tool_level == policy::ToolLevel::Scoped {
        if let Some(high_risk) =
            crate::confirm_gate::classify_scoped_high_risk(name, &effective_args)
        {
            let prompt_msg = format!("[{}] {}", high_risk.category, high_risk.summary);
            crate::guard::log_audit(
                "confirm_gate_prompted",
                json!({
                    "agent_id": agent_id.unwrap_or("primary"),
                    "tool": name,
                    "category": high_risk.category,
                    "summary": high_risk.summary,
                }),
            );
            let gate_res = state
                .handoffs
                .request_confirm_gate(agent_id.unwrap_or("primary"), name, &prompt_msg, None, true)
                .await;
            match gate_res {
                Ok(outcome) if outcome.approved => {
                    crate::guard::log_audit(
                        "confirm_gate_approved",
                        json!({
                            "id": outcome.id,
                            "agent_id": agent_id.unwrap_or("primary"),
                            "tool": name,
                            "category": high_risk.category,
                            "elapsed_ms": outcome.elapsed_ms,
                        }),
                    );
                }
                Ok(outcome) => {
                    let reason = format!(
                        "Local Confirm Gate denied destructive action '{}' ({})",
                        high_risk.category, outcome.status
                    );
                    crate::guard::log_audit(
                        "confirm_gate_denied",
                        json!({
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
                        &summarize_tool_call(name, args, true, Some(&reason)),
                    );
                    return Ok(json!({
                        "blocked": true,
                        "confirm_gate_denied": true,
                        "tool": name,
                        "category": high_risk.category,
                        "status": outcome.status,
                        "reason": reason
                    }));
                }
                Err(e) => {
                    let reason = format!("Local Confirm Gate failed closed: {e}");
                    crate::guard::log_audit(
                        "confirm_gate_error",
                        json!({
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
                        &summarize_tool_call(name, args, true, Some(&reason)),
                    );
                    return Ok(json!({
                        "blocked": true,
                        "confirm_gate_denied": true,
                        "tool": name,
                        "category": high_risk.category,
                        "status": "error",
                        "reason": reason
                    }));
                }
            }
        }
    }
    if name.starts_with("browser_") {
        inject_browser_agent_identity(&state.policy, agent_id, &mut effective_args);
    }
    let args = &effective_args;
    let is_synthetic_desktop_input = matches!(name, "desktop_act")
        || (name == "desktop_clipboard"
            && args.get("action").and_then(Value::as_str) == Some("write"))
        || (name == "desktop_advanced"
            && args.get("action").and_then(Value::as_str) == Some("run_script"));
    if is_synthetic_desktop_input {
        state.confirm_gate.record_synthetic_input();
    }
    let is_handoff =
        name == "browser_act" && args.get("action").and_then(Value::as_str) == Some("ask_user");
    let audit_agent = agent_id.unwrap_or("primary").to_string();
    let res = crate::guard::with_audit_agent(audit_agent, async {
        match name {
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
            "fs_search" => fs_ops::fs_search(args, perms).await,
            "fs_list" => fs_ops::fs_list(args, perms).await,
            "browser_tabs" => state.browser.tabs(args).await,
            "browser_snapshot" => state.browser.snapshot(args).await,
            "browser_act" if is_handoff => {
                state
                    .handoffs
                    .handle_browser_ask_user(&state.browser, &state.ext_bridge, args, agent_id)
                    .await
            }
            "browser_act" => state.browser.act(args).await,
            "browser_eval" => state.browser.eval(args).await,
            "browser_inspect" => state.browser.inspect(args).await,
            "desktop_observe" => state.desktop.observe(args).await,
            "desktop_act" => state.desktop.act(args).await,
            "desktop_clipboard" => state.desktop.clipboard(args).await,
            "desktop_advanced" => state.desktop.advanced(args).await,
            _ => Err(anyhow::anyhow!("{}", unknown_tool_error(name))),
        }
    })
    .await;
    if is_synthetic_desktop_input {
        state.confirm_gate.record_synthetic_input();
    }
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let blocked = res.as_ref().ok().is_some_and(result_is_blocked);
    let ok = res.as_ref().ok().is_some_and(|v| !result_is_error(v));
    let reason_or_err = match &res {
        Ok(v) if blocked => v
            .get("reason")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
        Ok(v) if !ok => extract_result_error(v),
        Err(e) => Some(e.to_string()),
        _ => None,
    };
    let handoff_summary = if is_handoff {
        res.as_ref().ok().and_then(summarize_handoff_outcome)
    } else {
        None
    };
    let summary = handoff_summary
        .map(str::to_owned)
        .unwrap_or_else(|| summarize_tool_call(name, args, blocked, reason_or_err.as_deref()));
    state.metrics.record_call(name, ok, blocked, elapsed_us);
    state
        .metrics
        .record_activity(agent_id, name, ok, elapsed_us / 1000, &summary);
    res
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
                    "tools": {"listChanged": false},
                    "prompts": {"listChanged": false}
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
        "prompts/list" => Ok(prompts::list_prompts()),
        "prompts/get" => match prompts::handle_prompts_get(&id, &params) {
            Ok(val) => Ok(val),
            Err(err_resp) => return Some(err_resp),
        },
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
                    crate::guard::log_audit(
                        "tool_policy_blocked",
                        json!({
                            "agent_id": agent_id.unwrap_or("primary"),
                            "tool": "batch",
                            "reason": reason
                        }),
                    );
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
                let capped_batch_perms;
                let effective_batch_perms =
                    if perms.level_for("batch") == policy::ToolLevel::ReadOnly {
                        capped_batch_perms = perms.capped_to_read_only();
                        &capped_batch_perms
                    } else {
                        perms
                    };
                let (val, hoisted_images, is_err, had_blocked) =
                    handle_batch(state, effective_batch_perms, agent_id, &batch_args).await;
                let elapsed_us = t0.elapsed().as_micros() as u64;
                state.metrics.record_call(
                    "batch",
                    !is_err && !had_blocked,
                    had_blocked,
                    elapsed_us,
                );
                let batch_err_summary = if is_err && !had_blocked {
                    batch::summarize_first_batch_error(&val)
                        .or_else(|| Some("step failed".to_string()))
                } else {
                    None
                };
                state.metrics.record_activity(
                    agent_id,
                    "batch",
                    !is_err && !had_blocked,
                    elapsed_us / 1000,
                    &summarize_tool_call(
                        "batch",
                        &batch_args,
                        had_blocked,
                        batch_err_summary.as_deref(),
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
                        let is_err = result_is_error(&val);
                        if val.get("content").and_then(|c| c.as_array()).is_some() {
                            coalesce_text_content_blocks(&mut val);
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
                                "isError": is_err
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

/// Coalesce multiple `"type": "text"` blocks in a pre-formatted MCP `content`
/// array into a single text block at the position of the first text block,
/// preserving all non-text blocks (`image`, `audio`, `resource`, etc.) in order.
/// Leaves arrays with 0 or 1 text blocks untouched.
pub(crate) fn coalesce_text_content_blocks(val: &mut Value) {
    let Some(arr) = val.get_mut("content").and_then(|c| c.as_array_mut()) else {
        return;
    };
    let text_count = arr
        .iter()
        .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
        .count();
    if text_count < 2 {
        return;
    }

    let merged = arr
        .iter()
        .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
        .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
        .filter(|s| !s.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    let mut out = Vec::with_capacity(arr.len() - text_count + 1);
    let mut inserted_merged = false;
    for block in arr.drain(..) {
        if block.get("type").and_then(|t| t.as_str()) == Some("text") {
            if !inserted_merged {
                out.push(json!({"type": "text", "text": merged}));
                inserted_merged = true;
            }
        } else {
            out.push(block);
        }
    }
    *arr = out;
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;

#[cfg(test)]
mod ergonomics_tests {
    use super::*;

    #[test]
    fn unknown_tool_suggests_closest_match_or_tools_list() {
        // Typo within Levenshtein distance <= 4
        assert_eq!(suggest_closest_tool("fs_reed").as_deref(), Some("fs_read"));
        let msg = unknown_tool_error("fs_reed");
        assert_eq!(
            msg,
            "unknown tool 'fs_reed' (did you mean 'fs_read'? Call tools/list to see all 21 tools)"
        );

        // Substring match even when distance > 4
        assert_eq!(suggest_closest_tool("shell").as_deref(), Some("shell_exec"));
        let msg_sub = unknown_tool_error("shell");
        assert!(msg_sub.contains("did you mean 'shell_exec'?"));
        assert!(msg_sub.contains("Call tools/list to see all 21 tools"));

        // Case-insensitive typo match
        assert_eq!(
            suggest_closest_tool("BROWSER_TAB").as_deref(),
            Some("browser_tabs")
        );

        // Unrelated / empty name -> generic tools/list hint
        assert_eq!(suggest_closest_tool("completely_unrelated_xyz_tool"), None);
        assert_eq!(
            unknown_tool_error("completely_unrelated_xyz_tool"),
            "unknown tool 'completely_unrelated_xyz_tool' (call tools/list to see available tools)"
        );
        assert_eq!(suggest_closest_tool(""), None);
    }

    #[test]
    fn coalesce_merges_multiple_text_blocks_preserving_interleaved_image() {
        let mut val = json!({
            "content": [
                {"type": "text", "text": "window tree line 1\nwindow tree line 2"},
                {"type": "image", "data": "base64png==", "mimeType": "image/png"},
                {"type": "text", "text": "Invalidated snapshots s00000039: their element_tokens are stale."}
            ]
        });
        coalesce_text_content_blocks(&mut val);
        assert_eq!(
            val,
            json!({
                "content": [
                    {
                        "type": "text",
                        "text": "window tree line 1\nwindow tree line 2\nInvalidated snapshots s00000039: their element_tokens are stale."
                    },
                    {"type": "image", "data": "base64png==", "mimeType": "image/png"}
                ]
            })
        );
    }

    #[test]
    fn coalesce_preserves_first_text_position_and_all_non_text_order() {
        let mut val = json!({
            "content": [
                {"type": "image", "data": "img0", "mimeType": "image/png"},
                {"type": "text", "text": "part A"},
                {"type": "audio", "data": "aud1", "mimeType": "audio/wav"},
                {"type": "text", "text": "part B"},
                {"type": "resource", "resource": {"uri": "file:///tmp/x"}}
            ]
        });
        coalesce_text_content_blocks(&mut val);
        assert_eq!(
            val,
            json!({
                "content": [
                    {"type": "image", "data": "img0", "mimeType": "image/png"},
                    {"type": "text", "text": "part A\npart B"},
                    {"type": "audio", "data": "aud1", "mimeType": "audio/wav"},
                    {"type": "resource", "resource": {"uri": "file:///tmp/x"}}
                ]
            })
        );
    }

    #[test]
    fn coalesce_leaves_single_text_block_unchanged() {
        let original = json!({
            "content": [
                {"type": "text", "text": "only one block", "annotations": {"audience": ["user"]}}
            ]
        });
        let mut val = original.clone();
        coalesce_text_content_blocks(&mut val);
        assert_eq!(val, original);
    }

    #[test]
    fn coalesce_skips_empty_and_whitespace_secondary_text_blocks() {
        let mut val = json!({
            "content": [
                {"type": "text", "text": "primary tree"},
                {"type": "text", "text": "   \n\t  "},
                {"type": "text", "text": ""}
            ]
        });
        coalesce_text_content_blocks(&mut val);
        assert_eq!(
            val,
            json!({
                "content": [
                    {"type": "text", "text": "primary tree"}
                ]
            })
        );
    }

    #[test]
    fn extract_result_error_reads_structured_and_mcp_content_errors() {
        assert_eq!(
            extract_result_error(&json!({
                "content": [{"type": "text", "text": "Background delivery is not available for Chrome"}],
                "isError": true
            }))
            .as_deref(),
            Some("Background delivery is not available for Chrome")
        );
        assert_eq!(
            extract_result_error(&json!({
                "content": [{"type": "text", "text": "{\"ok\":false,\"error\":\"tab 42 closed\"}"}],
                "isError": true
            }))
            .as_deref(),
            Some("tab 42 closed")
        );
        assert_eq!(
            extract_result_error(&json!({"error": "invalid params"})).as_deref(),
            Some("invalid params")
        );
        assert_eq!(extract_result_error(&json!({"ok": true})), None);
    }

    #[test]
    fn coalesce_leaves_image_only_content_unchanged() {
        let original = json!({
            "content": [
                {"type": "image", "data": "abc123", "mimeType": "image/png"}
            ]
        });
        let mut val = original.clone();
        coalesce_text_content_blocks(&mut val);
        assert_eq!(val, original);
    }
}
