mod batch;
mod ergonomics;
pub mod prompts;
mod protocol;
mod tool_defs;

pub use tool_defs::{filtered_tool_definitions, tool_definitions};

use self::batch::*;
use self::ergonomics::{
    attach_recovery_hint, attach_unknown_param_hint, enrich_error_result,
    enrich_unknown_param_hint, normalize_tool_args,
};
use self::protocol::*;
use crate::browser::BrowserEngine;
use crate::desktop::CuaClient;
use crate::failure_log;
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

const MAX_SYSTEM_INFO_SECTIONS: usize = 32;

fn parse_system_info_sections(args: &Value) -> anyhow::Result<Option<Vec<String>>> {
    let Some(raw) = args.get("sections") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let Some(arr) = raw.as_array() else {
        anyhow::bail!("system_info 'sections' must be an array of strings");
    };
    if arr.len() > MAX_SYSTEM_INFO_SECTIONS {
        anyhow::bail!("system_info 'sections' supports at most {MAX_SYSTEM_INFO_SECTIONS} entries");
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            anyhow::bail!("system_info 'sections[{i}]' must be a non-empty string");
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            anyhow::bail!("system_info 'sections[{i}]' must be a non-empty string");
        }
        out.push(trimmed.to_string());
    }
    Ok(Some(out))
}

fn extract_tool_call_name(params: &Value) -> Option<&str> {
    params
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
}

fn negotiate_protocol_version(params: &Value) -> Result<&'static str, &'static str> {
    match params.get("protocolVersion") {
        None | Some(Value::Null) => Ok("2025-06-18"),
        Some(Value::String(s)) => match s.as_str() {
            "2025-06-18" => Ok("2025-06-18"),
            "2025-03-26" => Ok("2025-03-26"),
            "2024-11-05" => Ok("2024-11-05"),
            _ => Ok("2025-06-18"),
        },
        Some(_) => Err("Invalid params: 'protocolVersion' must be a string"),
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
        let msg = unknown_tool_error_for_perms(name, perms);
        let elapsed_us = t0.elapsed().as_micros() as u64;
        state.metrics.record_call(name, false, false, elapsed_us);
        state.metrics.record_activity(
            agent_id,
            name,
            false,
            elapsed_us / 1000,
            &summarize_tool_call(name, args, false, Some(&msg)),
        );
        failure_log::record_tool_failure(agent_id, name, false, elapsed_us / 1000, args, &msg);
        return Err(anyhow::anyhow!("{msg}"));
    }
    let mut effective_args = args.clone();
    normalize_tool_args(name, &mut effective_args);
    if let Err(reason) = policy::enforce_tool_policy(perms, name, &mut effective_args) {
        record_policy_denied(state, agent_id, name, &effective_args, &reason, t0);
        return Ok(json!({
            "blocked": true,
            "policy_denied": true,
            "tool": name,
            "reason": reason
        }));
    }
    let tool_level = perms.level_for(name);
    if let Some(blocked) = crate::confirm_gate::enforce_dispatch_gate(
        state,
        tool_level,
        agent_id,
        name,
        args,
        &effective_args,
        t0,
    )
    .await
    {
        return Ok(blocked);
    }
    if name.starts_with("browser_") {
        inject_browser_agent_identity(&state.policy, agent_id, &mut effective_args);
    }
    let args = &effective_args;
    let is_synthetic_desktop_input = crate::confirm_gate::is_synthetic_desktop_input(name, args);
    if is_synthetic_desktop_input {
        state.confirm_gate.record_synthetic_input();
        if state.handoffs.has_pending_confirm_gate() {
            return Ok(crate::confirm_gate::record_gate_locked(
                state, agent_id, name, args, t0,
            ));
        }
    }
    let is_handoff =
        name == "browser_act" && args.get("action").and_then(Value::as_str) == Some("ask_user");
    let audit_agent = agent_id.unwrap_or("primary").to_string();
    let res = crate::guard::with_audit_agent(audit_agent, async {
        match name {
            "about_this_machine" => Ok(Value::String(sysinfo_mod::about_text())),
            "system_info" => {
                let sections = parse_system_info_sections(args)?;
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
            _ => Err(anyhow::anyhow!(
                "{}",
                unknown_tool_error_for_perms(name, perms)
            )),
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
    if !ok || blocked {
        let err_detail = reason_or_err.as_deref().unwrap_or(&summary);
        crate::failure_log::record_tool_failure(
            agent_id,
            name,
            blocked,
            elapsed_us / 1000,
            args,
            err_detail,
        );
    }
    res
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
        "initialize" => match negotiate_protocol_version(&params) {
            Ok(negotiated) => Ok(json!({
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
            })),
            Err(msg) => Err((-32602, msg.to_string())),
        },
        "ping" => Ok(json!({})),
        "prompts/list" => Ok(prompts::list_prompts()),
        "prompts/get" => match prompts::handle_prompts_get(&id, &params) {
            Ok(val) => Ok(val),
            Err(err_resp) => return Some(err_resp),
        },
        "tools/list" => Ok(json!({"tools": filtered_tool_definitions(perms)})),
        "tools/call" => {
            let Some(name) = extract_tool_call_name(&params) else {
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
                normalize_tool_args("batch", &mut batch_args);
                if let Err(reason) = policy::enforce_tool_policy(perms, "batch", &mut batch_args) {
                    record_policy_denied(state, agent_id, "batch", &batch_args, &reason, t0);
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{"type": "text", "text": json!({"blocked": true, "policy_denied": true, "tool": "batch", "reason": reason}).to_string()}],
                            "isError": true
                        }
                    }));
                }
                if let Some(blocked) = crate::confirm_gate::enforce_dispatch_gate(
                    state,
                    perms.level_for("batch"),
                    agent_id,
                    "batch",
                    &args,
                    &batch_args,
                    t0,
                )
                .await
                {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{"type": "text", "text": blocked.to_string()}],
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
                            if is_err && !is_blocked {
                                enrich_error_result(name, &mut val);
                                enrich_unknown_param_hint(name, &args, perms, &mut val);
                            }
                            coalesce_text_content_blocks(&mut val);
                            if is_blocked {
                                if let Some(obj) = val.as_object_mut() {
                                    obj.insert("isError".to_string(), json!(true));
                                }
                            }
                            Ok(val)
                        } else {
                            let raw_text = match val {
                                Value::String(s) => s,
                                other => serde_json::to_string(&other).unwrap_or_default(),
                            };
                            let text = if is_err && !is_blocked {
                                let base = attach_recovery_hint(name, &raw_text);
                                attach_unknown_param_hint(name, &args, perms, &base)
                            } else {
                                raw_text
                            };
                            Ok(json!({
                                "content": [{"type": "text", "text": text}],
                                "isError": is_err
                            }))
                        }
                    }
                    Err(e) => Ok(json!({
                        "content": [{"type": "text", "text": format!("Error: {}", attach_unknown_param_hint(name, &args, perms, &attach_recovery_hint(name, &e.to_string())))}],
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

fn record_policy_denied(
    state: &AppState,
    agent_id: Option<&str>,
    tool: &str,
    args: &Value,
    reason: &str,
    t0: Instant,
) {
    crate::guard::log_audit(
        "tool_policy_blocked",
        json!({"agent_id": agent_id.unwrap_or("primary"), "tool": tool, "reason": reason}),
    );
    let elapsed_us = t0.elapsed().as_micros() as u64;
    state.metrics.record_call(tool, false, true, elapsed_us);
    state.metrics.record_activity(
        agent_id,
        tool,
        false,
        elapsed_us / 1000,
        &summarize_tool_call(tool, args, true, Some(reason)),
    );
    failure_log::record_tool_failure(agent_id, tool, true, elapsed_us / 1000, args, reason);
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
#[path = "mcp/ergonomics_tests.rs"]
mod ergonomics_tests;
