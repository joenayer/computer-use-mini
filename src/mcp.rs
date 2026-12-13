pub mod prompts;
mod tool_defs;

pub use tool_defs::{filtered_tool_definitions, tool_definitions};

use crate::browser::BrowserEngine;
use crate::desktop::CuaClient;
use crate::fs_ops::{self, RollbackStore};
use crate::metrics::Metrics;
use crate::policy::{self, PermissionSet, PolicyStore};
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
    pub handoffs: crate::handoff::HandoffHub,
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
                let Some(m) = caps.get(0) else {
                    continue;
                };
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
        "browser_act" if args.get("action").and_then(|v| v.as_str()) == Some("ask_user") => {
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
    };
    let elapsed_us = t0.elapsed().as_micros() as u64;
    let blocked = res.as_ref().ok().is_some_and(result_is_blocked);
    let ok = res.as_ref().ok().is_some_and(|v| !result_is_error(v));
    let reason_or_err = match &res {
        Ok(v) if blocked => v
            .get("reason")
            .and_then(|r| r.as_str())
            .map(|s| s.to_string()),
        Err(e) => Some(e.to_string()),
        _ => None,
    };
    state.metrics.record_call(name, ok, blocked, elapsed_us);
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
                    let idx_key = i.to_string();
                    ctx.insert(idx_key.clone(), ctx_val.clone());
                    if let Some(ref sid) = step_id {
                        let is_other_numeric_idx = sid.parse::<usize>().is_ok() && sid != &idx_key;
                        if !sid.is_empty() && !is_other_numeric_idx {
                            ctx.insert(sid.clone(), ctx_val);
                        }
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
                state.metrics.record_call(
                    "batch",
                    !is_err && !had_blocked,
                    had_blocked,
                    elapsed_us,
                );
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
}
