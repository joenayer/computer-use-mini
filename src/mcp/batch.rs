use super::{dispatch_single, result_is_blocked, result_is_error, AppState};
use crate::policy::PermissionSet;
use futures_util::future::join_all;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

pub(super) const MAX_BATCH_CALLS: usize = 32;
pub(super) const MAX_INTERPOLATED_BYTES: usize = 256 * 1024;
pub(super) const MAX_INTERPOLATE_DEPTH: usize = 32;

pub(super) fn lookup_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a Value> {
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

pub(super) fn push_capped_utf8(out: &mut String, piece: &str, max_bytes: usize) {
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

pub(super) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub(super) fn interpolate_value(v: &Value, ctx: &HashMap<String, Value>) -> Value {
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

pub(super) fn batch_should_set_is_error(
    had_error: bool,
    had_blocked: bool,
    continue_on_error: bool,
) -> bool {
    had_blocked || (had_error && !continue_on_error)
}

pub(super) fn hoist_batch_images(results: &mut [Value]) -> Vec<Value> {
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

pub(super) async fn handle_batch(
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
    if !matches!(return_mode, "all" | "last" | "errors_only") {
        return (
            json!({"error": format!("invalid return_mode '{return_mode}' (expected 'all', 'last', or 'errors_only')")}),
            Vec::new(),
            true,
            false,
        );
    }

    for (i, c) in calls.iter().enumerate() {
        let Some(obj) = c.as_object() else {
            return (
                json!({"error": format!("batch calls[{i}] must be a JSON object")}),
                Vec::new(),
                true,
                false,
            );
        };
        if !obj
            .get("tool")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
        {
            return (
                json!({"error": format!("batch calls[{i}].tool must be a non-empty string")}),
                Vec::new(),
                true,
                false,
            );
        }
        if let Some(a) = obj.get("args") {
            if !a.is_object() && !a.is_null() {
                return (
                    json!({"error": format!("batch calls[{i}].args must be a JSON object")}),
                    Vec::new(),
                    true,
                    false,
                );
            }
        }
    }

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
                    let mut entry =
                        json!({"index": i, "id": step_id, "tool": t, "ok": !is_err, "result": v});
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
                        .and_then(|arr| {
                            arr.iter()
                                .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
                        })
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
