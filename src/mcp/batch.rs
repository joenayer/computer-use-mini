use super::{dispatch_single, result_is_blocked, result_is_error, AppState};
use crate::policy::PermissionSet;
use futures_util::future::join_all;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

#[path = "batch_template.rs"]
mod batch_template;

pub(super) use batch_template::{interpolate_value, value_contains_step_template};
#[cfg(test)]
pub(super) use batch_template::{MAX_INTERPOLATED_BYTES, MAX_INTERPOLATE_DEPTH};

pub(super) const MAX_BATCH_CALLS: usize = 32;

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

pub(super) fn is_deterministic_error_msg(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    [
        "unknown tool",
        "missing required",
        "invalid",
        "permission denied",
        "forbidden",
        "blocked by policy",
        "not allowed",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

fn is_deterministic_result_error(v: &Value) -> bool {
    if result_is_blocked(v) {
        return true;
    }
    ["error", "reason"]
        .iter()
        .filter_map(|k| v.get(*k).and_then(Value::as_str))
        .any(is_deterministic_error_msg)
        || v.get("content")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                    .any(is_deterministic_error_msg)
            })
}

pub(super) fn retry_backoff_ms(base_delay_ms: u64, attempt: u64) -> u64 {
    let base = base_delay_ms.clamp(50, 3_000);
    let shift = attempt.saturating_sub(1).min(10) as u32;
    base.saturating_mul(1u64 << shift).min(3_000)
}

async fn run_with_retries<F, Fut>(
    retries: u64,
    retry_delay_ms: u64,
    mut f: F,
) -> (anyhow::Result<Value>, u64)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Value>>,
{
    let max_attempts = retries.min(3) + 1;
    let mut attempt = 0u64;
    loop {
        attempt += 1;
        let res = f().await;
        let should_retry = match &res {
            Ok(v) => result_is_error(v) && !is_deterministic_result_error(v),
            Err(e) => !is_deterministic_error_msg(&e.to_string()),
        };
        if !should_retry || attempt >= max_attempts {
            return (res, attempt);
        }
        let delay = std::time::Duration::from_millis(retry_backoff_ms(retry_delay_ms, attempt));
        tokio::time::sleep(delay).await;
    }
}

async fn dispatch_with_retries<F, Fut>(
    dispatch: &F,
    tool: &str,
    args: &Value,
    retries: u64,
    retry_delay_ms: u64,
) -> (anyhow::Result<Value>, u64)
where
    F: Fn(&str, &Value) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Value>>,
{
    run_with_retries(retries, retry_delay_ms, || dispatch(tool, args)).await
}

pub(super) fn batch_validation_err(msg: impl Into<String>) -> (Value, Vec<Value>, bool, bool) {
    (
        json!({
            "batch_results": [],
            "had_error": true,
            "had_blocked": false,
            "error": msg.into()
        }),
        Vec::new(),
        true,
        false,
    )
}

pub(super) async fn handle_batch(
    state: &AppState,
    perms: &PermissionSet,
    agent_id: Option<&str>,
    args: &Value,
) -> (Value, Vec<Value>, bool, bool) {
    handle_batch_with_perms(args, Some(perms), |t, a| {
        let t = t.to_string();
        let a = a.clone();
        async move { dispatch_single(state, perms, agent_id, &t, &a).await }
    })
    .await
}

fn enrich_batch_step_ok(tool: &str, args: &Value, perms: Option<&PermissionSet>, val: &mut Value) {
    let Some(p) = perms.filter(|_| !result_is_blocked(val) && result_is_error(val)) else {
        return;
    };
    if val.get("content").and_then(Value::as_array).is_some() {
        super::ergonomics::enrich_error_result(tool, val);
        super::ergonomics::enrich_unknown_param_hint(tool, args, p, val);
        return;
    }
    if val.as_object().is_some_and(|o| !o.contains_key("hint")) {
        let hints: Vec<String> = super::ergonomics::unknown_param_hint(tool, args, p)
            .into_iter()
            .chain(
                super::protocol::extract_result_error(val)
                    .and_then(|e| super::ergonomics::recovery_hint_for_error(tool, &e)),
            )
            .collect();
        if !hints.is_empty() {
            val["hint"] = json!(hints.join(" "));
        }
    }
}

fn enrich_batch_step_err(
    tool: &str,
    args: &Value,
    perms: Option<&PermissionSet>,
    err: String,
) -> String {
    match perms {
        Some(p) => super::ergonomics::attach_unknown_param_hint(
            tool,
            args,
            p,
            &super::ergonomics::attach_recovery_hint(tool, &err),
        ),
        None => err,
    }
}

struct ValidatedBatchCall {
    tool: String,
    args: Value,
    id: Option<String>,
    retries: u64,
    retry_delay_ms: u64,
}

fn parse_optional_bool(args: &Value, field: &str) -> Result<bool, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("batch '{field}' must be a boolean")),
    }
}

fn parse_return_mode(args: &Value) -> Result<&'static str, String> {
    match args.get("return_mode") {
        None | Some(Value::Null) => Ok("all"),
        Some(Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok("all"),
            "last" => Ok("last"),
            "errors_only" => Ok("errors_only"),
            _ => Err(format!(
                "invalid return_mode '{raw}' (expected 'all', 'last', or 'errors_only')"
            )),
        },
        Some(_) => Err("batch 'return_mode' must be one of: all, last, errors_only".to_string()),
    }
}

fn is_valid_step_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_optional_step_id(
    obj: &serde_json::Map<String, Value>,
    idx: usize,
    seen_ids: &mut HashSet<String>,
) -> Result<Option<String>, String> {
    match obj.get("id") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if !is_valid_step_id(trimmed) {
                return Err(format!(
                    "batch calls[{idx}].id must be a non-empty string matching [a-zA-Z0-9_-]+"
                ));
            }
            if !seen_ids.insert(trimmed.to_string()) {
                return Err(format!(
                    "batch calls[{idx}].id '{trimmed}' duplicates an earlier step id"
                ));
            }
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err(format!(
            "batch calls[{idx}].id must be a non-empty string matching [a-zA-Z0-9_-]+"
        )),
    }
}

fn parse_optional_u64_range(
    obj: &serde_json::Map<String, Value>,
    idx: usize,
    field: &str,
    min: u64,
    max: u64,
    default: u64,
) -> Result<u64, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(val) => val
            .as_u64()
            .filter(|&n| (min..=max).contains(&n))
            .ok_or_else(|| {
                format!("batch calls[{idx}].{field} must be an integer between {min} and {max}")
            }),
    }
}

async fn handle_batch_with_perms<F, Fut>(
    args: &Value,
    perms: Option<&PermissionSet>,
    dispatch: F,
) -> (Value, Vec<Value>, bool, bool)
where
    F: Fn(&str, &Value) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Value>>,
{
    let batch_t0 = std::time::Instant::now();
    let Some(calls) = args.get("calls").and_then(|v| v.as_array()).cloned() else {
        return batch_validation_err("missing or invalid 'calls' array");
    };
    if calls.len() > MAX_BATCH_CALLS {
        return batch_validation_err(format!(
            "batch exceeds maximum of {MAX_BATCH_CALLS} calls (got {})",
            calls.len()
        ));
    }
    let parallel = match parse_optional_bool(args, "parallel") {
        Ok(v) => v,
        Err(msg) => return batch_validation_err(msg),
    };
    let cont = match parse_optional_bool(args, "continue_on_error") {
        Ok(v) => v,
        Err(msg) => return batch_validation_err(msg),
    };
    let return_mode = match parse_return_mode(args) {
        Ok(v) => v,
        Err(msg) => return batch_validation_err(msg),
    };

    let mut seen_ids: HashSet<String> = HashSet::with_capacity(calls.len());
    let mut validated_calls: Vec<ValidatedBatchCall> = Vec::with_capacity(calls.len());
    for (i, c) in calls.iter().enumerate() {
        let Some(obj) = c.as_object() else {
            return batch_validation_err(format!("batch calls[{i}] must be a JSON object"));
        };
        let Some(tool) = obj
            .get("tool")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return batch_validation_err(format!(
                "batch calls[{i}].tool must be a non-empty string"
            ));
        };
        let step_args = match obj.get("args") {
            None | Some(Value::Null) => json!({}),
            Some(a) if a.is_object() => {
                if parallel && value_contains_step_template(a) {
                    return batch_validation_err(format!(
                        "batch calls[{i}].args uses ${{{{steps.*}}}} templates, which are not supported when parallel=true (set parallel=false for step chaining)"
                    ));
                }
                a.clone()
            }
            Some(_) => {
                return batch_validation_err(format!(
                    "batch calls[{i}].args must be a JSON object"
                ));
            }
        };
        let step_id = match parse_optional_step_id(obj, i, &mut seen_ids) {
            Ok(v) => v,
            Err(msg) => return batch_validation_err(msg),
        };
        let retries = match parse_optional_u64_range(obj, i, "retries", 0, 3, 0) {
            Ok(v) => v,
            Err(msg) => return batch_validation_err(msg),
        };
        let retry_delay_ms =
            match parse_optional_u64_range(obj, i, "retry_delay_ms", 50, 3_000, 250) {
                Ok(v) => v,
                Err(msg) => return batch_validation_err(msg),
            };
        validated_calls.push(ValidatedBatchCall {
            tool: tool.to_string(),
            args: step_args,
            id: step_id,
            retries,
            retry_delay_ms,
        });
    }

    let mut had_error = false;
    let mut had_blocked = false;
    let dispatch_ref = &dispatch;
    let results: Vec<Value> = if parallel {
        const MAX_BATCH_PARALLEL_CONCURRENCY: usize = 8;
        let sem = tokio::sync::Semaphore::new(MAX_BATCH_PARALLEL_CONCURRENCY);
        let sem_ref = &sem;
        let futs = validated_calls.iter().enumerate().map(|(i, c)| async move {
            let _permit = sem_ref.acquire().await;
            let step_t0 = std::time::Instant::now();
            let t = c.tool.as_str();
            let step_id = c.id.as_deref();
            if t == "batch" {
                return (
                    json!({"index": i, "id": step_id, "tool": t, "ok": false, "duration_ms": 0, "error": "nested batch not allowed"}),
                    true,
                    false,
                );
            }
            let res =
                dispatch_with_retries(dispatch_ref, t, &c.args, c.retries, c.retry_delay_ms).await;
            let duration_ms = step_t0.elapsed().as_millis() as u64;
            match res {
                (Ok(mut v), attempts) => {
                    let is_blocked = result_is_blocked(&v);
                    let is_err = result_is_error(&v);
                    enrich_batch_step_ok(t, &c.args, perms, &mut v);
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": !is_err, "duration_ms": duration_ms, "result": v});
                    if attempts > 1 {
                        entry["attempts"] = json!(attempts);
                    }
                    (entry, is_err, is_blocked)
                }
                (Err(e), attempts) => {
                    let msg = enrich_batch_step_err(t, &c.args, perms, e.to_string());
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": false, "duration_ms": duration_ms, "error": msg});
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
            had_error |= err;
            had_blocked |= blocked;
            out.push(val);
        }
        out
    } else {
        let needs_ctx = validated_calls
            .iter()
            .any(|c| value_contains_step_template(&c.args));
        let mut out = Vec::new();
        let mut ctx: HashMap<String, Value> = HashMap::new();
        for (i, c) in validated_calls.iter().enumerate() {
            let step_t0 = std::time::Instant::now();
            let t = c.tool.as_str();
            let a = interpolate_value(&c.args, &ctx);
            let step_id = c.id.clone();

            if t == "batch" {
                had_error = true;
                out.push(json!({"index": i, "id": step_id, "tool": t, "ok": false, "duration_ms": 0, "error": "nested batch not allowed"}));
                if !cont {
                    break;
                }
                continue;
            }
            let res = dispatch_with_retries(dispatch_ref, t, &a, c.retries, c.retry_delay_ms).await;
            let duration_ms = step_t0.elapsed().as_millis() as u64;
            match res {
                (Ok(mut v), attempts) => {
                    let is_blocked = result_is_blocked(&v);
                    let is_err = result_is_error(&v);
                    enrich_batch_step_ok(t, &a, perms, &mut v);
                    had_error |= is_err;
                    had_blocked |= is_blocked;
                    if needs_ctx {
                        let ctx_val = v
                            .get("content")
                            .and_then(|c| c.as_array())
                            .and_then(|arr| {
                                arr.iter().find(|b| {
                                    b.get("type").and_then(|t| t.as_str()) == Some("text")
                                })
                            })
                            .and_then(|b| b.get("text").and_then(|t| t.as_str()))
                            .and_then(|txt| serde_json::from_str::<Value>(txt).ok())
                            .filter(|parsed| parsed.is_object())
                            .unwrap_or_else(|| v.clone());
                        let idx_key = i.to_string();
                        ctx.insert(idx_key.clone(), ctx_val.clone());
                        if let Some(ref sid) = step_id {
                            let is_other_numeric_idx =
                                sid.parse::<usize>().is_ok() && sid != &idx_key;
                            if !sid.is_empty() && !is_other_numeric_idx {
                                ctx.insert(sid.clone(), ctx_val);
                            }
                        }
                    }
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": !is_err, "duration_ms": duration_ms, "result": v});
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
                    let msg = enrich_batch_step_err(t, &a, perms, e.to_string());
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": false, "duration_ms": duration_ms, "error": msg});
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

    let completed = results.len();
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
    let elapsed_ms = batch_t0.elapsed().as_millis() as u64;

    (
        json!({
            "batch_results": filtered,
            "had_error": had_error,
            "had_blocked": had_blocked,
            "completed": completed,
            "elapsed_ms": elapsed_ms
        }),
        hoisted_images,
        is_err,
        had_blocked,
    )
}

/// Extract a concise error summary from a `batch` response payload for activity logs.
pub(crate) fn summarize_first_batch_error(val: &Value) -> Option<String> {
    if let Some(rows) = val.get("batch_results").and_then(|v| v.as_array()) {
        for row in rows {
            if row.get("ok").and_then(|v| v.as_bool()) == Some(false) {
                let tool = row.get("tool").and_then(|v| v.as_str()).unwrap_or("step");
                let label = row
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .or_else(|| {
                        row.get("index")
                            .and_then(|v| v.as_u64())
                            .map(|n| format!("#{n}"))
                    })
                    .unwrap_or_else(|| "step".to_string());
                let detail = row
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .or_else(|| {
                        row.get("result")
                            .and_then(|r| r.get("content"))
                            .and_then(|c| c.as_array())
                            .and_then(|arr| {
                                arr.iter().find_map(|b| {
                                    (b.get("type").and_then(|t| t.as_str()) == Some("text"))
                                        .then(|| b.get("text").and_then(|t| t.as_str()))
                                        .flatten()
                                })
                            })
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(|s| s.chars().take(120).collect::<String>())
                    })
                    .unwrap_or_else(|| "failed".to_string());
                return Some(format!("{label} ({tool}): {detail}"));
            }
        }
    }
    val.get("error")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(140).collect())
}

#[cfg(test)]
async fn handle_batch_with<F, Fut>(args: &Value, dispatch: F) -> (Value, Vec<Value>, bool, bool)
where
    F: Fn(&str, &Value) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Value>>,
{
    handle_batch_with_perms(args, None, dispatch).await
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod tests;
