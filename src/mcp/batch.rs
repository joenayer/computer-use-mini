use super::{dispatch_single, result_is_blocked, result_is_error, AppState};
use crate::policy::PermissionSet;
use futures_util::future::join_all;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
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
    if let Some(err_str) = v.get("error").and_then(|e| e.as_str()) {
        if is_deterministic_error_msg(err_str) {
            return true;
        }
    }
    if let Some(reason) = v.get("reason").and_then(|r| r.as_str()) {
        if is_deterministic_error_msg(reason) {
            return true;
        }
    }
    if let Some(content) = v.get("content").and_then(|c| c.as_array()) {
        for block in content {
            if let Some(txt) = block.get("text").and_then(|t| t.as_str()) {
                if is_deterministic_error_msg(txt) {
                    return true;
                }
            }
        }
    }
    false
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
    handle_batch_with(args, |t, a| {
        let t = t.to_string();
        let a = a.clone();
        async move { dispatch_single(state, perms, agent_id, &t, &a).await }
    })
    .await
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

async fn handle_batch_with<F, Fut>(args: &Value, dispatch: F) -> (Value, Vec<Value>, bool, bool)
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
                (Ok(v), attempts) => {
                    let is_blocked = result_is_blocked(&v);
                    let is_err = result_is_error(&v);
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": !is_err, "duration_ms": duration_ms, "result": v});
                    if attempts > 1 {
                        entry["attempts"] = json!(attempts);
                    }
                    (entry, is_err, is_blocked)
                }
                (Err(e), attempts) => {
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": false, "duration_ms": duration_ms, "error": e.to_string()});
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
                (Ok(v), attempts) => {
                    let is_blocked = result_is_blocked(&v);
                    let is_err = result_is_error(&v);
                    if is_err {
                        had_error = true;
                    }
                    if is_blocked {
                        had_blocked = true;
                    }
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
                    let mut entry = json!({"index": i, "id": step_id, "tool": t, "ok": false, "duration_ms": duration_ms, "error": e.to_string()});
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

fn value_contains_step_template(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains("${{steps."),
        Value::Array(arr) => arr.iter().any(value_contains_step_template),
        Value::Object(map) => map.values().any(value_contains_step_template),
        _ => false,
    }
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
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn retry_backoff_scales_exponentially_and_caps() {
        assert_eq!(retry_backoff_ms(50, 1), 50);
        assert_eq!(retry_backoff_ms(50, 2), 100);
        assert_eq!(retry_backoff_ms(50, 3), 200);
        assert_eq!(retry_backoff_ms(1_000, 1), 1_000);
        assert_eq!(retry_backoff_ms(1_000, 2), 2_000);
        assert_eq!(retry_backoff_ms(1_000, 3), 3_000);
        assert_eq!(retry_backoff_ms(10, 1), 50);
    }

    #[tokio::test]
    async fn deterministic_error_skips_retry_immediately() {
        let calls = Arc::new(AtomicUsize::new(0));
        let t0 = std::time::Instant::now();
        let c = calls.clone();
        let (res, attempts) = run_with_retries(3, 500, || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err(anyhow::anyhow!("unknown tool 'bogus_tool'"))
            }
        })
        .await;
        assert!(res.is_err());
        assert_eq!(attempts, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(t0.elapsed().as_millis() < 200);

        // Also skip retry on Ok(isError: true) deterministic payload
        let c2 = calls.clone();
        let (res2, attempts2) = run_with_retries(3, 500, || {
            let c2 = c2.clone();
            async move {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok(json!({
                    "isError": true,
                    "content": [{"type": "text", "text": "permission denied for path"}]
                }))
            }
        })
        .await;
        assert!(res2.is_ok());
        assert_eq!(attempts2, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn transient_error_retries_with_backoff() {
        let calls = Arc::new(AtomicUsize::new(0));
        let t0 = std::time::Instant::now();
        let c = calls.clone();
        let (res, attempts) = run_with_retries(3, 50, || {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                if n < 3 {
                    Err(anyhow::anyhow!("temporary connection reset"))
                } else {
                    Ok(json!({"ok": true, "attempt": n}))
                }
            }
        })
        .await;
        assert_eq!(attempts, 3);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(res.unwrap()["attempt"], json!(3));
        // Backoff: 50ms + 100ms = 150ms (allow slight timer jitter)
        assert!(t0.elapsed().as_millis() >= 120);
    }

    #[tokio::test]
    async fn batch_output_includes_duration_ms_elapsed_ms_and_completed() {
        let args = json!({
            "calls": [
                {"id": "s1", "tool": "ok_tool", "args": {"v": 1}},
                {"id": "s2", "tool": "ok_tool", "args": {"v": 2}}
            ],
            "return_mode": "last"
        });
        let (body, _, is_err, had_blocked) = handle_batch_with(&args, |_t, a| {
            let a = a.clone();
            async move { Ok(json!({"echo": a["v"]})) }
        })
        .await;
        assert!(!is_err);
        assert!(!had_blocked);
        assert_eq!(body["completed"], json!(2));
        assert!(body["elapsed_ms"].is_u64());
        let rows = body["batch_results"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], json!("s2"));
        assert!(rows[0]["duration_ms"].is_u64());

        // Parallel mode also populates duration_ms, elapsed_ms, and completed
        let par_args = json!({
            "parallel": true,
            "calls": [
                {"id": "p1", "tool": "ok_tool", "args": {}},
                {"id": "p2", "tool": "ok_tool", "args": {}}
            ]
        });
        let (par_body, _, _, _) =
            handle_batch_with(&par_args, |_t, _a| async { Ok(json!({"ok": true})) }).await;
        assert_eq!(par_body["completed"], json!(2));
        assert!(par_body["elapsed_ms"].is_u64());
        for row in par_body["batch_results"].as_array().unwrap() {
            assert!(row["duration_ms"].is_u64());
        }
    }

    #[tokio::test]
    async fn parallel_batch_rejects_step_templates_upfront() {
        let args = json!({
            "parallel": true,
            "calls": [
                {"id": "s1", "tool": "fs_list", "args": {"path": "."}},
                {"id": "s2", "tool": "fs_read", "args": {"path": "${{steps.s1.first}}"}}
            ]
        });
        let (body, _, is_err, had_blocked) =
            handle_batch_with(&args, |_t, _a| async { Ok(json!({"ok": true})) }).await;
        assert!(is_err);
        assert!(!had_blocked);
        let msg = summarize_first_batch_error(&body).expect("error summary");
        assert!(msg.contains("parallel=true"));
    }

    #[test]
    fn summarize_first_batch_error_extracts_step_context() {
        let payload = json!({
            "batch_results": [
                {"index": 0, "id": "ok_step", "tool": "fs_list", "ok": true},
                {"index": 1, "id": "read_cfg", "tool": "fs_read", "ok": false, "error": "file not found"}
            ]
        });
        assert_eq!(
            summarize_first_batch_error(&payload).as_deref(),
            Some("read_cfg (fs_read): file not found")
        );
    }

    #[tokio::test]
    async fn batch_validates_top_level_and_per_call_fields_fail_fast() {
        let dispatched = Arc::new(AtomicUsize::new(0));
        let dispatch_fn = {
            let dispatched = dispatched.clone();
            move |tool: &str, args: &Value| {
                let dispatched = dispatched.clone();
                let tool = tool.to_string();
                let args = args.clone();
                async move {
                    dispatched.fetch_add(1, Ordering::SeqCst);
                    Ok(json!({"tool": tool, "args": args}))
                }
            }
        };

        // Non-boolean parallel / continue_on_error must fail fast
        for (field, bad_val) in [
            ("parallel", json!("true")),
            ("parallel", json!(1)),
            ("continue_on_error", json!("true")),
            ("continue_on_error", json!(0)),
        ] {
            let args = json!({
                field: bad_val,
                "calls": [{"tool": "ok_tool"}]
            });
            let (body, _, is_err, _) = handle_batch_with(&args, &dispatch_fn).await;
            assert!(is_err, "{field}={bad_val} must fail fast");
            assert!(
                body["error"].as_str().unwrap_or("").contains(field),
                "error should mention {field}: {body}"
            );
        }

        // Non-string return_mode must fail fast
        let (body, _, is_err, _) = handle_batch_with(
            &json!({"return_mode": 123, "calls": [{"tool": "ok_tool"}]}),
            &dispatch_fn,
        )
        .await;
        assert!(is_err, "numeric return_mode must fail fast");
        assert!(body["error"].as_str().unwrap_or("").contains("return_mode"));

        // Invalid / non-string / duplicate step id must fail fast
        for bad_calls in [
            json!([{"id": 123, "tool": "ok_tool"}]),
            json!([{"id": "   ", "tool": "ok_tool"}]),
            json!([{"id": "step.1", "tool": "ok_tool"}]),
            json!([{"id": "dup", "tool": "ok_tool"}, {"id": "dup", "tool": "ok_tool"}]),
        ] {
            let (body, _, is_err, _) =
                handle_batch_with(&json!({"calls": bad_calls}), &dispatch_fn).await;
            assert!(is_err, "bad id calls must fail fast: {bad_calls}");
            assert!(body["error"].as_str().unwrap_or("").contains(".id"));
        }

        // Out-of-range or non-integer retries / retry_delay_ms must fail fast
        for bad_calls in [
            json!([{"tool": "ok_tool", "retries": -1}]),
            json!([{"tool": "ok_tool", "retries": 4}]),
            json!([{"tool": "ok_tool", "retries": "2"}]),
            json!([{"tool": "ok_tool", "retries": 1.5}]),
            json!([{"tool": "ok_tool", "retry_delay_ms": 49}]),
            json!([{"tool": "ok_tool", "retry_delay_ms": 3001}]),
            json!([{"tool": "ok_tool", "retry_delay_ms": "250"}]),
        ] {
            let (body, _, is_err, _) =
                handle_batch_with(&json!({"calls": bad_calls}), &dispatch_fn).await;
            assert!(is_err, "bad retry config must fail fast: {bad_calls}");
            let err = body["error"].as_str().unwrap_or("");
            assert!(
                err.contains("retries") || err.contains("retry_delay_ms"),
                "unexpected error: {err}"
            );
        }

        // Nothing should have been dispatched for any invalid batch
        assert_eq!(dispatched.load(Ordering::SeqCst), 0);

        // Whitespace-padded nested " batch " must be blocked in both sequential and parallel modes
        for parallel in [false, true] {
            let (body, _, is_err, _) = handle_batch_with(
                &json!({"parallel": parallel, "calls": [{"tool": " batch "}]}),
                &dispatch_fn,
            )
            .await;
            assert!(
                is_err,
                "whitespace-padded nested batch must fail (parallel={parallel})"
            );
            let err = summarize_first_batch_error(&body).unwrap_or_default();
            assert!(
                err.contains("nested batch not allowed"),
                "expected nested batch block (parallel={parallel}), got: {err}"
            );
        }
        assert_eq!(dispatched.load(Ordering::SeqCst), 0);

        // args: null must normalize to {} (not Value::Null), and trimmed tool + case-insensitive return_mode work
        for parallel in [false, true] {
            let (body, _, is_err, _) = handle_batch_with(
                &json!({
                    "parallel": parallel,
                    "return_mode": " LAST ",
                    "calls": [{"id": " s1 ", "tool": " ok_tool ", "args": null}]
                }),
                &dispatch_fn,
            )
            .await;
            assert!(
                !is_err,
                "valid normalized batch failed (parallel={parallel}): {body}"
            );
            let row = &body["batch_results"][0];
            assert_eq!(row["id"], json!("s1"));
            assert_eq!(row["tool"], json!("ok_tool"));
            assert_eq!(row["result"]["tool"], json!("ok_tool"));
            assert_eq!(row["result"]["args"], json!({}));
        }
        assert_eq!(dispatched.load(Ordering::SeqCst), 2);
    }
}
