#[cfg(test)]
use super::tool_defs::tool_definitions;
use crate::policy::PolicyStore;
use serde_json::{json, Value};

pub(super) fn levenshtein(a: &str, b: &str) -> usize {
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

pub(super) fn suggest_closest_tool_in(name: &str, defs: &Value) -> Option<String> {
    let needle = name.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    let arr = defs.as_array()?;
    if let Some(alias) = super::ergonomics::aliases::semantic_tool_alias(&needle) {
        if arr
            .iter()
            .any(|t| t.get("name").and_then(|v| v.as_str()) == Some(alias))
        {
            return Some(alias.to_string());
        }
    }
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
pub(super) fn suggest_closest_tool(name: &str) -> Option<String> {
    let defs = tool_definitions();
    suggest_closest_tool_in(name, &defs)
}

fn unknown_tool_error_in(name: &str, defs: &Value) -> String {
    let total = defs.as_array().map(|a| a.len()).unwrap_or(0);
    if let Some(best) = suggest_closest_tool_in(name, defs) {
        format!(
            "unknown tool '{name}' (did you mean '{best}'? Call tools/list to see all {total} tools)"
        )
    } else {
        format!("unknown tool '{name}' (call tools/list to see available tools)")
    }
}

#[cfg(test)]
pub(super) fn unknown_tool_error(name: &str) -> String {
    let defs = tool_definitions();
    unknown_tool_error_in(name, &defs)
}

pub(super) fn unknown_tool_error_for_perms(
    name: &str,
    perms: &crate::policy::PermissionSet,
) -> String {
    let defs = super::tool_defs::filtered_tool_definitions(perms);
    unknown_tool_error_in(name, &defs)
}

pub(super) fn result_is_blocked(v: &Value) -> bool {
    v.get("blocked").and_then(|b| b.as_bool()) == Some(true)
        || v.get("policy_denied").and_then(|b| b.as_bool()) == Some(true)
}

pub(super) fn result_is_error(v: &Value) -> bool {
    result_is_blocked(v) || v.get("isError").and_then(|b| b.as_bool()) == Some(true)
}

fn extract_error_field(v: &Value) -> Option<String> {
    for key in ["error", "reason", "message"] {
        if let Some(field) = v.get(key) {
            if let Some(s) = field.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            } else if key == "error" && field.is_object() {
                for nested_key in ["message", "reason"] {
                    if let Some(s) = field.get(nested_key).and_then(|x| x.as_str()) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

pub(super) fn extract_result_error(v: &Value) -> Option<String> {
    if let Some(err) = extract_error_field(v) {
        return Some(err);
    }
    if let Some(err) = v.get("structuredContent").and_then(extract_error_field) {
        return Some(err);
    }
    if let Some(arr) = v.get("content").and_then(|c| c.as_array()) {
        let mut first_text: Option<&str> = None;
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
            if first_text.is_none() {
                first_text = Some(trimmed);
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                if let Some(inner) = extract_error_field(&parsed) {
                    return Some(inner);
                }
            }
        }
        if let Some(fallback) = first_text {
            return Some(fallback.to_string());
        }
    }
    None
}

pub(super) fn is_valid_jsonrpc_id(v: &Value) -> bool {
    v.is_string() || v.is_number() || v.is_null()
}

pub(super) fn inject_browser_agent_identity(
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

pub(super) enum RpcEnvelope<'a> {
    Notification,
    Error(Value),
    Request {
        id: Value,
        method: &'a str,
        params: Value,
    },
}

pub(super) fn parse_rpc_envelope(req: &Value) -> RpcEnvelope<'_> {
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

    let Some(method) = req
        .get("method")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    else {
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
