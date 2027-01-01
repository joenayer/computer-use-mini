use super::super::protocol::{levenshtein, result_is_blocked};
use super::super::tool_defs::filtered_tool_definitions;
use crate::policy::PermissionSet;
use serde_json::{json, Value};

fn closest_schema_param<'a>(unknown: &str, props: &[&'a str]) -> Option<&'a str> {
    let needle = unknown.trim().to_ascii_lowercase();
    let n_len = needle.chars().count();
    if n_len == 0 {
        return None;
    }
    let max_dist = match n_len {
        0..=2 => 1,
        3..=4 => 2,
        _ => 3,
    };
    let mut best: Option<(usize, usize, &'a str)> = None;
    for &cand in props {
        let cand_lower = cand.to_ascii_lowercase();
        let c_len = cand_lower.chars().count();
        let dist = levenshtein(&needle, &cand_lower);
        let close_edit = dist <= max_dist && dist < n_len.max(c_len);
        let is_substr = n_len >= 3
            && c_len >= 3
            && (cand_lower.contains(&needle) || needle.contains(&cand_lower));
        if close_edit || is_substr {
            let key = (usize::from(!close_edit), dist, cand);
            if best.is_none_or(|b| key < b) {
                best = Some(key);
            }
        }
    }
    best.map(|(_, _, cand)| cand)
}

/// Inspects `args` after alias normalization against the permission-filtered
/// tool schema and returns a concise typo/unknown-parameter hint when unexpected keys are present.
pub(crate) fn unknown_param_hint(
    tool: &str,
    args: &Value,
    perms: &PermissionSet,
) -> Option<String> {
    let mut normalized = args.clone();
    super::normalize_tool_args(tool, &mut normalized);
    let obj = normalized.as_object().filter(|m| !m.is_empty())?;
    let defs = filtered_tool_definitions(perms);
    let def = defs
        .as_array()?
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(tool))?;
    let prop_map = def
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())?;
    let valid_props: Vec<&str> = prop_map.keys().map(String::as_str).collect();
    let mut unknown_keys: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !k.starts_with('_') && !prop_map.contains_key(*k))
        .collect();
    if unknown_keys.is_empty() {
        return None;
    }
    unknown_keys.sort_unstable();
    let total = unknown_keys.len();
    let mut parts: Vec<String> = unknown_keys
        .into_iter()
        .take(3)
        .map(|k| match closest_schema_param(k, &valid_props) {
            Some(best) => format!("'{k}' (did you mean '{best}'?)"),
            None => format!("'{k}'"),
        })
        .collect();
    if total > 3 {
        parts.push(format!("+{} more", total - 3));
    }
    let plural = if total == 1 { "" } else { "s" };
    Some(format!(
        "Unknown parameter{plural} for {tool}: {}.",
        parts.join(", ")
    ))
}

pub(crate) fn attach_unknown_param_hint(
    tool: &str,
    args: &Value,
    perms: &PermissionSet,
    text: &str,
) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("unknown parameter") {
        return text.to_string();
    }
    let Some(p_hint) = unknown_param_hint(tool, args, perms) else {
        return text.to_string();
    };
    if let Some(rest) = text.strip_prefix("Hint: ") {
        return format!("Hint: {p_hint} {rest}");
    }
    if let Some(idx) = text.rfind("\nHint: ") {
        let split = idx + "\nHint: ".len();
        return format!("{}{p_hint} {}", &text[..split], &text[split..]);
    }
    if lower.contains("hint:") || lower.contains("\"hint\":") {
        return text.to_string();
    }
    format!("{text}\nHint: {p_hint}")
}

fn block_text(b: &Value) -> Option<&str> {
    b.get("text").and_then(Value::as_str)
}

pub(crate) fn enrich_unknown_param_hint(
    tool: &str,
    args: &Value,
    perms: &PermissionSet,
    val: &mut Value,
) {
    if result_is_blocked(val) {
        return;
    }
    let Some(p_hint) = unknown_param_hint(tool, args, perms) else {
        return;
    };
    let Some(arr) = val.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    if arr.iter().any(|b| {
        block_text(b).is_some_and(|t| t.to_ascii_lowercase().contains("unknown parameter"))
    }) {
        return;
    }
    if let Some(rest) = arr
        .last()
        .and_then(block_text)
        .and_then(|t| t.strip_prefix("Hint: "))
        .map(str::to_string)
    {
        if let Some(obj) = arr.last_mut().and_then(Value::as_object_mut) {
            obj.insert("text".to_string(), json!(format!("Hint: {p_hint} {rest}")));
            return;
        }
    }
    let has_hint = arr.iter().any(|b| {
        block_text(b).is_some_and(|t| {
            let low = t.to_ascii_lowercase();
            low.contains("hint:") || low.contains("\"hint\":")
        })
    });
    if !has_hint {
        arr.push(json!({"type": "text", "text": format!("Hint: {p_hint}")}));
    }
}

#[cfg(test)]
#[path = "ergonomics_params_tests.rs"]
mod tests;
