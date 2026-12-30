use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

pub(in crate::mcp) const MAX_INTERPOLATED_BYTES: usize = 256 * 1024;
pub(in crate::mcp) const MAX_INTERPOLATE_DEPTH: usize = 32;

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

pub(in crate::mcp) fn interpolate_value(v: &Value, ctx: &HashMap<String, Value>) -> Value {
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

pub(in crate::mcp) fn value_contains_step_template(v: &Value) -> bool {
    value_contains_step_template_depth(v, 0)
}

fn value_contains_step_template_depth(v: &Value, depth: usize) -> bool {
    if depth >= MAX_INTERPOLATE_DEPTH {
        return false;
    }
    match v {
        Value::String(s) => s.contains("${{steps."),
        Value::Array(arr) => arr
            .iter()
            .any(|x| value_contains_step_template_depth(x, depth + 1)),
        Value::Object(map) => map
            .values()
            .any(|x| value_contains_step_template_depth(x, depth + 1)),
        _ => false,
    }
}
