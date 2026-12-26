use anyhow::{anyhow, Result};
use serde_json::Value;

pub(super) fn opt_bool(args: &Value, key: &str, default: bool, tool: &str) -> Result<bool> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a boolean")),
    }
}

pub(super) fn opt_u64(args: &Value, key: &str, default: u64, tool: &str) -> Result<u64> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| anyhow!("{tool} '{key}' must be a non-negative integer")),
    }
}

pub(super) fn opt_i64(args: &Value, key: &str, default: i64, tool: &str) -> Result<i64> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_i64()
            .ok_or_else(|| anyhow!("{tool} '{key}' must be an integer")),
    }
}

pub(super) fn opt_str<'a>(args: &'a Value, key: &str, tool: &str) -> Result<Option<&'a str>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a string")),
    }
}

pub(super) fn opt_nonempty_str<'a>(
    args: &'a Value,
    key: &str,
    tool: &str,
) -> Result<Option<&'a str>> {
    match opt_str(args, key, tool)? {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Err(anyhow!("{tool} '{key}' must be a non-empty string")),
        Some(s) => Ok(Some(s)),
    }
}

pub(super) fn req_nonempty_str<'a>(args: &'a Value, key: &str, tool: &str) -> Result<&'a str> {
    match args.get(key) {
        None | Some(Value::Null) => Err(anyhow!("missing '{key}'")),
        Some(Value::String(s)) if s.trim().is_empty() => {
            Err(anyhow!("{tool} '{key}' must be a non-empty string"))
        }
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a string")),
    }
}

pub(super) fn opt_nonempty_string_array(
    args: &Value,
    key: &str,
    tool: &str,
) -> Result<Option<Vec<String>>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                match item.as_str() {
                    Some(s) if !s.trim().is_empty() => out.push(s.to_string()),
                    _ => {
                        return Err(anyhow!("{tool} '{key}[{idx}]' must be a non-empty string"));
                    }
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(anyhow!("{tool} '{key}' must be an array of strings")),
    }
}
