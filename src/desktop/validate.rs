use anyhow::{anyhow, Result};
use serde_json::Value;

pub(super) fn opt_bool(args: &Value, key: &str, default: bool, tool: &str) -> Result<bool> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(anyhow!("{tool} '{key}' must be a boolean")),
    }
}

pub(super) fn opt_bool_opt(args: &Value, key: &str, tool: &str) -> Result<Option<bool>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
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

pub(super) fn opt_u64_opt(args: &Value, key: &str, tool: &str) -> Result<Option<u64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow!("{tool} '{key}' must be a non-negative integer")),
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

pub(super) fn opt_object(args: &Value, key: &str, tool: &str) -> Result<Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Value::Object(serde_json::Map::new())),
        Some(v @ Value::Object(_)) => Ok(v.clone()),
        Some(_) => Err(anyhow!("{tool} '{key}' must be an object")),
    }
}

pub(super) fn opt_finite_number(args: &Value, key: &str, tool: &str) -> Result<Option<f64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_f64()
            .filter(|f| f.is_finite())
            .map(Some)
            .ok_or_else(|| anyhow!("{tool} '{key}' must be a finite number")),
    }
}

pub(super) fn opt_window_id(args: &Value, key: &str, tool: &str) -> Result<()> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(()),
        Some(v) if v.as_u64().is_some() => Ok(()),
        Some(_) => Err(anyhow!(
            "{tool} '{key}' must be a non-empty string or non-negative integer"
        )),
    }
}
