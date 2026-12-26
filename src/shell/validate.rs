use anyhow::{anyhow, Result};
use serde_json::Value;

pub(super) fn parse_optional_bool(args: &Value, tool: &str, field: &str) -> Result<bool> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(anyhow!("{tool} '{field}' must be a boolean")),
    }
}

pub(super) fn parse_optional_u64(args: &Value, tool: &str, field: &str) -> Result<Option<u64>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow!("{tool} '{field}' must be a non-negative integer")),
    }
}

pub(super) fn parse_optional_u32(args: &Value, tool: &str, field: &str) -> Result<Option<u32>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let Some(n) = v.as_u64() else {
                return Err(anyhow!("{tool} '{field}' must be a non-negative integer"));
            };
            let val =
                u32::try_from(n).map_err(|_| anyhow!("invalid {field} {n}: exceeds u32::MAX"))?;
            Ok(Some(val))
        }
    }
}

pub(super) fn parse_optional_str<'a>(
    args: &'a Value,
    tool: &str,
    field: &str,
) -> Result<Option<&'a str>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| anyhow!("{tool} '{field}' must be a string")),
    }
}

pub(super) fn parse_optional_nonempty_str<'a>(
    args: &'a Value,
    tool: &str,
    field: &str,
) -> Result<Option<&'a str>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_str() {
            Some(s) if !s.trim().is_empty() => Ok(Some(s)),
            _ => Err(anyhow!("{tool} '{field}' must be a non-empty string")),
        },
    }
}

pub(super) fn parse_required_nonempty_str<'a>(
    args: &'a Value,
    tool: &str,
    field: &str,
) -> Result<&'a str> {
    match args.get(field) {
        None | Some(Value::Null) => Err(anyhow!("missing '{field}'")),
        Some(v) => match v.as_str() {
            Some(s) if !s.trim().is_empty() => Ok(s),
            _ => Err(anyhow!("{tool} '{field}' must be a non-empty string")),
        },
    }
}

pub(super) fn parse_shell_env(args: &Value) -> Result<Vec<(String, String)>> {
    match args.get("env") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(map)) => {
            let mut pairs = Vec::with_capacity(map.len());
            for (k, v) in map {
                if k.is_empty() || k.contains('=') || k.contains('\0') || k.contains(',') {
                    return Err(anyhow!(
                        "shell_exec 'env' contains invalid variable name '{k}'"
                    ));
                }
                let Some(val) = v.as_str() else {
                    return Err(anyhow!("shell_exec 'env.{k}' must be a string"));
                };
                if val.contains('\0') {
                    return Err(anyhow!("shell_exec 'env.{k}' must not contain NUL bytes"));
                }
                pairs.push((k.clone(), val.to_string()));
            }
            Ok(pairs)
        }
        Some(_) => Err(anyhow!("shell_exec 'env' must be an object")),
    }
}

pub(super) fn parse_pty_read_mode(args: &Value) -> Result<&'static str> {
    match args.get("read_mode") {
        None | Some(Value::Null) => Ok("new"),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "new" => Ok("new"),
            "all" => Ok("all"),
            "tail" => Ok("tail"),
            _ => Err(anyhow!("pty_io 'read_mode' must be one of: new, all, tail")),
        },
        Some(_) => Err(anyhow!("pty_io 'read_mode' must be one of: new, all, tail")),
    }
}
