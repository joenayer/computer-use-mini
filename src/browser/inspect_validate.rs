use anyhow::{anyhow, Result};
use serde_json::{Map, Value};

use super::fetch;

const DEFAULT_MAX_CHARS: u64 = 24_000;
const MAX_ALLOWED_CHARS: u64 = 1_000_000;
const DEFAULT_EVENTS_LIMIT: usize = 50;
const DEFAULT_DOWNLOADS_LIMIT: usize = 10;
const MAX_ALLOWED_LIMIT: u64 = 5_000;
const MAX_ALLOWED_TIMEOUT_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct InspectRequest {
    pub(super) mode: String,
    pub(super) bypass_sw: bool,
    pub(super) clear: bool,
    pub(super) confirm_destructive: bool,
    pub(super) max_chars: u64,
    pub(super) limit: usize,
    pub(super) filter_lc: String,
    pub(super) domain: Option<String>,
    pub(super) fast_fetch_url: Option<String>,
    pub(super) fast_fetch_urls: Option<Vec<String>>,
    pub(super) set_cookies: Option<Vec<Value>>,
    pub(super) source_profile: String,
    pub(super) output_path: Option<String>,
}

fn validate_optional_bool(obj: &Map<String, Value>, field: &str) -> Result<bool> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(anyhow!("inspect '{field}' must be a boolean")),
    }
}

fn validate_optional_string(obj: &Map<String, Value>, field: &str) -> Result<Option<String>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(anyhow!("inspect '{field}' must be a string")),
    }
}

pub(super) fn validate_inspect_request(args: &Value) -> Result<InspectRequest> {
    let Some(obj) = args.as_object() else {
        return Err(anyhow!("inspect params must be an object"));
    };
    let _ = super::super::validate_optional_transport(args, "inspect")?;
    let _ = super::super::validate_optional_profile(args, "inspect")?;
    let _ = super::super::validate_optional_tab_id(args, "inspect")?;
    super::super::validate_optional_agent_id(args, "inspect")?;

    let mode = match obj.get("mode") {
        None | Some(Value::Null) => "text".to_string(),
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_ascii_lowercase(),
        Some(_) => return Err(anyhow!("inspect 'mode' must be a non-empty string")),
    };
    if !matches!(
        mode.as_str(),
        "text"
            | "fast_fetch"
            | "downloads"
            | "wait_download"
            | "console"
            | "network"
            | "cookies"
            | "set_cookies"
            | "sync_cookies"
            | "perf"
            | "pdf"
            | "youtube_transcript"
            | "workspace_export"
            | "webmcp"
    ) {
        return Err(anyhow!(
            "unknown inspect mode '{mode}'; use text, fast_fetch, downloads, wait_download, console, network, cookies, set_cookies, sync_cookies, perf, pdf, youtube_transcript, workspace_export, or webmcp"
        ));
    }

    let bypass_sw = validate_optional_bool(obj, "bypass_sw")?;
    let clear = validate_optional_bool(obj, "clear")?;
    let _all = validate_optional_bool(obj, "all")?;
    let confirm_destructive = validate_optional_bool(obj, "confirm_destructive")?;

    let max_chars = match obj.get("max_chars") {
        None | Some(Value::Null) => DEFAULT_MAX_CHARS,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=MAX_ALLOWED_CHARS).contains(&n) => n,
            _ => {
                return Err(anyhow!(
                    "inspect 'max_chars' must be an integer between 1 and {MAX_ALLOWED_CHARS}"
                ));
            }
        },
    };

    let default_limit = if matches!(mode.as_str(), "downloads" | "wait_download") {
        DEFAULT_DOWNLOADS_LIMIT
    } else {
        DEFAULT_EVENTS_LIMIT
    };
    let limit = match obj.get("limit") {
        None | Some(Value::Null) => default_limit,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=MAX_ALLOWED_LIMIT).contains(&n) => n as usize,
            _ => {
                return Err(anyhow!(
                    "inspect 'limit' must be an integer between 1 and {MAX_ALLOWED_LIMIT}"
                ));
            }
        },
    };

    if let Some(v) = obj.get("timeout_ms").filter(|v| !v.is_null()) {
        match v.as_u64() {
            Some(n) if n <= MAX_ALLOWED_TIMEOUT_MS => {}
            _ => {
                return Err(anyhow!(
                    "inspect 'timeout_ms' must be an integer between 0 and {MAX_ALLOWED_TIMEOUT_MS}"
                ));
            }
        }
    }

    if let Some(v) = obj.get("since_ms").filter(|v| !v.is_null()) {
        if v.as_u64().is_none() {
            return Err(anyhow!("inspect 'since_ms' must be a non-negative integer"));
        }
    }

    let filter = validate_optional_string(obj, "filter")?;
    let domain = validate_optional_string(obj, "domain")?;
    let url = validate_optional_string(obj, "url")?;
    let _dir = validate_optional_string(obj, "dir")?;
    let _filename_contains = validate_optional_string(obj, "filename_contains")?;

    let mut fast_fetch_url = None;
    let mut fast_fetch_urls = None;
    if mode == "fast_fetch" {
        if let Some(raw_urls) = obj.get("urls").filter(|v| !v.is_null()) {
            let Some(arr) = raw_urls.as_array() else {
                return Err(anyhow!(
                    "inspect 'urls' must be an array of non-empty strings"
                ));
            };
            if arr.is_empty() {
                return Err(anyhow!("'urls' array is empty for mode='fast_fetch'"));
            }
            let mut out = Vec::with_capacity(arr.len().min(fetch::MAX_FAST_FETCH_URLS));
            for item in arr {
                let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(anyhow!(
                        "inspect 'urls' must be an array of non-empty strings"
                    ));
                };
                if out.len() < fetch::MAX_FAST_FETCH_URLS {
                    out.push(s.to_string());
                }
            }
            fast_fetch_urls = Some(out);
        } else {
            let Some(raw_url) = url.as_deref() else {
                return Err(anyhow!("missing 'url' or 'urls' for mode='fast_fetch'"));
            };
            let trimmed = raw_url.trim();
            if trimmed.is_empty() {
                return Err(anyhow!(
                    "inspect 'url' must be a non-empty string for mode='fast_fetch'"
                ));
            }
            fast_fetch_url = Some(trimmed.to_string());
        }
    }

    let set_cookies = if mode == "set_cookies" {
        let Some(arr) = obj.get("cookies").and_then(|v| v.as_array()) else {
            return Err(anyhow!("missing 'cookies' array for mode='set_cookies'"));
        };
        if !arr.iter().all(Value::is_object) {
            return Err(anyhow!("inspect 'cookies' entries must be objects"));
        }
        Some(arr.clone())
    } else {
        None
    };

    let source_profile = if mode == "sync_cookies" {
        let raw = match obj.get("source_profile") {
            None | Some(Value::Null) => "user".to_string(),
            Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
            Some(_) => return Err(anyhow!("inspect 'source_profile' must be a string")),
        };
        if !matches!(raw.as_str(), "user" | "agent") {
            return Err(anyhow!("unknown source_profile '{raw}'; use user or agent"));
        }
        raw
    } else {
        "user".to_string()
    };

    let output_path = if mode == "pdf" {
        match obj.get("output_path") {
            None | Some(Value::Null) => {
                return Err(anyhow!("missing 'output_path' for mode='pdf'"));
            }
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err(anyhow!("inspect 'output_path' must be a non-empty string")),
        }
    } else {
        None
    };

    Ok(InspectRequest {
        mode,
        bypass_sw,
        clear,
        confirm_destructive,
        max_chars,
        limit,
        filter_lc: filter.unwrap_or_default().trim().to_ascii_lowercase(),
        domain,
        fast_fetch_url,
        fast_fetch_urls,
        set_cookies,
        source_profile,
        output_path,
    })
}
