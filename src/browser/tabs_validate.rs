use anyhow::{anyhow, Result};
use serde_json::{Map, Value};

pub(super) const DEFAULT_TAB_LIST_LIMIT: usize = 50;
const MAX_ALLOWED_LIMIT: u64 = 5_000;
const MAX_ALLOWED_WAIT_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct TabsRequest {
    pub(super) action: String,
    pub(super) visibility: Option<String>,
    pub(super) limit: usize,
    pub(super) wait_for_load: bool,
    pub(super) wait_ms: Option<u64>,
    pub(super) force: bool,
    pub(super) focused: Option<bool>,
    pub(super) active: Option<bool>,
    pub(super) all: bool,
    pub(super) url: Option<String>,
    pub(super) tab_id: Option<String>,
}

fn validate_optional_bool(obj: &Map<String, Value>, field: &str) -> Result<Option<bool>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(anyhow!("tabs '{field}' must be a boolean")),
    }
}

fn validate_optional_string(obj: &Map<String, Value>, field: &str) -> Result<Option<String>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(anyhow!("tabs '{field}' must be a string")),
    }
}

pub(super) fn validate_tabs_action(action: &str) -> Result<()> {
    match action {
        "list" | "open" | "navigate" | "focus" | "select" | "claim" | "release" | "close"
        | "finish" => Ok(()),
        other => Err(anyhow!(
            "unknown action '{other}'; use list, open, navigate, focus, select, claim, release, close, or finish"
        )),
    }
}

pub(super) fn validate_tabs_visibility(args: &Value) -> Result<Option<String>> {
    let raw = match args.get("visibility") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s.as_str(),
        Some(_) => {
            return Err(anyhow!(
                "visibility must be a string; use headless, background, or visible"
            ));
        }
    };
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "" => Ok(None),
        "headless" | "background" | "visible" => Ok(Some(norm)),
        other => Err(anyhow!(
            "unknown visibility '{other}'; use headless, background, or visible"
        )),
    }
}

pub(super) fn validate_tabs_request(args: &Value) -> Result<TabsRequest> {
    let Some(obj) = args.as_object() else {
        return Err(anyhow!("tabs params must be an object"));
    };
    let _ = super::super::validate_optional_transport(args, "tabs")?;
    let _ = super::super::validate_optional_profile(args, "tabs")?;

    let raw_url = validate_optional_string(obj, "url")?;
    let has_nonempty_url = raw_url.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_tab_id = match obj.get("tab_id") {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(v) => v.as_u64().is_some(),
    };
    let action = match obj.get("action") {
        None | Some(Value::Null) => {
            if has_nonempty_url {
                if has_tab_id {
                    "navigate".to_string()
                } else {
                    "open".to_string()
                }
            } else {
                "list".to_string()
            }
        }
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_ascii_lowercase(),
        Some(_) => return Err(anyhow!("tabs 'action' must be a non-empty string")),
    };
    validate_tabs_action(&action)?;
    let visibility = validate_tabs_visibility(args)?;

    let wait_for_load = validate_optional_bool(obj, "wait_for_load")?.unwrap_or(true);
    let force = validate_optional_bool(obj, "force")?.unwrap_or(false);
    let focused = validate_optional_bool(obj, "focused")?;
    let all = validate_optional_bool(obj, "all")?.unwrap_or(false);
    let active = validate_optional_bool(obj, "active")?;
    let _isolated_window = validate_optional_bool(obj, "isolated_window")?;
    let _current_window = validate_optional_bool(obj, "current_window")?;

    let limit = match obj.get("limit") {
        None | Some(Value::Null) => DEFAULT_TAB_LIST_LIMIT,
        Some(v) => match v.as_u64() {
            Some(n) if n <= MAX_ALLOWED_LIMIT => n as usize,
            _ => {
                return Err(anyhow!(
                    "tabs 'limit' must be an integer between 0 and {MAX_ALLOWED_LIMIT}"
                ));
            }
        },
    };

    let wait_ms = match obj.get("wait_ms") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) if n <= MAX_ALLOWED_WAIT_MS => Some(n),
            _ => {
                return Err(anyhow!(
                    "tabs 'wait_ms' must be an integer between 0 and {MAX_ALLOWED_WAIT_MS}"
                ));
            }
        },
    };

    if let Some(v) = obj.get("window_id").filter(|v| !v.is_null()) {
        if v.as_u64().is_none() {
            return Err(anyhow!("tabs 'window_id' must be a non-negative integer"));
        }
    }

    let _filter = validate_optional_string(obj, "filter")?;
    let _query = validate_optional_string(obj, "query")?;
    let _expected_url = validate_optional_string(obj, "expected_url")?;
    let _expected_title = validate_optional_string(obj, "expected_title")?;
    let _agent_id = validate_optional_string(obj, "agent_id")?;

    let tab_id = match obj.get("tab_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(v) => match v.as_u64() {
            Some(n) => Some(n.to_string()),
            None => {
                return Err(anyhow!(
                    "tabs 'tab_id' must be a non-empty string or non-negative integer"
                ));
            }
        },
    };

    let url = raw_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if action == "navigate" && url.is_none() {
        return Err(anyhow!("missing 'url' for navigate"));
    }

    Ok(TabsRequest {
        action,
        visibility,
        limit,
        wait_for_load,
        wait_ms,
        force,
        focused,
        active,
        all,
        url,
        tab_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserEngine;
    use serde_json::json;

    #[tokio::test]
    async fn validate_tabs_request_rejects_malformed_params_and_normalizes_valid_inputs() {
        let engine = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());

        for non_obj in [
            json!(null),
            json!([]),
            json!("list"),
            json!(42),
            json!(true),
        ] {
            let err = validate_tabs_request(&non_obj).expect_err("non-object params must fail");
            assert!(
                err.to_string().contains("tabs params must be an object"),
                "{err}"
            );
            let eng_err = engine
                .tabs(&non_obj)
                .await
                .expect_err("engine.tabs must fail fast on non-object params");
            assert!(
                eng_err
                    .to_string()
                    .contains("tabs params must be an object"),
                "{eng_err}"
            );
        }

        for (bad_args, expected_needle) in [
            (
                json!({"action": ""}),
                "tabs 'action' must be a non-empty string",
            ),
            (
                json!({"action": "   "}),
                "tabs 'action' must be a non-empty string",
            ),
            (
                json!({"action": 123}),
                "tabs 'action' must be a non-empty string",
            ),
            (json!({"action": "bogus"}), "unknown action 'bogus'"),
            (json!({"visibility": "popup"}), "unknown visibility 'popup'"),
            (json!({"visibility": true}), "visibility must be a string"),
            (
                json!({"wait_for_load": "true"}),
                "tabs 'wait_for_load' must be a boolean",
            ),
            (json!({"force": 1}), "tabs 'force' must be a boolean"),
            (
                json!({"focused": "yes"}),
                "tabs 'focused' must be a boolean",
            ),
            (json!({"all": "true"}), "tabs 'all' must be a boolean"),
            (json!({"active": 1}), "tabs 'active' must be a boolean"),
            (
                json!({"isolated_window": "true"}),
                "tabs 'isolated_window' must be a boolean",
            ),
            (
                json!({"current_window": 0}),
                "tabs 'current_window' must be a boolean",
            ),
            (
                json!({"limit": -1}),
                "tabs 'limit' must be an integer between 0 and 5000",
            ),
            (
                json!({"limit": 5001}),
                "tabs 'limit' must be an integer between 0 and 5000",
            ),
            (
                json!({"limit": 12.5}),
                "tabs 'limit' must be an integer between 0 and 5000",
            ),
            (
                json!({"limit": "10"}),
                "tabs 'limit' must be an integer between 0 and 5000",
            ),
            (
                json!({"wait_ms": -5}),
                "tabs 'wait_ms' must be an integer between 0 and 300000",
            ),
            (
                json!({"wait_ms": 300_001}),
                "tabs 'wait_ms' must be an integer between 0 and 300000",
            ),
            (
                json!({"wait_ms": 1.5}),
                "tabs 'wait_ms' must be an integer between 0 and 300000",
            ),
            (
                json!({"wait_ms": "1000"}),
                "tabs 'wait_ms' must be an integer between 0 and 300000",
            ),
            (
                json!({"window_id": -1}),
                "tabs 'window_id' must be a non-negative integer",
            ),
            (
                json!({"window_id": 1.2}),
                "tabs 'window_id' must be a non-negative integer",
            ),
            (
                json!({"window_id": "1"}),
                "tabs 'window_id' must be a non-negative integer",
            ),
            (json!({"filter": 123}), "tabs 'filter' must be a string"),
            (json!({"query": ["a"]}), "tabs 'query' must be a string"),
            (
                json!({"expected_url": 42}),
                "tabs 'expected_url' must be a string",
            ),
            (
                json!({"expected_title": true}),
                "tabs 'expected_title' must be a string",
            ),
            (json!({"url": 99}), "tabs 'url' must be a string"),
            (json!({"agent_id": 7}), "tabs 'agent_id' must be a string"),
            (
                json!({"tab_id": ""}),
                "tabs 'tab_id' must be a non-empty string or non-negative integer",
            ),
            (
                json!({"tab_id": "   "}),
                "tabs 'tab_id' must be a non-empty string or non-negative integer",
            ),
            (
                json!({"tab_id": -1}),
                "tabs 'tab_id' must be a non-empty string or non-negative integer",
            ),
            (
                json!({"tab_id": 1.5}),
                "tabs 'tab_id' must be a non-empty string or non-negative integer",
            ),
            (
                json!({"tab_id": true}),
                "tabs 'tab_id' must be a non-empty string or non-negative integer",
            ),
            (json!({"action": "navigate"}), "missing 'url' for navigate"),
            (
                json!({"action": "navigate", "url": "   "}),
                "missing 'url' for navigate",
            ),
        ] {
            let err = validate_tabs_request(&bad_args)
                .expect_err(&format!("expected error for {bad_args}"));
            assert!(
                err.to_string().contains(expected_needle),
                "for {bad_args}, expected '{expected_needle}' in '{err}'"
            );
            let mut ext_args = bad_args.clone();
            if let Some(obj) = ext_args.as_object_mut() {
                obj.insert("transport".to_string(), json!("extension"));
            }
            let eng_err = engine
                .tabs(&ext_args)
                .await
                .expect_err(&format!("engine.tabs should fail fast for {ext_args}"));
            assert!(
                eng_err.to_string().contains(expected_needle),
                "for {ext_args}, expected '{expected_needle}' in '{eng_err}'"
            );
        }

        let def = validate_tabs_request(&json!({})).expect("empty object should use defaults");
        assert_eq!(def.action, "list");
        assert_eq!(def.visibility, None);
        assert_eq!(def.limit, 50);
        assert!(def.wait_for_load);
        assert_eq!(def.wait_ms, None);
        assert!(!def.force);
        assert_eq!(def.focused, None);
        assert!(!def.all);
        assert_eq!(def.url, None);
        assert_eq!(def.tab_id, None);

        let norm = validate_tabs_request(&json!({
            "action": "  NAVIGATE  ",
            "url": "  https://example.com/path  ",
            "visibility": "  HEADLESS ",
            "tab_id": 42,
            "limit": 0,
            "wait_ms": 300_000,
            "window_id": 7,
            "wait_for_load": false,
            "force": true,
            "focused": true,
            "all": false,
            "active": true,
            "isolated_window": true,
            "current_window": false,
            "filter": "docs",
            "query": "plan",
            "expected_url": "example.com",
            "expected_title": "Home",
            "agent_id": "agent-1",
        }))
        .expect("valid normalized request should succeed");
        assert_eq!(norm.action, "navigate");
        assert_eq!(norm.url.as_deref(), Some("https://example.com/path"));
        assert_eq!(norm.visibility.as_deref(), Some("headless"));
        assert_eq!(norm.tab_id.as_deref(), Some("42"));
        assert_eq!(norm.limit, 0);
        assert_eq!(norm.wait_ms, Some(300_000));
        assert!(!norm.wait_for_load);
        assert!(norm.force);
        assert_eq!(norm.focused, Some(true));
        assert!(!norm.all);

        // Parameter inference when action is omitted: url -> open, url + tab_id -> navigate
        let inferred_open = validate_tabs_request(&json!({"url": "https://example.com"}))
            .expect("omitted action with url should infer open");
        assert_eq!(inferred_open.action, "open");
        assert_eq!(inferred_open.url.as_deref(), Some("https://example.com"));

        let inferred_nav =
            validate_tabs_request(&json!({"url": "https://example.com", "tab_id": "42"}))
                .expect("omitted action with url and tab_id should infer navigate");
        assert_eq!(inferred_nav.action, "navigate");
        assert_eq!(inferred_nav.tab_id.as_deref(), Some("42"));
    }
}
