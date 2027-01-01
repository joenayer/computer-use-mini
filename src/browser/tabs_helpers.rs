use super::validate::DEFAULT_TAB_LIST_LIMIT;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const TAB_CLAIM_MISMATCH_HINT: &str = "Hint: Call browser_tabs(action=\"list\", filter=\"...\") to locate the right tab, pass force=true to reclaim anyway, or use browser_tabs(action=\"open\") to open an isolated tab.";

pub(super) struct TabListResult {
    pub(super) tabs: Vec<Value>,
    pub(super) total_tabs: usize,
    pub(super) matching_tabs: usize,
    pub(super) filtered: bool,
    pub(super) truncated: bool,
}

fn resolve_tab_list_filter(args: &Value) -> Option<String> {
    for key in ["filter", "query"] {
        if let Some(s) = args.get(key).and_then(|v| v.as_str()).map(str::trim) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn resolve_tab_list_limit(args: &Value) -> usize {
    args.get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(DEFAULT_TAB_LIST_LIMIT)
}

pub(super) fn apply_tab_list_filter_and_limit(tabs: Vec<Value>, args: &Value) -> TabListResult {
    let total_tabs = tabs.len();
    let filter = resolve_tab_list_filter(args);
    let filtered = filter.is_some();
    let limit = resolve_tab_list_limit(args);

    let mut matched = if let Some(ref needle) = filter {
        let lower = needle.to_ascii_lowercase();
        tabs.into_iter()
            .filter(|t| {
                let title = t.get("title").and_then(|v| v.as_str()).unwrap_or_default();
                let url = t.get("url").and_then(|v| v.as_str()).unwrap_or_default();
                title.to_ascii_lowercase().contains(&lower)
                    || url.to_ascii_lowercase().contains(&lower)
            })
            .collect()
    } else {
        tabs
    };

    let matching_tabs = matched.len();
    let truncated = limit > 0 && matching_tabs > limit;
    if truncated {
        matched.truncate(limit);
    }

    TabListResult {
        tabs: matched,
        total_tabs,
        matching_tabs,
        filtered,
        truncated,
    }
}

pub(super) fn build_tab_list_response(
    mut base: serde_json::Map<String, Value>,
    res: TabListResult,
) -> Value {
    let returned_tabs = res.tabs.len();
    base.insert("count".to_string(), json!(returned_tabs));
    base.insert("tabs".to_string(), Value::Array(res.tabs));
    if res.filtered || res.truncated {
        base.insert("total_tabs".to_string(), json!(res.total_tabs));
        base.insert("returned_tabs".to_string(), json!(returned_tabs));
        base.insert("filtered".to_string(), json!(res.filtered));
        base.insert("truncated".to_string(), json!(res.truncated));
        if res.truncated {
            let noun = if res.filtered {
                "matching tabs"
            } else {
                "tabs"
            };
            base.insert(
                "hint".to_string(),
                json!(format!(
                    "Showing {returned_tabs} of {} {noun}. Pass filter/query to narrow or limit=0 for all.",
                    res.matching_tabs
                )),
            );
        }
    }
    Value::Object(base)
}

/// Fail-closed verification for `expected_url` / `expected_title` on tab claim/select/focus.
/// Returns `Ok(true)` if at least one expectation was provided and matched, `Ok(false)` if none
/// were provided (or `force: true` bypassed verification), or an error with an actionable recovery
/// hint if the live tab URL/title does not match.
pub(super) fn verify_tab_claim(
    tab_id: &str,
    actual_url: &str,
    actual_title: &str,
    args: &Value,
) -> Result<bool> {
    if args.get("force").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Ok(false);
    }
    let expected_url = args
        .get("expected_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expected_title = args
        .get("expected_title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(exp_url) = expected_url {
        if !actual_url
            .to_ascii_lowercase()
            .contains(&exp_url.to_ascii_lowercase())
        {
            return Err(anyhow!(
                "Tab claim mismatch (tab_id={tab_id}): expected_url \"{exp_url}\" did not match actual url \"{actual_url}\". {TAB_CLAIM_MISMATCH_HINT}"
            ));
        }
    }
    if let Some(exp_title) = expected_title {
        if !actual_title
            .to_ascii_lowercase()
            .contains(&exp_title.to_ascii_lowercase())
        {
            return Err(anyhow!(
                "Tab claim mismatch (tab_id={tab_id}): expected_title \"{exp_title}\" did not match actual title \"{actual_title}\". {TAB_CLAIM_MISMATCH_HINT}"
            ));
        }
    }
    Ok(expected_url.is_some() || expected_title.is_some())
}

pub(super) fn tabs_navigate_dialog_blocked(base: Value, url: &str, dlg: Option<&Value>) -> Value {
    let mut out = super::super::build_dialog_blocked_payload(base, dlg, false);
    out["navigated"] = json!(false);
    out["url"] = json!(url);
    out
}

pub(super) fn classify_tabs_open_navigate_result(
    res: &Value,
    fallback_dlg: Option<&Value>,
) -> (Option<Value>, Option<String>) {
    if super::super::act_cdp_classify::is_dialog_opened(res) {
        let dlg = super::super::act_cdp_classify::dialog_opened_metadata(res, fallback_dlg)
            .cloned()
            .unwrap_or_else(|| json!({}));
        return (Some(dlg), None);
    }
    let nav_err = res
        .get("errorText")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (None, nav_err)
}

pub(super) fn apply_tabs_open_dialog_overlay(out: Value, dlg: Option<&Value>) -> Value {
    super::super::build_dialog_blocked_payload(out, dlg, false)
}

pub(super) fn format_tabs_navigate_response(
    mut base: Value,
    url: &str,
    res: &Value,
    fallback_dlg: Option<&Value>,
) -> Value {
    if super::super::act_cdp_classify::is_dialog_opened(res) {
        let dlg = super::super::act_cdp_classify::dialog_opened_metadata(res, fallback_dlg);
        return tabs_navigate_dialog_blocked(base, url, dlg);
    }
    let nav_err = res
        .get("errorText")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    base["navigated"] = json!(nav_err.is_none());
    base["url"] = json!(url);
    base["frame_id"] = res.get("frameId").cloned().unwrap_or(Value::Null);
    if let Some(err_str) = nav_err {
        base["nav_error"] = json!(err_str);
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_tab_claim_passes_and_fails_closed() {
        let ok_none = verify_tab_claim("42", "https://example.com", "Example", &json!({}));
        assert!(matches!(ok_none, Ok(false)));

        let ok_match = verify_tab_claim(
            "42",
            "https://docs.google.com/document/d/abc123/edit",
            "Q4 Plan - Google Docs",
            &json!({"expected_url": "docs.google.com/document/d/abc123", "expected_title": "q4 plan"}),
        );
        assert!(matches!(ok_match, Ok(true)));

        let err_url = verify_tab_claim(
            "42",
            "https://other.example.com",
            "Q4 Plan",
            &json!({"expected_url": "docs.google.com"}),
        );
        let url_msg = err_url.expect_err("expected url mismatch").to_string();
        assert!(url_msg.contains("Tab claim mismatch"));
        assert!(url_msg.contains("Hint:"));
        assert!(url_msg.contains("force=true"));

        let err_title = verify_tab_claim(
            "42",
            "https://docs.google.com/document/d/abc123/edit",
            "Wrong Page",
            &json!({"expected_title": "Q4 Plan"}),
        );
        let title_msg = err_title.expect_err("expected title mismatch").to_string();
        assert!(title_msg.contains("Tab claim mismatch"));
        assert!(title_msg.contains("Hint:"));
        assert!(title_msg.contains("browser_tabs(action=\"open\")"));

        let ok_forced = verify_tab_claim(
            "42",
            "https://other.example.com",
            "Wrong Page",
            &json!({"expected_url": "docs.google.com", "force": true}),
        );
        assert!(matches!(ok_forced, Ok(false)));
    }

    fn sample_tabs() -> Vec<Value> {
        vec![
            json!({"tab_id": "1", "title": "GitHub - Issues", "url": "https://github.com/org/repo/issues"}),
            json!({"tab_id": "2", "title": "Q4 Plan - Google Docs", "url": "https://docs.google.com/document/d/abc"}),
            json!({"tab_id": "3", "title": "Billing Dashboard", "url": "https://console.example.com/billing"}),
            json!({"tab_id": "4", "title": "Pull Requests", "url": "https://github.com/org/repo/pulls"}),
            json!({"tab_id": "5", "title": "Rust API Docs", "url": "https://docs.rs/serde/latest"}),
        ]
    }

    #[test]
    fn tab_list_unfiltered_within_limit_is_passthrough() {
        let res = apply_tab_list_filter_and_limit(sample_tabs(), &json!({}));
        let out = build_tab_list_response(serde_json::Map::new(), res);
        assert_eq!(out["count"], 5);
        assert_eq!(out["tabs"].as_array().map(Vec::len), Some(5));
        assert!(out.get("filtered").is_none());
        assert!(out.get("truncated").is_none());
        assert!(out.get("hint").is_none());

        // Blank/whitespace filter is treated as unfiltered
        let res_blank = apply_tab_list_filter_and_limit(sample_tabs(), &json!({"filter": "   "}));
        let out_blank = build_tab_list_response(serde_json::Map::new(), res_blank);
        assert_eq!(out_blank["count"], 5);
        assert!(out_blank.get("filtered").is_none());
    }

    #[test]
    fn tab_list_filter_and_query_match_title_and_url_case_insensitively() {
        // Match by URL via `filter`
        let res_url =
            apply_tab_list_filter_and_limit(sample_tabs(), &json!({"filter": "GITHUB.COM"}));
        let out_url = build_tab_list_response(serde_json::Map::new(), res_url);
        assert_eq!(out_url["count"], 2);
        assert_eq!(out_url["total_tabs"], 5);
        assert_eq!(out_url["returned_tabs"], 2);
        assert_eq!(out_url["filtered"], true);
        assert_eq!(out_url["truncated"], false);
        assert!(out_url.get("hint").is_none());

        // Match by title or URL via `query` alias ("docs" matches tab 2 title+url and tab 5 title+url)
        let res_query =
            apply_tab_list_filter_and_limit(sample_tabs(), &json!({"query": "  DoCs  "}));
        let out_query = build_tab_list_response(serde_json::Map::new(), res_query);
        assert_eq!(out_query["count"], 2);
        assert_eq!(out_query["total_tabs"], 5);
        assert_eq!(out_query["returned_tabs"], 2);
        assert_eq!(out_query["filtered"], true);
        assert_eq!(out_query["truncated"], false);
    }

    #[test]
    fn tab_list_limit_truncation_and_unlimited_zero() {
        // Unfiltered with limit=2 truncates 5 -> 2 with hint
        let res_lim = apply_tab_list_filter_and_limit(sample_tabs(), &json!({"limit": 2}));
        let out_lim = build_tab_list_response(serde_json::Map::new(), res_lim);
        assert_eq!(out_lim["count"], 2);
        assert_eq!(out_lim["total_tabs"], 5);
        assert_eq!(out_lim["returned_tabs"], 2);
        assert_eq!(out_lim["filtered"], false);
        assert_eq!(out_lim["truncated"], true);
        let hint = out_lim["hint"].as_str().unwrap_or_default();
        assert!(hint.contains("Showing 2 of 5"));
        assert!(hint.contains("limit=0"));

        // Filtered + limit=1 truncates 2 matching -> 1 with hint
        let res_both = apply_tab_list_filter_and_limit(
            sample_tabs(),
            &json!({"filter": "github", "limit": 1}),
        );
        let out_both = build_tab_list_response(serde_json::Map::new(), res_both);
        assert_eq!(out_both["count"], 1);
        assert_eq!(out_both["total_tabs"], 5);
        assert_eq!(out_both["returned_tabs"], 1);
        assert_eq!(out_both["filtered"], true);
        assert_eq!(out_both["truncated"], true);
        let both_hint = out_both["hint"].as_str().unwrap_or_default();
        assert!(both_hint.contains("Showing 1 of 2 matching tabs"));

        // limit=0 means unlimited even when tab count exceeds default 50
        let many: Vec<Value> = (0..60)
            .map(|i| json!({"tab_id": i.to_string(), "title": format!("Tab {i}"), "url": format!("https://example.com/{i}")}))
            .collect();
        let res_unlim = apply_tab_list_filter_and_limit(many.clone(), &json!({"limit": 0}));
        let out_unlim = build_tab_list_response(serde_json::Map::new(), res_unlim);
        assert_eq!(out_unlim["count"], 60);
        assert!(out_unlim.get("truncated").is_none());

        // Default limit=50 truncates 60 -> 50
        let res_def = apply_tab_list_filter_and_limit(many, &json!({}));
        let out_def = build_tab_list_response(serde_json::Map::new(), res_def);
        assert_eq!(out_def["count"], 50);
        assert_eq!(out_def["total_tabs"], 60);
        assert_eq!(out_def["returned_tabs"], 50);
        assert_eq!(out_def["filtered"], false);
        assert_eq!(out_def["truncated"], true);
    }

    #[test]
    fn tabs_navigate_cdp_response_handles_dialog_error_and_success() {
        let base =
            json!({"profile": "user", "attach_mode": "cdp", "cdp_port": 9222, "tab_id": "t1"});

        let dlg = format_tabs_navigate_response(
            base.clone(),
            "https://example.com/a",
            &json!({
                "dialog_opened": {"type": "beforeunload", "message": "Unsaved changes"},
                "errorText": "net::ERR_ABORTED"
            }),
            None,
        );
        assert_eq!(dlg["blocked_by_dialog"], true);
        assert_eq!(dlg["navigated"], false);
        assert_eq!(dlg["dialog_type"], "beforeunload");
        assert_eq!(dlg["dialog_message"], "Unsaved changes");
        assert_eq!(dlg["pending_dialog"]["type"], "beforeunload");
        assert!(dlg["hint"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(dlg["url"], "https://example.com/a");
        assert!(dlg.get("nav_error").is_none());

        let err = format_tabs_navigate_response(
            base.clone(),
            "https://bad.invalid",
            &json!({"frameId": "F2", "errorText": "net::ERR_CONNECTION_REFUSED"}),
            None,
        );
        assert_eq!(err["navigated"], false);
        assert_eq!(err["nav_error"], "net::ERR_CONNECTION_REFUSED");
        assert_eq!(err["frame_id"], "F2");
        assert!(err.get("blocked_by_dialog").is_none());

        for ok_payload in [
            json!({"frameId": "F3", "dialog_opened": null, "errorText": ""}),
            json!({"frameId": "F3", "errorText": "   "}),
        ] {
            let ok = format_tabs_navigate_response(
                base.clone(),
                "https://example.com/ok",
                &ok_payload,
                None,
            );
            assert_eq!(ok["navigated"], true);
            assert_eq!(ok["frame_id"], "F3");
            assert_eq!(ok["url"], "https://example.com/ok");
            assert!(ok.get("nav_error").is_none());
            assert!(ok.get("blocked_by_dialog").is_none());
        }
    }

    #[test]
    fn tabs_open_navigate_result_classifies_dialog_error_and_success() {
        let (dlg, err) = classify_tabs_open_navigate_result(
            &json!({
                "dialog_opened": {"type": "alert", "message": "Welcome!"},
                "errorText": "net::ERR_ABORTED"
            }),
            None,
        );
        assert_eq!(dlg.as_ref().and_then(|d| d["type"].as_str()), Some("alert"));
        assert!(err.is_none());

        let (dlg_err, nav_err) = classify_tabs_open_navigate_result(
            &json!({
                "frameId": "F1",
                "errorText": "  net::ERR_NAME_NOT_RESOLVED  "
            }),
            None,
        );
        assert!(dlg_err.is_none());
        assert_eq!(nav_err.as_deref(), Some("net::ERR_NAME_NOT_RESOLVED"));

        for clean in [
            json!({"frameId": "F2"}),
            json!({"frameId": "F2", "dialog_opened": null, "errorText": null}),
            json!({"frameId": "F2", "errorText": "   "}),
        ] {
            let (d, e) = classify_tabs_open_navigate_result(&clean, None);
            assert!(d.is_none(), "expected no dialog for {clean}");
            assert!(e.is_none(), "expected no nav_error for {clean}");
        }
    }

    #[test]
    fn tabs_open_dialog_overlay_preserves_open_fields_and_dialog_metadata() {
        let base = json!({
            "opened": true,
            "opened_by_agent": true,
            "tab_id": "t9",
            "url": "https://example.com/modal",
            "cleanup_hint": "Close this tab when done"
        });
        let dlg = json!({"type": "confirm", "message": "Continue?"});
        let out = apply_tabs_open_dialog_overlay(base, Some(&dlg));
        assert_eq!(out["opened"], true);
        assert_eq!(out["opened_by_agent"], true);
        assert_eq!(out["tab_id"], "t9");
        assert_eq!(out["url"], "https://example.com/modal");
        assert_eq!(out["cleanup_hint"], "Close this tab when done");
        assert_eq!(out["blocked_by_dialog"], true);
        assert_eq!(out["dialog_type"], "confirm");
        assert_eq!(out["dialog_message"], "Continue?");
        assert_eq!(out["pending_dialog"]["type"], "confirm");
        assert!(out["hint"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn tabs_navigate_helpers_ignore_dialog_opened_false_and_normalize_bool_true() {
        let (dlg, nav_err) = classify_tabs_open_navigate_result(
            &json!({
                "frameId": "F3",
                "dialog_opened": false
            }),
            None,
        );
        assert!(
            dlg.is_none(),
            "dialog_opened=false must not classify as dialog"
        );
        assert!(nav_err.is_none());

        let base = json!({"profile": "user", "tab_id": "t9"});
        let clean = format_tabs_navigate_response(
            base.clone(),
            "https://example.com",
            &json!({"frameId": "F3", "dialog_opened": false}),
            None,
        );
        assert_eq!(clean["navigated"], true);
        assert!(clean.get("blocked_by_dialog").is_none());

        let blocked = format_tabs_navigate_response(
            base.clone(),
            "https://example.com",
            &json!({"dialog_opened": true}),
            None,
        );
        assert_eq!(blocked["blocked_by_dialog"], true);
        assert_eq!(blocked["navigated"], false);
        assert!(
            blocked["pending_dialog"].is_object(),
            "pending_dialog must be a structured object, got: {}",
            blocked["pending_dialog"]
        );

        let live = json!({"type": "beforeunload", "message": "Leave tab?"});
        let (open_fb, open_err) =
            classify_tabs_open_navigate_result(&json!({"dialog_opened": true}), Some(&live));
        assert!(open_err.is_none());
        assert_eq!(
            open_fb.as_ref().and_then(|d| d["type"].as_str()),
            Some("beforeunload")
        );
        let nav_fb = format_tabs_navigate_response(
            base,
            "https://example.com",
            &json!({"dialog_opened": {}}),
            Some(&live),
        );
        assert_eq!(nav_fb["blocked_by_dialog"], true);
        assert_eq!(nav_fb["dialog_type"], "beforeunload");
        assert_eq!(nav_fb["dialog_message"], "Leave tab?");
    }
}
