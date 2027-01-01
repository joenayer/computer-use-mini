use super::*;

#[test]
fn fast_path_extractors_generate_valid_js_expressions() {
    let yt = youtube_transcript_js(12_000, "en").expect("yt js");
    assert!(yt.contains("ytInitialPlayerResponse"));
    assert!(yt.contains("playerCaptionsTracklistRenderer"));
    assert!(yt.contains("const limit = 12000;"));

    let ws = workspace_export_js(8_000);
    assert!(ws.contains("docs.google.com"));
    assert!(ws.contains("const limit = 8000;"));

    assert!(WEBMCP_INSPECT_JS.contains("navigator.modelContext"));
}

fn make_temp_dl_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cum_dl_test_{}_{}", label, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn resolve_downloads_dir_blocks_protected_and_traversal_paths() {
    assert!(resolve_downloads_dir(Some("/etc")).is_err());
    assert!(resolve_downloads_dir(Some("/tmp/../etc")).is_err());
    assert!(resolve_downloads_dir(Some("~/../../etc")).is_err());
}

#[tokio::test]
async fn wait_download_does_not_settle_immediately_on_empty_dir() {
    let dir = make_temp_dl_dir("empty_wait");
    let res = inspect_downloads(
        "wait_download",
        &json!({ "dir": dir.to_string_lossy(), "timeout_ms": 150 }),
    )
    .await
    .expect("wait_download empty dir");
    assert_eq!(res["settled"], false);
    assert_eq!(res["timed_out"], true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn downloads_detects_crdownload_and_filters_filename_contains() {
    let dir = make_temp_dl_dir("filter");
    std::fs::write(dir.join("invoice_2026.pdf"), b"pdf-bytes").unwrap();
    std::fs::write(dir.join("notes.txt"), b"notes").unwrap();
    std::fs::write(dir.join("big.zip.crdownload"), b"partial").unwrap();

    let res = inspect_downloads(
        "downloads",
        &json!({ "dir": dir.to_string_lossy(), "filename_contains": "INVOICE" }),
    )
    .await
    .expect("inspect downloads");
    assert_eq!(res["settled"], false);
    assert_eq!(res["in_progress_count"], 1);
    assert_eq!(res["in_progress"][0]["name"], "big.zip.crdownload");
    assert_eq!(res["in_progress"][0]["in_progress"], true);
    assert_eq!(res["count"], 1);
    assert_eq!(res["files"][0]["name"], "invoice_2026.pdf");
    assert_eq!(res["files"][0]["in_progress"], false);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn wait_download_settles_after_crdownload_rename_and_returns_sha256() {
    let dir = make_temp_dl_dir("settle");
    let partial = dir.join("export.csv.crdownload");
    let final_path = dir.join("export.csv");
    let payload = b"id,name\n1,alpha\n";
    std::fs::write(&partial, payload).unwrap();

    let p_clone = partial.clone();
    let f_clone = final_path.clone();
    let handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = std::fs::rename(&p_clone, &f_clone);
    });

    let res = inspect_downloads(
        "wait_download",
        &json!({
            "dir": dir.to_string_lossy(),
            "timeout_ms": 5000,
            "filename_contains": "export.csv"
        }),
    )
    .await
    .expect("wait_download");
    let _ = handle.await;

    assert_eq!(res["settled"], true);
    assert_eq!(res["timed_out"], false);
    assert_eq!(res["in_progress_count"], 0);
    assert_eq!(res["count"], 1);
    assert_eq!(res["files"][0]["name"], "export.csv");
    assert_eq!(res["sha256"], crate::updater::github::sha256_hex(payload));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_eval_request_rejects_malformed_params_fetch_and_expression() {
    for (bad, needle) in [
        (json!(null), "eval params must be an object"),
        (json!([]), "eval params must be an object"),
        (json!("1 + 1"), "eval params must be an object"),
        (
            json!({"fetch_url": ""}),
            "eval 'fetch_url' must be a non-empty string",
        ),
        (
            json!({"fetch_url": "   "}),
            "eval 'fetch_url' must be a non-empty string",
        ),
        (
            json!({"fetch_url": 123}),
            "eval 'fetch_url' must be a non-empty string",
        ),
        (
            json!({"fetch_url": "https://example.com/api", "method": ""}),
            "eval 'method' must be a non-empty string",
        ),
        (
            json!({"fetch_url": "https://example.com/api", "method": "   "}),
            "eval 'method' must be a non-empty string",
        ),
        (
            json!({"fetch_url": "https://example.com/api", "method": 42}),
            "eval 'method' must be a non-empty string",
        ),
        (
            json!({"fetch_url": "https://example.com/api", "body": {"a": 1}}),
            "eval 'body' must be a string",
        ),
        (
            json!({"fetch_url": "https://example.com/api", "body": 123}),
            "eval 'body' must be a string",
        ),
        (
            json!({}),
            "eval requires a non-empty 'expression' or 'fetch_url'",
        ),
        (
            json!({"fetch_url": null, "expression": null}),
            "eval requires a non-empty 'expression' or 'fetch_url'",
        ),
        (
            json!({"expression": ""}),
            "eval 'expression' must be a non-empty string",
        ),
        (
            json!({"expression": "   \n\t  "}),
            "eval 'expression' must be a non-empty string",
        ),
        (
            json!({"expression": 123}),
            "eval 'expression' must be a non-empty string",
        ),
    ] {
        let err = validate_eval_request(&bad)
            .expect_err(&format!("expected error for {bad}"))
            .to_string();
        assert!(
            err.contains(needle),
            "expected error containing {needle:?} for {bad}, got {err:?}"
        );
    }

    let fetch_default = validate_eval_request(&json!({
        "fetch_url": "  https://example.com/api  ",
        "method": null,
        "body": null
    }))
    .expect("valid fetch with null optional fields");
    assert_eq!(
        fetch_default,
        EvalRequest::Fetch {
            url: "https://example.com/api".to_string(),
            method: "GET".to_string(),
            body: None,
        }
    );

    let fetch_post = validate_eval_request(&json!({
        "fetch_url": "https://example.com/api",
        "method": " POST ",
        "body": ""
    }))
    .expect("valid fetch with empty string body");
    assert_eq!(
        fetch_post,
        EvalRequest::Fetch {
            url: "https://example.com/api".to_string(),
            method: "POST".to_string(),
            body: Some(String::new()),
        }
    );

    let expr = validate_eval_request(&json!({
        "fetch_url": null,
        "expression": "  document.title  "
    }))
    .expect("valid expression");
    assert_eq!(
        expr,
        EvalRequest::Expression {
            expression: "  document.title  ".to_string(),
        }
    );
}

#[test]
fn validate_inspect_request_rejects_malformed_params_and_normalizes_valid_inputs() {
    for (bad, needle) in [
        (json!(null), "inspect params must be an object"),
        (json!([]), "inspect params must be an object"),
        (json!("text"), "inspect params must be an object"),
        (json!(42), "inspect params must be an object"),
        (
            json!({"mode": ""}),
            "inspect 'mode' must be a non-empty string",
        ),
        (
            json!({"mode": "   "}),
            "inspect 'mode' must be a non-empty string",
        ),
        (
            json!({"mode": 123}),
            "inspect 'mode' must be a non-empty string",
        ),
        (json!({"mode": "bogus"}), "unknown inspect mode 'bogus'"),
        (
            json!({"bypass_sw": "true"}),
            "inspect 'bypass_sw' must be a boolean",
        ),
        (
            json!({"bypass_sw": 1}),
            "inspect 'bypass_sw' must be a boolean",
        ),
        (
            json!({"clear": "false"}),
            "inspect 'clear' must be a boolean",
        ),
        (json!({"all": 1}), "inspect 'all' must be a boolean"),
        (
            json!({"confirm_destructive": "yes"}),
            "inspect 'confirm_destructive' must be a boolean",
        ),
        (
            json!({"max_chars": 0}),
            "inspect 'max_chars' must be an integer between 1 and 1000000",
        ),
        (
            json!({"max_chars": -10}),
            "inspect 'max_chars' must be an integer between 1 and 1000000",
        ),
        (
            json!({"max_chars": 1_000_001}),
            "inspect 'max_chars' must be an integer between 1 and 1000000",
        ),
        (
            json!({"max_chars": 12.5}),
            "inspect 'max_chars' must be an integer between 1 and 1000000",
        ),
        (
            json!({"max_chars": "24000"}),
            "inspect 'max_chars' must be an integer between 1 and 1000000",
        ),
        (
            json!({"limit": 0}),
            "inspect 'limit' must be an integer between 1 and 5000",
        ),
        (
            json!({"limit": -1}),
            "inspect 'limit' must be an integer between 1 and 5000",
        ),
        (
            json!({"limit": 5001}),
            "inspect 'limit' must be an integer between 1 and 5000",
        ),
        (
            json!({"limit": "50"}),
            "inspect 'limit' must be an integer between 1 and 5000",
        ),
        (
            json!({"timeout_ms": -1}),
            "inspect 'timeout_ms' must be an integer between 0 and 300000",
        ),
        (
            json!({"timeout_ms": 300_001}),
            "inspect 'timeout_ms' must be an integer between 0 and 300000",
        ),
        (
            json!({"timeout_ms": "1000"}),
            "inspect 'timeout_ms' must be an integer between 0 and 300000",
        ),
        (
            json!({"since_ms": -5}),
            "inspect 'since_ms' must be a non-negative integer",
        ),
        (
            json!({"since_ms": 1.5}),
            "inspect 'since_ms' must be a non-negative integer",
        ),
        (
            json!({"since_ms": "100"}),
            "inspect 'since_ms' must be a non-negative integer",
        ),
        (json!({"filter": 123}), "inspect 'filter' must be a string"),
        (
            json!({"domain": ["example.com"]}),
            "inspect 'domain' must be a string",
        ),
        (json!({"url": 99}), "inspect 'url' must be a string"),
        (json!({"dir": 123}), "inspect 'dir' must be a string"),
        (
            json!({"filename_contains": true}),
            "inspect 'filename_contains' must be a string",
        ),
        (
            json!({"mode": "fast_fetch"}),
            "missing 'url' or 'urls' for mode='fast_fetch'",
        ),
        (
            json!({"mode": "fast_fetch", "url": "   "}),
            "inspect 'url' must be a non-empty string for mode='fast_fetch'",
        ),
        (
            json!({"mode": "fast_fetch", "urls": []}),
            "'urls' array is empty for mode='fast_fetch'",
        ),
        (
            json!({"mode": "fast_fetch", "urls": "https://example.com"}),
            "inspect 'urls' must be an array of non-empty strings",
        ),
        (
            json!({"mode": "fast_fetch", "urls": ["https://example.com", 42]}),
            "inspect 'urls' must be an array of non-empty strings",
        ),
        (
            json!({"mode": "fast_fetch", "urls": ["   "]}),
            "inspect 'urls' must be an array of non-empty strings",
        ),
        (
            json!({"mode": "set_cookies"}),
            "missing 'cookies' array for mode='set_cookies'",
        ),
        (
            json!({"mode": "set_cookies", "cookies": {}}),
            "missing 'cookies' array for mode='set_cookies'",
        ),
        (
            json!({"mode": "set_cookies", "cookies": ["bad"]}),
            "inspect 'cookies' entries must be objects",
        ),
        (
            json!({"mode": "sync_cookies", "source_profile": 123}),
            "inspect 'source_profile' must be a string",
        ),
        (
            json!({"mode": "sync_cookies", "source_profile": "guest"}),
            "unknown source_profile 'guest'; use user or agent",
        ),
        (
            json!({"mode": "pdf"}),
            "missing 'output_path' for mode='pdf'",
        ),
        (
            json!({"mode": "pdf", "output_path": "   "}),
            "inspect 'output_path' must be a non-empty string",
        ),
        (
            json!({"mode": "pdf", "output_path": 123}),
            "inspect 'output_path' must be a non-empty string",
        ),
    ] {
        let err = validate_inspect_request(&bad)
            .expect_err(&format!("expected error for {bad}"))
            .to_string();
        assert!(
            err.contains(needle),
            "expected error containing {needle:?} for {bad}, got {err:?}"
        );
    }

    let defaults = validate_inspect_request(&json!({
        "mode": null,
        "bypass_sw": null,
        "clear": null,
        "all": null,
        "confirm_destructive": null,
        "max_chars": null,
        "limit": null,
        "timeout_ms": null,
        "since_ms": null,
        "filter": null,
        "domain": null,
        "url": null,
        "dir": null,
        "filename_contains": null
    }))
    .expect("valid default inspect request");
    assert_eq!(defaults.mode, "text");
    assert!(!defaults.bypass_sw);
    assert!(!defaults.clear);
    assert!(!defaults.confirm_destructive);
    assert_eq!(defaults.max_chars, 24_000);
    assert_eq!(defaults.limit, 50);
    assert_eq!(defaults.filter_lc, "");

    let custom = validate_inspect_request(&json!({
        "mode": "  FAST_FETCH  ",
        "urls": [" https://a.example ", "https://b.example"],
        "max_chars": 8_000
    }))
    .expect("valid fast_fetch batch request");
    assert_eq!(custom.mode, "fast_fetch");
    assert_eq!(custom.max_chars, 8_000);
    assert_eq!(
        custom.fast_fetch_urls,
        Some(vec![
            "https://a.example".to_string(),
            "https://b.example".to_string()
        ])
    );

    let pdf_req = validate_inspect_request(&json!({
        "mode": " PDF ",
        "output_path": " /tmp/out.pdf ",
        "confirm_destructive": true,
        "bypass_sw": true
    }))
    .expect("valid pdf request");
    assert_eq!(pdf_req.mode, "pdf");
    assert_eq!(pdf_req.output_path.as_deref(), Some("/tmp/out.pdf"));
    assert!(pdf_req.confirm_destructive);
    assert!(pdf_req.bypass_sw);

    let sync_req = validate_inspect_request(&json!({
        "mode": "sync_cookies",
        "source_profile": " AGENT ",
        "domain": "example.com"
    }))
    .expect("valid sync_cookies request");
    assert_eq!(sync_req.source_profile, "agent");
    assert_eq!(sync_req.domain.as_deref(), Some("example.com"));
}

#[tokio::test]
async fn eval_and_inspect_validate_tab_id_and_agent_id_fail_fast() {
    for bad_tab in [
        json!(""),
        json!("   "),
        json!(-1),
        json!(1.5),
        json!(true),
        json!([]),
        json!({}),
    ] {
        let eval_err = validate_eval_request(&json!({
            "expression": "1 + 1",
            "tab_id": bad_tab
        }))
        .unwrap_err()
        .to_string();
        assert!(
            eval_err.contains("eval 'tab_id' must be a non-empty string or non-negative integer"),
            "unexpected eval tab_id err for {bad_tab}: {eval_err}"
        );

        let inspect_err = validate_inspect_request(&json!({
            "mode": "text",
            "tab_id": bad_tab
        }))
        .unwrap_err()
        .to_string();
        assert!(
            inspect_err
                .contains("inspect 'tab_id' must be a non-empty string or non-negative integer"),
            "unexpected inspect tab_id err for {bad_tab}: {inspect_err}"
        );
    }

    for bad_agent in [json!(42), json!(true), json!([]), json!({})] {
        let eval_err = validate_eval_request(&json!({
            "expression": "1 + 1",
            "agent_id": bad_agent
        }))
        .unwrap_err()
        .to_string();
        assert!(
            eval_err.contains("eval 'agent_id' must be a string"),
            "unexpected eval agent_id err for {bad_agent}: {eval_err}"
        );

        let inspect_err = validate_inspect_request(&json!({
            "mode": "text",
            "agent_id": bad_agent
        }))
        .unwrap_err()
        .to_string();
        assert!(
            inspect_err.contains("inspect 'agent_id' must be a string"),
            "unexpected inspect agent_id err for {bad_agent}: {inspect_err}"
        );
    }

    for valid_tab in [json!(null), json!(0), json!(42), json!(" tab-7 ")] {
        assert!(
            validate_eval_request(&json!({
                "expression": "1 + 1",
                "tab_id": valid_tab,
                "agent_id": "agent-1"
            }))
            .is_ok(),
            "expected valid eval tab_id={valid_tab} to pass"
        );
        assert!(
            validate_inspect_request(&json!({
                "mode": "text",
                "tab_id": valid_tab,
                "agent_id": null
            }))
            .is_ok(),
            "expected valid inspect tab_id={valid_tab} to pass"
        );
    }

    // Direct normalization assertions on validate_optional_tab_id (proves integer tab_id is preserved, not dropped to None)
    assert_eq!(
        super::super::validate_optional_tab_id(&json!({}), "eval").unwrap(),
        None
    );
    assert_eq!(
        super::super::validate_optional_tab_id(&json!({"tab_id": null}), "eval").unwrap(),
        None
    );
    assert_eq!(
        super::super::validate_optional_tab_id(&json!({"tab_id": 0}), "eval").unwrap(),
        Some("0".to_string())
    );
    assert_eq!(
        super::super::validate_optional_tab_id(&json!({"tab_id": 42}), "inspect").unwrap(),
        Some("42".to_string())
    );
    assert_eq!(
        super::super::validate_optional_tab_id(&json!({"tab_id": " tab-7 "}), "snapshot").unwrap(),
        Some("tab-7".to_string())
    );

    // Pin intentional agent_id parity with browser_tabs / browser_act (empty/whitespace strings are accepted as unset)
    for ok_agent in [json!(""), json!("   ")] {
        assert!(validate_eval_request(&json!({
            "expression": "1 + 1",
            "agent_id": ok_agent
        }))
        .is_ok());
        assert!(validate_inspect_request(&json!({
            "mode": "text",
            "agent_id": ok_agent
        }))
        .is_ok());
    }

    let engine = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());
    let eval_fast_err = engine
        .eval(&json!({
            "transport": "extension",
            "expression": "1 + 1",
            "tab_id": -5
        }))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        eval_fast_err.contains("eval 'tab_id' must be a non-empty string or non-negative integer"),
        "BrowserEngine::eval must fail fast before extension dispatch, got: {eval_fast_err}"
    );

    let inspect_fast_err = engine
        .inspect(&json!({
            "transport": "extension",
            "mode": "text",
            "agent_id": 99
        }))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        inspect_fast_err.contains("inspect 'agent_id' must be a string"),
        "BrowserEngine::inspect must fail fast before extension dispatch, got: {inspect_fast_err}"
    );

    let cdp_only_ext_tab_err = engine
        .inspect(&json!({
            "mode": "console",
            "tab_id": "364271971"
        }))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        cdp_only_ext_tab_err.contains("requires CDP transport")
            && cdp_only_ext_tab_err.contains("364271971"),
        "BrowserEngine::inspect must fail fast on extension tab_id in CDP-only mode before resolve_profile, got: {cdp_only_ext_tab_err}"
    );
}

#[test]
fn eval_cdp_response_formats_dialog_opened_as_blocked_payload() {
    let base = json!({"profile": "user", "attach_mode": "cdp", "cdp_port": 9222, "tab_id": "t1"});
    let res = json!({
        "dialog_opened": {"type": "alert", "message": "Session expired"},
        "result": {"value": "ignored"}
    });
    let out = format_eval_cdp_response(base, &res, "result", None);
    assert_eq!(out["blocked_by_dialog"], true);
    assert_eq!(out["dialog_type"], "alert");
    assert_eq!(out["dialog_message"], "Session expired");
    assert_eq!(out["pending_dialog"]["type"], "alert");
    assert_eq!(out["tab_id"], "t1");
    assert!(out.get("result").is_none());
    assert!(out.get("exception").is_none());
}

#[test]
fn eval_cdp_response_surfaces_fetch_and_expression_exceptions() {
    let base = json!({"profile": "agent", "tab_id": "t2"});
    let exc = json!({"text": "Uncaught TypeError: Failed to fetch", "lineNumber": 1});
    let res = json!({"exceptionDetails": exc, "result": {"type": "object"}});

    let fetch_out = format_eval_cdp_response(base.clone(), &res, "fetch", None);
    assert_eq!(
        fetch_out["exception"]["text"],
        "Uncaught TypeError: Failed to fetch"
    );
    assert!(fetch_out.get("fetch").is_none());
    assert!(fetch_out.get("blocked_by_dialog").is_none());

    let expr_out = format_eval_cdp_response(base, &res, "result", None);
    assert_eq!(
        expr_out["exception"]["text"],
        "Uncaught TypeError: Failed to fetch"
    );
    assert!(expr_out.get("result").is_none());
}

#[test]
fn eval_cdp_response_extracts_result_and_fetch_values_or_null() {
    let base = json!({"profile": "user", "tab_id": "t3"});
    let ok_expr = format_eval_cdp_response(
        base.clone(),
        &json!({"result": {"value": 42}}),
        "result",
        None,
    );
    assert_eq!(ok_expr["result"], 42);
    assert!(ok_expr.get("exception").is_none());

    let ok_fetch = format_eval_cdp_response(
        base.clone(),
        &json!({"result": {"value": {"status": 200, "ok": true}}}),
        "fetch",
        None,
    );
    assert_eq!(ok_fetch["fetch"]["status"], 200);

    let undef = format_eval_cdp_response(
        base,
        &json!({"result": {"type": "undefined"}}),
        "result",
        None,
    );
    assert_eq!(undef["result"], Value::Null);
}
