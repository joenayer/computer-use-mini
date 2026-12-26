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
