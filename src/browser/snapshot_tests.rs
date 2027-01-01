use super::*;
use anyhow::anyhow;

#[test]
fn merge_act_snapshot_hoists_hybrid_image_and_strips_redundant_meta() {
    let out = json!({
        "profile": "user",
        "attach_mode": "cdp",
        "cdp_port": 9222,
        "tab_id": "t1",
        "steps": [{"action": "click", "ok": true}]
    });

    // Diff / semantic plain JSON object
    let diff_snap = json!({
        "profile": "user",
        "attach_mode": "cdp",
        "cdp_port": 9222,
        "tab_id": "t1",
        "mode": "semantic",
        "diff": true,
        "tree": "+ [1] button \"Done\""
    });
    let merged_diff = merge_act_snapshot(out.clone(), diff_snap);
    assert!(merged_diff.get("content").is_none());
    assert_eq!(merged_diff["snapshot"]["tree"], "+ [1] button \"Done\"");
    assert!(merged_diff["snapshot"].get("profile").is_none());
    assert!(merged_diff["snapshot"].get("tab_id").is_none());

    // Hybrid MCP content block with image/jpeg
    let hybrid_meta = json!({
        "profile": "user",
        "attach_mode": "cdp",
        "cdp_port": 9222,
        "tab_id": "t1",
        "mode": "hybrid",
        "annotated": true,
        "tree": "[1] button \"Submit\""
    });
    let hybrid_snap = json!({
        "content": [
            {"type": "text", "text": hybrid_meta.to_string()},
            {"type": "image", "data": "QUJDRA==", "mimeType": "image/jpeg"}
        ],
        "isError": false
    });
    let merged_hybrid = merge_act_snapshot(out, hybrid_snap);
    assert_eq!(merged_hybrid["isError"], false);
    let content = merged_hybrid["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    assert_eq!(content[0]["type"], "text");
    let parsed_text: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed_text["tab_id"], "t1");
    assert_eq!(parsed_text["steps"][0]["ok"], true);
    assert_eq!(parsed_text["snapshot"]["mode"], "hybrid");
    assert_eq!(parsed_text["snapshot"]["tree"], "[1] button \"Submit\"");
    assert!(parsed_text["snapshot"].get("profile").is_none());
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mimeType"], "image/jpeg");
    assert_eq!(content[1]["data"], "QUJDRA==");
}

#[test]
fn merge_act_snapshot_preserves_wrapped_out_images_and_error_flags() {
    // Out is already wrapped in MCP content (e.g. extension returned an image)
    let wrapped_out = json!({
        "content": [
            {"type": "text", "text": json!({"transport": "extension", "tab_id": 7, "steps": [{"action": "click", "ok": true}]}).to_string()},
            {"type": "image", "data": "T1VUSU1H", "mimeType": "image/jpeg"}
        ],
        "isError": false
    });
    let hybrid_snap = json!({
        "content": [
            {"type": "text", "text": json!({"transport": "extension", "tab_id": 7, "mode": "hybrid", "tree": "[1] button \"OK\""}).to_string()},
            {"type": "image", "data": "U05BUElNRw==", "mimeType": "image/jpeg"}
        ],
        "isError": true
    });
    let merged = merge_act_snapshot(wrapped_out.clone(), hybrid_snap);
    assert_eq!(merged["isError"], true);
    let blocks = merged["content"].as_array().unwrap();
    assert_eq!(blocks.len(), 3);
    let text_json: Value = serde_json::from_str(blocks[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text_json["transport"], "extension");
    assert!(text_json["snapshot"].get("transport").is_none());
    assert_eq!(text_json["snapshot"]["mode"], "hybrid");
    assert_eq!(blocks[1]["data"], "T1VUSU1H");
    assert_eq!(blocks[2]["data"], "U05BUElNRw==");

    // attach_snapshot_error preserves wrapped image blocks and records actionable error
    let with_err = attach_snapshot_error(wrapped_out, &anyhow!("tab closed mid-snapshot"));
    let err_blocks = with_err["content"].as_array().unwrap();
    assert_eq!(err_blocks.len(), 2);
    let err_meta: Value = serde_json::from_str(err_blocks[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(err_meta["snapshot_error"], "tab closed mid-snapshot");
    assert_eq!(err_blocks[1]["data"], "T1VUSU1H");
}

#[test]
fn frame_ref_parsing_handles_standard_and_frame_scoped_refs() {
    use super::super::act_steps::parse_cdp_frame_ref;
    assert_eq!(parse_cdp_frame_ref("12"), (None, "12".to_string()));
    assert_eq!(parse_cdp_frame_ref("[12]"), (None, "12".to_string()));
    assert_eq!(parse_cdp_frame_ref("f7:12"), (Some(7), "12".to_string()));
    assert_eq!(parse_cdp_frame_ref("[f7:12]"), (Some(7), "12".to_string()));
    assert_eq!(
        parse_cdp_frame_ref(" [F42:9] "),
        (Some(42), "9".to_string())
    );
    assert_eq!(parse_cdp_frame_ref("f0:12"), (None, "12".to_string()));
}

#[test]
fn forward_optional_snapshot_meta_handles_cross_origin_frames() {
    let mut meta = json!({"mode": "semantic"});
    let empty_val = json!({
        "blockers": [],
        "cross_origin_frames": [],
        "truncated": null
    });
    forward_optional_snapshot_meta(&mut meta, &empty_val);
    assert!(meta.get("blockers").is_none());
    assert!(meta.get("cross_origin_frames").is_none());
    assert!(meta.get("truncated").is_none());

    let populated_val = json!({
        "blockers": ["captcha"],
        "cross_origin_frames": [
            {"frame_id": 7, "url": "https://checkout.stripe.com/pay", "count": 3}
        ],
        "truncated": "node_cap"
    });
    forward_optional_snapshot_meta(&mut meta, &populated_val);
    assert_eq!(meta["blockers"], json!(["captcha"]));
    assert_eq!(meta["cross_origin_frames"][0]["frame_id"], 7);
    assert_eq!(
        meta["cross_origin_frames"][0]["url"],
        "https://checkout.stripe.com/pay"
    );
    assert_eq!(meta["cross_origin_frames"][0]["count"], 3);
    assert_eq!(meta["truncated"], "node_cap");
}

#[test]
fn merge_act_snapshot_preserves_cross_origin_frames_and_scoped_refs() {
    let out = json!({
        "transport": "extension",
        "tab_id": "10",
        "steps": [{"action": "click", "ref": "f7:2", "ok": true}]
    });
    let snap = json!({
        "transport": "extension",
        "tab_id": "10",
        "mode": "semantic",
        "diff": false,
        "tree": "[1] button \"Checkout\"\n# frame f7 (https://pay.example.com/form)\n[f7:1] textbox \"Card\"\n[f7:2] button \"Pay\"",
        "cross_origin_frames": [
            {"frame_id": 7, "url": "https://pay.example.com/form?k=1", "count": 2}
        ]
    });
    let merged = merge_act_snapshot(out, snap);
    assert_eq!(
        merged["snapshot"]["cross_origin_frames"][0]["frame_id"],
        json!(7)
    );
    assert!(merged["snapshot"]["tree"]
        .as_str()
        .unwrap()
        .contains("[f7:2] button \"Pay\""));
}

#[test]
fn extract_cross_origin_cdp_frames_filters_nested_and_caps_at_eight() {
    let mut children = vec![
        json!({"frame": {"id": "same", "url": "https://app.example.com/inner"}}),
        json!({"frame": {"id": "ext", "url": "chrome-extension://abcdef/panel.html"}}),
        json!({"frame": {"id": "blank", "url": "about:blank"}}),
        json!({"frame": {"id": "js", "url": "javascript:void(0)"}}),
        json!({"frame": {"id": "dead", "url": "https://dead.example.net/", "unreachableUrl": "https://dead.example.net/"}}),
        json!({
            "frame": {"id": "same_parent", "url": "https://app.example.com/wrap"},
            "childFrames": [
                {"frame": {"id": "nested_x", "url": "https://pay.stripe.com/embed?k=1"}}
            ]
        }),
    ];
    for i in 1..=10 {
        children.push(
            json!({"frame": {"id": format!("cf{i}"), "url": format!("https://f{i}.other.test/p")}}),
        );
    }
    let tree = json!({
        "frameTree": {
            "frame": {"id": "root", "url": "https://app.example.com/checkout"},
            "childFrames": children
        }
    });
    let frames = extract_cross_origin_cdp_frames(&tree, "https://app.example.com/checkout");
    assert_eq!(frames.len(), 8);
    assert_eq!(
        frames[0],
        (
            "nested_x".to_string(),
            "https://pay.stripe.com/embed?k=1".to_string()
        )
    );
    assert_eq!(frames[1].0, "cf1");
    assert_eq!(frames[7].0, "cf7");
    // Empty main_url falls back to frameTree.frame.url
    assert_eq!(extract_cross_origin_cdp_frames(&tree, "").len(), 8);
    assert!(extract_cross_origin_cdp_frames(&tree, "about:blank").is_empty());
}

#[test]
fn rewrite_frame_snapshot_rows_prefixes_numeric_refs_only() {
    let rows = vec![
        "[1] button \"Pay\"".to_string(),
        "[12](shadow) textbox \"Card\"".to_string(),
        "[truncated: max_elements]".to_string(),
        "plain text".to_string(),
    ];
    assert_eq!(
        rewrite_frame_snapshot_rows(3, &rows),
        vec![
            "[f3:1] button \"Pay\"".to_string(),
            "[f3:12](shadow) textbox \"Card\"".to_string(),
            "[truncated: max_elements]".to_string(),
            "plain text".to_string(),
        ]
    );
    assert_eq!(
        format_frame_header_url("https://pay.stripe.com/embed?k=1#x"),
        "https://pay.stripe.com/embed"
    );
    for ok in ["No frame for given id found", "Frame was detached"] {
        assert!(is_missing_frame_cdp_error(&anyhow::anyhow!("{ok}")));
    }
    for bad in ["WebSocket closed", "CDP call timed out"] {
        assert!(!is_missing_frame_cdp_error(&anyhow::anyhow!("{bad}")));
    }
}

#[test]
fn merge_act_snapshot_and_unwrap_preserve_is_error_and_secondary_text() {
    let out = json!({
        "content": [
            {"type": "text", "text": "{\"ok\":false,\"error\":\"click failed\"}"},
            {"type": "text", "text": "extra diagnostic note"}
        ],
        "isError": true
    });
    let snap = json!({"mode": "semantic", "tree": "[1] button"});
    let merged = merge_act_snapshot(out, snap);
    assert_eq!(merged["isError"], true);
    let text = merged["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["error"], "click failed");
    assert_eq!(parsed["notes"], json!(["extra diagnostic note"]));
}

#[test]
fn validate_snapshot_request_rejects_malformed_params_and_normalizes_valid_inputs() {
    for (bad, needle) in [
        (json!(null), "snapshot params must be an object"),
        (json!([]), "snapshot params must be an object"),
        (json!("semantic"), "snapshot params must be an object"),
        (
            json!({"mode": "screenshot"}),
            "snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'",
        ),
        (
            json!({"mode": ""}),
            "snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'",
        ),
        (
            json!({"mode": 42}),
            "snapshot 'mode' must be 'semantic', 'hybrid', or 'visual'",
        ),
        (
            json!({"screenshot_format": "png"}),
            "snapshot 'screenshot_format' must be 'jpeg' or 'webp'",
        ),
        (
            json!({"screenshot_format": 123}),
            "snapshot 'screenshot_format' must be 'jpeg' or 'webp'",
        ),
        (
            json!({"since": "yesterday"}),
            "snapshot 'since' must be 'latest'",
        ),
        (json!({"since": ""}), "snapshot 'since' must be 'latest'"),
        (json!({"since": true}), "snapshot 'since' must be 'latest'"),
        (
            json!({"max_elements": 0}),
            "snapshot 'max_elements' must be an integer between 1 and 5000",
        ),
        (
            json!({"max_elements": -5}),
            "snapshot 'max_elements' must be an integer between 1 and 5000",
        ),
        (
            json!({"max_elements": 5001}),
            "snapshot 'max_elements' must be an integer between 1 and 5000",
        ),
        (
            json!({"max_elements": 12.5}),
            "snapshot 'max_elements' must be an integer between 1 and 5000",
        ),
        (
            json!({"max_elements": "150"}),
            "snapshot 'max_elements' must be an integer between 1 and 5000",
        ),
        (json!({"query": 123}), "snapshot 'query' must be a string"),
        (json!({"query": []}), "snapshot 'query' must be a string"),
        (
            json!({"root_ref": ""}),
            "snapshot 'root_ref' must be a positive integer or non-empty string",
        ),
        (
            json!({"root_ref": "   "}),
            "snapshot 'root_ref' must be a positive integer or non-empty string",
        ),
        (
            json!({"root_ref": 0}),
            "snapshot 'root_ref' must be a positive integer or non-empty string",
        ),
        (
            json!({"root_ref": -2}),
            "snapshot 'root_ref' must be a positive integer or non-empty string",
        ),
        (
            json!({"root_ref": 1.5}),
            "snapshot 'root_ref' must be a positive integer or non-empty string",
        ),
        (
            json!({"root_ref": true}),
            "snapshot 'root_ref' must be a positive integer or non-empty string",
        ),
        (
            json!({"viewport_only": "true"}),
            "snapshot 'viewport_only' must be a boolean",
        ),
        (
            json!({"interactive_only": 1}),
            "snapshot 'interactive_only' must be a boolean",
        ),
        (
            json!({"include_screenshot": "yes"}),
            "snapshot 'include_screenshot' must be a boolean",
        ),
        (
            json!({"include_frames": 0}),
            "snapshot 'include_frames' must be a boolean",
        ),
        (
            json!({"allow_activate": "true"}),
            "snapshot 'allow_activate' must be a boolean",
        ),
        (
            json!({"annotate": 1}),
            "snapshot 'annotate' must be a boolean",
        ),
        (
            json!({"quality": 0}),
            "snapshot 'quality' must be an integer between 1 and 100",
        ),
        (
            json!({"quality": 101}),
            "snapshot 'quality' must be an integer between 1 and 100",
        ),
        (
            json!({"quality": "55"}),
            "snapshot 'quality' must be an integer between 1 and 100",
        ),
        (
            json!({"screenshot_quality": 150}),
            "snapshot 'screenshot_quality' must be an integer between 1 and 100",
        ),
        (
            json!({"screenshot_quality": false}),
            "snapshot 'screenshot_quality' must be an integer between 1 and 100",
        ),
    ] {
        let err = validate_snapshot_request(&bad)
            .expect_err(&format!("expected error for {bad}"))
            .to_string();
        assert!(
            err.contains(needle),
            "expected error containing {needle:?} for {bad}, got {err:?}"
        );
    }

    let defaults = validate_snapshot_request(&json!({
        "mode": null,
        "screenshot_format": null,
        "since": null,
        "max_elements": null,
        "query": null,
        "root_ref": null,
        "viewport_only": null,
        "interactive_only": null,
        "include_screenshot": null,
        "include_frames": null,
        "allow_activate": null,
        "annotate": null,
        "quality": null,
        "screenshot_quality": null
    }))
    .expect("defaults with null optionals should pass");
    assert_eq!(
        defaults,
        SnapshotRequest {
            mode: "semantic",
            screenshot_format: "jpeg",
            diff_mode: false,
            max_elements: 150,
            query: String::new(),
            root_ref: None,
            viewport_only: false,
            interactive_only: false,
            include_screenshot: false,
            annotate: false,
            quality: 55,
        }
    );

    let full = validate_snapshot_request(&json!({
        "mode": " HYBRID ",
        "screenshot_format": " WEBP ",
        "since": " LATEST ",
        "max_elements": 80,
        "query": "Checkout",
        "root_ref": 42,
        "viewport_only": true,
        "interactive_only": true,
        "include_screenshot": true,
        "annotate": true,
        "quality": 5
    }))
    .expect("valid full snapshot params should pass");
    assert_eq!(
        full,
        SnapshotRequest {
            mode: "hybrid",
            screenshot_format: "webp",
            diff_mode: true,
            max_elements: 80,
            query: "checkout".to_string(),
            root_ref: Some("42".to_string()),
            viewport_only: true,
            interactive_only: true,
            include_screenshot: true,
            annotate: true,
            quality: 20,
        }
    );

    let alias_q = validate_snapshot_request(&json!({
        "mode": "visual",
        "root_ref": "  f2:7  ",
        "screenshot_quality": 100
    }))
    .expect("valid visual snapshot with screenshot_quality alias should pass");
    assert_eq!(alias_q.mode, "visual");
    assert_eq!(alias_q.root_ref.as_deref(), Some("f2:7"));
    assert_eq!(alias_q.quality, 95);
}

#[tokio::test]
async fn snapshot_validates_tab_id_and_agent_id_fail_fast() {
    for bad_tab in [
        json!(""),
        json!("   "),
        json!(-1),
        json!(1.5),
        json!(true),
        json!([]),
        json!({}),
    ] {
        let err = validate_snapshot_request(&json!({
            "mode": "semantic",
            "tab_id": bad_tab
        }))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("snapshot 'tab_id' must be a non-empty string or non-negative integer"),
            "unexpected snapshot tab_id err for {bad_tab}: {err}"
        );
    }

    for bad_agent in [json!(42), json!(true), json!([]), json!({})] {
        let err = validate_snapshot_request(&json!({
            "mode": "semantic",
            "agent_id": bad_agent
        }))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("snapshot 'agent_id' must be a string"),
            "unexpected snapshot agent_id err for {bad_agent}: {err}"
        );
    }

    for valid_tab in [json!(null), json!(0), json!(42), json!(" tab-7 ")] {
        assert!(
            validate_snapshot_request(&json!({
                "mode": "semantic",
                "tab_id": valid_tab,
                "agent_id": "agent-1"
            }))
            .is_ok(),
            "expected valid snapshot tab_id={valid_tab} to pass"
        );
    }

    let engine = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());
    let err = engine
        .snapshot(&json!({
            "transport": "extension",
            "mode": "semantic",
            "tab_id": -3
        }))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("snapshot 'tab_id' must be a non-empty string or non-negative integer"),
        "BrowserEngine::snapshot must fail fast before extension dispatch, got: {err}"
    );
}

#[test]
fn snapshot_screenshot_response_blocks_on_dialog_for_visual_and_hybrid() {
    let visual_meta = json!({"profile": "user", "tab_id": "t1", "mode": "visual", "quality": 70});
    let shot = json!({
        "dialog_opened": {"type": "alert", "message": "Session expired"},
        "data": "iVBORw0="
    });
    let visual_out =
        format_snapshot_screenshot_response(visual_meta, &shot, "image/jpeg", true, None);
    assert_eq!(visual_out["tab_id"], "t1");
    assert_eq!(visual_out["mode"], "visual");
    assert_eq!(visual_out["blocked_by_dialog"], true);
    assert_eq!(visual_out["dialog_type"], "alert");
    assert_eq!(visual_out["dialog_message"], "Session expired");
    assert_eq!(visual_out["pending_dialog"]["type"], "alert");
    assert_eq!(visual_out["tree"], "");
    assert!(visual_out["hint"].as_str().is_some_and(|s| !s.is_empty()));

    let hybrid_meta = json!({
        "profile": "user",
        "tab_id": "t2",
        "tree": "[1] button \"Submit\""
    });
    let hybrid_out =
        format_snapshot_screenshot_response(hybrid_meta, &shot, "image/webp", false, None);
    assert_eq!(hybrid_out["tab_id"], "t2");
    assert_eq!(hybrid_out["blocked_by_dialog"], true);
    assert_eq!(hybrid_out["dialog_type"], "alert");
    assert_eq!(hybrid_out["tree"], "[1] button \"Submit\"");
    assert!(hybrid_out["hint"].as_str().is_some_and(|s| !s.is_empty()));

    let no_data_shot = json!({"dialog_opened": {"type": "confirm", "message": "Proceed?"}});
    let no_data_out = format_snapshot_screenshot_response(
        json!({"tab_id": "t4", "mode": "visual"}),
        &no_data_shot,
        "image/jpeg",
        true,
        None,
    );
    assert_eq!(no_data_out["blocked_by_dialog"], true);
    assert_eq!(no_data_out["dialog_type"], "confirm");
    assert_eq!(no_data_out["dialog_message"], "Proceed?");
    assert_eq!(no_data_out["tree"], "");

    let live = json!({"type": "alert", "message": "Live modal"});
    let fb_out = format_snapshot_screenshot_response(
        json!({"tab_id": "t5", "mode": "visual"}),
        &json!({"dialog_opened": true}),
        "image/jpeg",
        true,
        Some(&live),
    );
    assert_eq!(fb_out["blocked_by_dialog"], true);
    assert_eq!(fb_out["dialog_type"], "alert");
    assert_eq!(fb_out["dialog_message"], "Live modal");
}

#[test]
fn snapshot_screenshot_response_returns_image_envelope_or_meta_when_clean() {
    let meta = json!({"profile": "user", "tab_id": "t3", "mode": "visual"});
    for shot in [
        json!({"data": "iVBORw0="}),
        json!({"dialog_opened": null, "data": "  iVBORw0=  "}),
    ] {
        let out =
            format_snapshot_screenshot_response(meta.clone(), &shot, "image/webp", true, None);
        assert_eq!(out["isError"], false);
        assert_eq!(out["content"][0]["type"], "text");
        assert_eq!(out["content"][1]["type"], "image");
        assert_eq!(out["content"][1]["data"], "iVBORw0=");
        assert_eq!(out["content"][1]["mimeType"], "image/webp");
    }

    for empty_shot in [
        json!({}),
        json!({"data": ""}),
        json!({"data": "   \n\t  "}),
        json!({"data": 123}),
        json!({"dialog_opened": null}),
    ] {
        let out = format_snapshot_screenshot_response(
            meta.clone(),
            &empty_shot,
            "image/jpeg",
            true,
            None,
        );
        assert_eq!(out, meta);
        assert!(out.get("blocked_by_dialog").is_none());
    }
}

#[test]
fn snapshot_frame_cdp_dialog_guard_blocks_on_dialog_object_and_bool_with_fallback() {
    let meta = json!({"profile": "user", "tab_id": "t9", "mode": "semantic"});
    let obj_out = snapshot_frame_cdp_dialog_blocked_payload(
        meta.clone(),
        &json!({"dialog_opened": {"type": "confirm", "message": "Leave page?"}}),
        None,
    )
    .expect("dialog_opened object must produce blocked_by_dialog payload");
    assert_eq!(obj_out["tab_id"], "t9");
    assert_eq!(obj_out["blocked_by_dialog"], true);
    assert_eq!(obj_out["dialog_type"], "confirm");
    assert_eq!(obj_out["dialog_message"], "Leave page?");
    assert_eq!(obj_out["pending_dialog"]["type"], "confirm");
    assert_eq!(obj_out["tree"], "");
    assert!(obj_out["hint"].as_str().is_some_and(|s| !s.is_empty()));

    let bool_out = snapshot_frame_cdp_dialog_blocked_payload(
        meta.clone(),
        &json!({"dialog_opened": true}),
        None,
    )
    .expect("dialog_opened=true must produce blocked_by_dialog payload");
    assert_eq!(bool_out["blocked_by_dialog"], true);
    assert_eq!(bool_out["dialog_type"], "unknown");
    assert_eq!(bool_out["tree"], "");

    let live = json!({"type": "prompt", "message": "Enter code"});
    let fallback_out = snapshot_frame_cdp_dialog_blocked_payload(
        meta,
        &json!({"dialog_opened": true}),
        Some(&live),
    )
    .expect("fallback_dlg must enrich boolean dialog_opened=true");
    assert_eq!(fallback_out["blocked_by_dialog"], true);
    assert_eq!(fallback_out["dialog_type"], "prompt");
    assert_eq!(fallback_out["dialog_message"], "Enter code");
}

#[test]
fn snapshot_frame_cdp_dialog_guard_returns_none_for_clean_null_and_false_payloads() {
    let meta = json!({"profile": "user", "tab_id": "t9", "mode": "semantic"});
    for clean in [
        json!({}),
        json!({"frameTree": {"frame": {"id": "main"}}}),
        json!({"executionContextId": 7}),
        json!({"dialog_opened": null}),
        json!({"dialog_opened": false}),
    ] {
        assert!(
            snapshot_frame_cdp_dialog_blocked_payload(meta.clone(), &clean, None).is_none(),
            "expected None for clean payload: {clean}"
        );
    }
}
