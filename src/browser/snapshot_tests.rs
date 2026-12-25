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
