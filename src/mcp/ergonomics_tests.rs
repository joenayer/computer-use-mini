use super::*;

#[test]
fn unknown_tool_suggests_closest_match_or_tools_list() {
    // Typo within Levenshtein distance <= 4
    assert_eq!(suggest_closest_tool("fs_reed").as_deref(), Some("fs_read"));
    let msg = unknown_tool_error("fs_reed");
    assert_eq!(
        msg,
        "unknown tool 'fs_reed' (did you mean 'fs_read'? Call tools/list to see all 21 tools)"
    );

    // Substring match even when distance > 4
    assert_eq!(suggest_closest_tool("shell").as_deref(), Some("shell_exec"));
    let msg_sub = unknown_tool_error("shell");
    assert!(msg_sub.contains("did you mean 'shell_exec'?"));
    assert!(msg_sub.contains("Call tools/list to see all 21 tools"));

    // Case-insensitive typo match
    assert_eq!(
        suggest_closest_tool("BROWSER_TAB").as_deref(),
        Some("browser_tabs")
    );

    // Unrelated / empty name -> generic tools/list hint
    assert_eq!(suggest_closest_tool("completely_unrelated_xyz_tool"), None);
    assert_eq!(
        unknown_tool_error("completely_unrelated_xyz_tool"),
        "unknown tool 'completely_unrelated_xyz_tool' (call tools/list to see available tools)"
    );
    assert_eq!(suggest_closest_tool(""), None);
}

#[test]
fn coalesce_merges_multiple_text_blocks_preserving_interleaved_image() {
    let mut val = json!({
        "content": [
            {"type": "text", "text": "window tree line 1\nwindow tree line 2"},
            {"type": "image", "data": "base64png==", "mimeType": "image/png"},
            {"type": "text", "text": "Invalidated snapshots s00000039: their element_tokens are stale."}
        ]
    });
    coalesce_text_content_blocks(&mut val);
    assert_eq!(
        val,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": "window tree line 1\nwindow tree line 2\nInvalidated snapshots s00000039: their element_tokens are stale."
                },
                {"type": "image", "data": "base64png==", "mimeType": "image/png"}
            ]
        })
    );
}

#[test]
fn coalesce_preserves_first_text_position_and_all_non_text_order() {
    let mut val = json!({
        "content": [
            {"type": "image", "data": "img0", "mimeType": "image/png"},
            {"type": "text", "text": "part A"},
            {"type": "audio", "data": "aud1", "mimeType": "audio/wav"},
            {"type": "text", "text": "part B"},
            {"type": "resource", "resource": {"uri": "file:///tmp/x"}}
        ]
    });
    coalesce_text_content_blocks(&mut val);
    assert_eq!(
        val,
        json!({
            "content": [
                {"type": "image", "data": "img0", "mimeType": "image/png"},
                {"type": "text", "text": "part A\npart B"},
                {"type": "audio", "data": "aud1", "mimeType": "audio/wav"},
                {"type": "resource", "resource": {"uri": "file:///tmp/x"}}
            ]
        })
    );
}

#[test]
fn coalesce_leaves_single_text_block_unchanged() {
    let original = json!({
        "content": [
            {"type": "text", "text": "only one block", "annotations": {"audience": ["user"]}}
        ]
    });
    let mut val = original.clone();
    coalesce_text_content_blocks(&mut val);
    assert_eq!(val, original);
}

#[test]
fn coalesce_skips_empty_and_whitespace_secondary_text_blocks() {
    let mut val = json!({
        "content": [
            {"type": "text", "text": "primary tree"},
            {"type": "text", "text": "   \n\t  "},
            {"type": "text", "text": ""}
        ]
    });
    coalesce_text_content_blocks(&mut val);
    assert_eq!(
        val,
        json!({
            "content": [
                {"type": "text", "text": "primary tree"}
            ]
        })
    );
}

#[test]
fn extract_result_error_reads_structured_and_mcp_content_errors() {
    assert_eq!(
        extract_result_error(&json!({
            "content": [{"type": "text", "text": "Background delivery is not available for Chrome"}],
            "isError": true
        }))
        .as_deref(),
        Some("Background delivery is not available for Chrome")
    );
    assert_eq!(
        extract_result_error(&json!({
            "content": [{"type": "text", "text": "{\"ok\":false,\"error\":\"tab 42 closed\"}"}],
            "isError": true
        }))
        .as_deref(),
        Some("tab 42 closed")
    );
    assert_eq!(
        extract_result_error(&json!({"error": "invalid params"})).as_deref(),
        Some("invalid params")
    );
    assert_eq!(extract_result_error(&json!({"ok": true})), None);
}

#[test]
fn extract_result_error_reads_nested_error_object_top_level_and_in_content_json() {
    assert_eq!(
        extract_result_error(&json!({
            "error": {"code": -32000, "message": "session expired"}
        }))
        .as_deref(),
        Some("session expired")
    );
    assert_eq!(
        extract_result_error(&json!({
            "content": [{"type": "text", "text": "{\"error\":{\"reason\":\"rate_limited\"}}"}],
            "isError": true
        }))
        .as_deref(),
        Some("rate_limited")
    );
    // Blank nested error message falls back to nested reason, or None if all blank
    assert_eq!(
        extract_result_error(&json!({
            "error": {"code": -32000, "message": "   ", "reason": "rate_limited"}
        }))
        .as_deref(),
        Some("rate_limited")
    );
    assert_eq!(
        extract_result_error(&json!({
            "error": {"code": -32000, "message": "   "}
        })),
        None
    );
    // Multi-block content skips image/whitespace/non-error JSON to find structured error
    assert_eq!(
        extract_result_error(&json!({
            "isError": true,
            "content": [
                {"type": "image", "data": "abc", "mimeType": "image/png"},
                {"type": "text", "text": "   "},
                {"type": "text", "text": "{\"ok\":false}"},
                {"type": "text", "text": "{\"error\":\"tab closed\"}"}
            ]
        }))
        .as_deref(),
        Some("tab closed")
    );
}

#[test]
fn extract_result_error_reads_mcp_structured_content_error() {
    assert_eq!(
        extract_result_error(&json!({
            "isError": true,
            "structuredContent": {"error": "tab crashed"}
        }))
        .as_deref(),
        Some("tab crashed")
    );
    assert_eq!(
        extract_result_error(&json!({
            "isError": true,
            "structuredContent": {"error": {"message": "permission denied"}}
        }))
        .as_deref(),
        Some("permission denied")
    );
    // Empty or non-object structuredContent falls through to content text block
    for bad_sc in [
        json!({"error": "   "}),
        json!("bad"),
        json!([1, 2]),
        Value::Null,
    ] {
        assert_eq!(
            extract_result_error(&json!({
                "isError": true,
                "structuredContent": bad_sc,
                "content": [{"type": "text", "text": "fallback detail"}]
            }))
            .as_deref(),
            Some("fallback detail")
        );
    }
}

#[test]
fn coalesce_leaves_image_only_content_unchanged() {
    let original = json!({
        "content": [
            {"type": "image", "data": "abc123", "mimeType": "image/png"}
        ]
    });
    let mut val = original.clone();
    coalesce_text_content_blocks(&mut val);
    assert_eq!(val, original);
}
