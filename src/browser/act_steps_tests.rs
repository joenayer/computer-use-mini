use super::*;

#[test]
fn mutating_action_and_steps_classification() {
    for action in [
        "click",
        "double_click",
        "right_click",
        "fill",
        "type",
        "press_key",
        "select",
        "submit",
        "drag",
        "upload",
        "navigate",
        "dialog",
    ] {
        assert!(is_mutating_action(action), "expected mutating: {action}");
    }
    for action in [
        "hover",
        "scroll",
        "wait_ms",
        "wait_for",
        "emulate",
        "block_urls",
    ] {
        assert!(
            !is_mutating_action(action),
            "expected non-mutating: {action}"
        );
    }

    assert!(steps_are_mutating(&[
        json!({"action": "scroll", "delta_y": 200}),
        json!({"action": "click", "ref": 1}),
    ]));
    assert!(!steps_are_mutating(&[
        json!({"action": "scroll", "delta_y": 200}),
        json!({"action": "wait_ms", "ms": 50}),
    ]));
}

#[test]
fn compute_micro_delta_reports_no_change_compactly() {
    let state = MicroState {
        url: "https://example.com/form".to_string(),
        title: "Form".to_string(),
        dom_len: Some(420),
    };
    let delta = compute_micro_delta(&state, &state, None);
    assert_eq!(delta["changed"], false);
    assert_eq!(delta["summary"], "no_change");
    assert!(delta.get("url_changed").is_none());
    assert!(delta.get("title_changed").is_none());
    assert!(delta.get("dom_changed").is_none());
    assert!(delta.get("dialog").is_none());
}

#[test]
fn compute_micro_delta_reports_url_title_dom_and_dialog_changes() {
    let before = MicroState {
        url: "https://example.com/step1".to_string(),
        title: "Step 1".to_string(),
        dom_len: Some(500),
    };
    let after = MicroState {
        url: "https://example.com/step2".to_string(),
        title: "Step 2".to_string(),
        dom_len: Some(642),
    };
    let dlg = json!({"type": "confirm", "message": "Submit order?"});
    let delta = compute_micro_delta(&before, &after, Some(&dlg));
    assert_eq!(delta["changed"], true);
    assert_eq!(delta["url_changed"], true);
    assert_eq!(delta["new_url"], "https://example.com/step2");
    assert_eq!(delta["title_changed"], true);
    assert_eq!(delta["new_title"], "Step 2");
    assert_eq!(delta["dom_changed"], true);
    assert_eq!(delta["dom_delta"], 142);
    assert_eq!(delta["dialog"]["type"], "confirm");
    assert_eq!(delta["dialog"]["message"], "Submit order?");
    assert_eq!(
        delta["summary"],
        "url->https://example.com/step2; title changed; dom +142; dialog(confirm): Submit order?"
    );
}

#[test]
fn parse_cdp_frame_ref_and_target_js_route_scoped_and_plain_refs() {
    assert_eq!(parse_cdp_frame_ref("12"), (None, "12".to_string()));
    assert_eq!(parse_cdp_frame_ref("[12]"), (None, "12".to_string()));
    assert_eq!(parse_cdp_frame_ref("f1:7"), (Some(1), "7".to_string()));
    assert_eq!(parse_cdp_frame_ref("[f2:14]"), (Some(2), "14".to_string()));
    assert_eq!(parse_cdp_frame_ref(" [F8:3] "), (Some(8), "3".to_string()));
    assert_eq!(parse_cdp_frame_ref("f0:5"), (None, "5".to_string()));
    assert_eq!(parse_cdp_frame_ref("f1:"), (None, "f1:".to_string()));

    let (fidx, js) = resolve_step_target_js(&json!({"action": "click", "ref": "f2:9"})).unwrap();
    assert_eq!(fidx, Some(2));
    assert!(js.contains("__mcpRefMap[9]"));
}

#[test]
fn is_retryable_actionability_block_covers_disabled_and_occluded() {
    assert!(is_retryable_actionability_block(
        &json!({"action": "click", "ok": false, "disabled": true})
    ));
    assert!(is_retryable_actionability_block(
        &json!({"action": "click", "ok": false, "occluded": true})
    ));
    assert!(!is_retryable_actionability_block(
        &json!({"action": "click", "ok": false, "error": "other"})
    ));
    assert!(!is_retryable_actionability_block(
        &json!({"action": "click", "ok": true})
    ));
}

#[test]
fn parse_scroll_spec_handles_directions_aliases_targets_and_into_view() {
    let def = parse_scroll_spec(&json!({"action": "scroll"})).unwrap();
    assert_eq!(def.dx, 0.0);
    assert_eq!(def.dy, 500.0);
    assert_eq!(def.to, None);
    assert!(!def.has_target);

    let up = parse_scroll_spec(
        &json!({"action": "scroll", "direction": "UP", "amount": 320, "selector": ".sidebar"}),
    )
    .unwrap();
    assert_eq!(up.dx, 0.0);
    assert_eq!(up.dy, -320.0);
    assert!(up.has_target);

    let left = parse_scroll_spec(&json!({"action": "scroll", "direction": "left", "amount": 150}))
        .unwrap();
    assert_eq!(left.dx, -150.0);
    assert_eq!(left.dy, 0.0);

    let aliases =
        parse_scroll_spec(&json!({"action": "scroll", "dx": 40, "dy": -80, "ref": 7})).unwrap();
    assert_eq!(aliases.dx, 40.0);
    assert_eq!(aliases.dy, -80.0);
    assert!(aliases.has_target);

    let into_view =
        parse_scroll_spec(&json!({"action": "scroll", "to": "into_view", "selector": "#footer"}))
            .unwrap();
    assert_eq!(into_view.to.as_deref(), Some("into_view"));
    assert!(into_view.has_target);

    assert!(parse_scroll_spec(&json!({"action": "scroll", "to": "into_view"})).is_err());
    assert!(parse_scroll_spec(&json!({"action": "scroll", "to": "sideways"})).is_err());
}

#[test]
fn parse_scroll_spec_rejects_malformed_inputs_strictly() {
    for bad in [
        json!({"action": "scroll", "ref": ""}),
        json!({"action": "scroll", "ref": "   "}),
        json!({"action": "scroll", "ref": true}),
        json!({"action": "scroll", "ref": {}}),
        json!({"action": "scroll", "ref": []}),
        json!({"action": "scroll", "ref": -1}),
        json!({"action": "scroll", "selector": 42}),
        json!({"action": "scroll", "to": 123}),
        json!({"action": "scroll", "direction": 456}),
        json!({"action": "scroll", "direction": "diagonal", "dy": 100}),
        json!({"action": "scroll", "delta_x": 10, "dx": "bad"}),
        json!({"action": "scroll", "amount": "nope"}),
    ] {
        assert!(
            parse_scroll_spec(&bad).is_err(),
            "expected error for malformed scroll step: {bad}"
        );
    }
    let framed =
        parse_scroll_spec(&json!({"action": "scroll", "ref": "f1:4", "to": "into_view"})).unwrap();
    assert!(framed.has_target);
}

#[test]
fn compute_micro_delta_clamps_extreme_dom_len_deltas_without_wraparound() {
    let min_state = MicroState {
        url: "https://example.com".to_string(),
        title: "Test".to_string(),
        dom_len: Some(0),
    };
    let max_state = MicroState {
        url: "https://example.com".to_string(),
        title: "Test".to_string(),
        dom_len: Some(u64::MAX),
    };

    let grow = compute_micro_delta(&min_state, &max_state, None);
    assert_eq!(grow["dom_changed"], true);
    assert_eq!(grow["dom_delta"], json!(i64::MAX));
    assert_eq!(grow["summary"], format!("dom +{}", i64::MAX));

    let shrink = compute_micro_delta(&max_state, &min_state, None);
    assert_eq!(shrink["dom_changed"], true);
    assert_eq!(shrink["dom_delta"], json!(i64::MIN));
    assert_eq!(shrink["summary"], format!("dom {}", i64::MIN));
}

#[test]
fn resolve_step_target_js_rejects_malformed_frame_scoped_refs() {
    for bad in [
        json!({"action": "click", "ref": "f2:abc"}),
        json!({"action": "click", "ref": "[f1:notanumber]", "selector": "#btn"}),
        json!({"action": "click", "ref": "F3:-5"}),
    ] {
        let err = resolve_step_target_js(&bad)
            .expect_err(&format!("expected error for malformed frame ref: {bad}"));
        assert!(
            err.to_string().contains("invalid frame-scoped ref"),
            "unexpected error message for {bad}: {err}"
        );
    }

    let (fidx, js) = resolve_step_target_js(&json!({"action": "click", "ref": "[f2:9]"})).unwrap();
    assert_eq!(fidx, Some(2));
    assert!(js.contains("__mcpRefMap[9]"));

    let (plain_idx, plain_js) =
        resolve_step_target_js(&json!({"action": "click", "ref": "12"})).unwrap();
    assert_eq!(plain_idx, None);
    assert!(plain_js.contains("__mcpRefMap[12]"));
}

#[test]
fn frame_cdp_dialog_guard_blocks_on_dialog_object_and_bool_with_recovery_hint() {
    let err_obj = ensure_frame_cdp_not_dialog_blocked(
        2,
        &json!({"dialog_opened": {"type": "confirm", "message": "Save changes?"}}),
        None,
    )
    .expect_err("dialog_opened object must fail fast with dialog_blocked error")
    .to_string();
    assert!(err_obj.starts_with("dialog_blocked:"), "got: {err_obj}");
    assert!(
        err_obj.contains("f2") && err_obj.contains("confirm"),
        "got: {err_obj}"
    );
    assert!(err_obj.contains("Save changes?"), "got: {err_obj}");
    assert!(
        err_obj.contains("browser_act(action='dialog'"),
        "got: {err_obj}"
    );

    let err_bool = ensure_frame_cdp_not_dialog_blocked(1, &json!({"dialog_opened": true}), None)
        .expect_err("dialog_opened=true must fail fast with dialog_blocked error")
        .to_string();
    assert!(err_bool.starts_with("dialog_blocked:"), "got: {err_bool}");
    assert!(
        err_bool.contains("f1") && err_bool.contains("unknown"),
        "got: {err_bool}"
    );
    assert!(
        !err_bool.contains("()"),
        "empty message should not emit empty parens: {err_bool}"
    );

    let live = json!({"type": "prompt", "message": "Enter PIN"});
    let err_fallback =
        ensure_frame_cdp_not_dialog_blocked(3, &json!({"dialog_opened": true}), Some(&live))
            .expect_err("fallback dialog metadata should enrich boolean dialog_opened=true")
            .to_string();
    assert!(
        err_fallback.contains("f3")
            && err_fallback.contains("prompt")
            && err_fallback.contains("Enter PIN"),
        "got: {err_fallback}"
    );
}

#[test]
fn frame_cdp_dialog_guard_allows_clean_null_and_false_payloads() {
    for clean in [
        json!({}),
        json!({"frameTree": {"frame": {"id": "main"}}}),
        json!({"dialog_opened": null}),
        json!({"dialog_opened": false}),
    ] {
        assert!(
            ensure_frame_cdp_not_dialog_blocked(1, &clean, None).is_ok(),
            "expected Ok(()) for clean payload: {clean}"
        );
    }
}
