use super::*;

#[test]
fn build_wait_for_probe_rejects_empty_conditions() {
    let err = build_wait_for_probe_js(None, None, None, None, false).unwrap_err();
    assert!(err.to_string().contains("url_not_contains"));
    assert!(err.to_string().contains("blocker_cleared"));
}

#[test]
fn build_wait_for_probe_supports_url_not_contains_and_blocker_cleared() {
    let url_not_js = build_wait_for_probe_js(None, None, None, Some("/login"), false).unwrap();
    assert!(url_not_js.contains("!String(location.href || '').includes(\"/login\")"));
    assert!(url_not_js.contains("url: String(location.href || '')"));

    let blocker_js = build_wait_for_probe_js(None, None, None, None, true).unwrap();
    for tok in [
        "recaptcha",
        "hcaptcha",
        "turnstile",
        "arkose",
        "password",
        "aria-modal",
    ] {
        assert!(blocker_js.contains(tok), "missing blocker token: {tok}");
    }

    let combined = build_wait_for_probe_js(
        Some("#app"),
        None,
        Some("/dashboard"),
        Some("/challenge"),
        true,
    )
    .unwrap();
    assert!(combined.contains("&&"));
    assert!(combined.contains("/challenge"));
    assert!(combined.contains("turnstile"));
}

#[test]
fn classify_locate_result_blocks_disabled_occluded_and_missing_coords() {
    let disabled = json!({
        "ok": false,
        "disabled": true,
        "error": "Target element is disabled",
        "hint": "Wait for it to become enabled, fill required fields first, or pass force:true"
    });
    match classify_locate_result("click", &disabled, (10.0, 20.0)).unwrap() {
        LocateOutcome::Blocked(v) => {
            assert_eq!(v["ok"], false);
            assert_eq!(v["disabled"], true);
            assert_eq!(v["action"], "click");
        }
        LocateOutcome::Point(x, y) => {
            panic!("disabled element must not resolve to point ({x}, {y})")
        }
    }

    let occluded = json!({
        "occluded": true,
        "occluded_by": {"tag": "div", "text": "Modal"},
        "hint": "Dismiss overlapping <div> or pass force:true",
        "error": "Target is occluded"
    });
    match classify_locate_result("click", &occluded, (0.0, 0.0)).unwrap() {
        LocateOutcome::Blocked(v) => {
            assert_eq!(v["ok"], false);
            assert_eq!(v["occluded"], true);
            assert_eq!(v["occluded_by"]["tag"], "div");
            assert_eq!(v["error"], "Target is occluded");
        }
        LocateOutcome::Point(x, y) => panic!("occluded must not resolve to ({x}, {y})"),
    }

    let detached = json!({"ok": false, "error": "detached"});
    assert!(classify_locate_result("click", &detached, (0.0, 0.0)).is_err());

    let missing_xy = json!({});
    assert!(
        classify_locate_result("click", &missing_xy, (0.0, 0.0)).is_err(),
        "missing x/y must return Err instead of clicking (0, 0)"
    );

    let ok_pt = json!({"x": 40.0, "y": 50.0});
    assert!(
        classify_locate_result("click", &ok_pt, (f64::INFINITY, 0.0)).is_err(),
        "non-finite frame_offset must return Err"
    );
    match classify_locate_result("click", &ok_pt, (10.0, 20.0)).unwrap() {
        LocateOutcome::Point(x, y) => {
            assert_eq!((x, y), (50.0, 70.0));
        }
        LocateOutcome::Blocked(v) => panic!("expected point, got blocked: {v}"),
    }
}

#[test]
fn classify_text_focus_and_select_results_handle_disabled_and_checkbox_meta() {
    let disabled = json!({
        "ok": false,
        "disabled": true,
        "error": "Target element is disabled",
        "hint": "Wait for it to become enabled, fill required fields first, or pass force:true"
    });
    match classify_text_focus_result("fill", &disabled) {
        TextFocusOutcome::Blocked(v) => {
            assert_eq!(v["ok"], false);
            assert_eq!(v["disabled"], true);
            assert_eq!(v["action"], "fill");
        }
        other => panic!("expected Blocked for disabled fill, got {other:?}"),
    }

    let checked = json!({
        "ok": true,
        "handled": true,
        "verified": true,
        "checked": true,
        "toggled": true
    });
    match classify_text_focus_result("fill", &checked) {
        TextFocusOutcome::Ready {
            handled_in_js,
            checkbox_meta,
        } => {
            assert!(handled_in_js);
            let meta = checkbox_meta.expect("checkbox_meta must be preserved");
            assert_eq!(meta["checked"], true);
            assert_eq!(meta["toggled"], true);
            assert_eq!(meta["verified"], true);
        }
        other => panic!("expected Ready with checkbox_meta, got {other:?}"),
    }

    let plain_ok = json!({"ok": true, "handled": false, "checked": null});
    match classify_text_focus_result("fill", &plain_ok) {
        TextFocusOutcome::Ready {
            handled_in_js,
            checkbox_meta,
        } => {
            assert!(!handled_in_js);
            assert!(checkbox_meta.is_none());
        }
        other => panic!("expected Ready without checkbox_meta, got {other:?}"),
    }

    assert!(matches!(
        classify_text_focus_result("fill", &json!({"ok": false})),
        TextFocusOutcome::NotFound
    ));

    match classify_select_result(&disabled) {
        SelectOutcome::Blocked(v) => {
            assert_eq!(v["ok"], false);
            assert_eq!(v["disabled"], true);
            assert_eq!(v["action"], "select");
        }
        other => panic!("expected Blocked for disabled select, got {other:?}"),
    }

    match classify_select_result(&json!({"ok": true, "value": "us", "custom_select": true})) {
        SelectOutcome::Selected(v) => {
            assert_eq!(v["ok"], true);
            assert_eq!(v["selected"], "us");
            assert_eq!(v["custom_select"], true);
        }
        other => panic!("expected Selected for custom_select, got {other:?}"),
    }
    assert!(matches!(
        classify_select_result(&json!({"ok": false, "reason": "element not found"})),
        SelectOutcome::NotFound
    ));
    assert!(matches!(
        classify_select_result(&json!({"ok": false, "reason": "option not found"})),
        SelectOutcome::Failed(ref r) if r == "option not found"
    ));
}

#[test]
fn resolve_drag_step_spec_supports_coords_refs_selectors_and_rejects_non_finite() {
    let coords = resolve_drag_step_spec(&json!({
        "action": "drag", "from_x": 10, "from_y": 20, "to_x": 100, "to_y": 200
    }))
    .unwrap();
    assert!(
        matches!(coords.from, DragEndpoint::Coords(x, y) if (x - 10.0).abs() < 1e-6 && (y - 20.0).abs() < 1e-6)
    );
    assert!(
        matches!(coords.to, DragEndpoint::Coords(x, y) if (x - 100.0).abs() < 1e-6 && (y - 200.0).abs() < 1e-6)
    );

    let by_ref = resolve_drag_step_spec(&json!({
        "action": "drag", "from_ref": 5, "to_selector": ".dropzone"
    }))
    .unwrap();
    assert!(matches!(by_ref.from, DragEndpoint::Target(ref v) if v.get("ref") == Some(&json!(5))));
    assert!(
        matches!(by_ref.to, DragEndpoint::Target(ref v) if v.get("selector") == Some(&json!(".dropzone")))
    );

    let mixed = resolve_drag_step_spec(&json!({
        "action": "drag", "from_selector": "#card-1", "to_x": 300.5, "to_y": 400.5
    }))
    .unwrap();
    assert!(
        matches!(mixed.from, DragEndpoint::Target(ref v) if v.get("selector") == Some(&json!("#card-1")))
    );
    assert!(
        matches!(mixed.to, DragEndpoint::Coords(x, y) if (x - 300.5).abs() < 1e-6 && (y - 400.5).abs() < 1e-6)
    );

    assert!(resolve_drag_step_spec(
        &json!({"action": "drag", "from_x": 10, "to_x": 20, "to_y": 30})
    )
    .is_err());
    assert!(resolve_drag_step_spec(
        &json!({"action": "drag", "from_selector": "   ", "to_x": 20, "to_y": 30})
    )
    .is_err());
}

#[test]
fn parse_drag_endpoint_rejects_malformed_refs_and_parse_upload_files_validates_entries() {
    for bad_ref in [
        json!(""),
        json!("   "),
        json!(true),
        json!({}),
        json!([]),
        json!(-1),
    ] {
        assert!(
            resolve_drag_step_spec(&json!({
                "action": "drag", "from_ref": bad_ref, "to_x": 10, "to_y": 20
            }))
            .is_err(),
            "expected malformed from_ref {bad_ref:?} to fail"
        );
    }
    let str_ref = resolve_drag_step_spec(&json!({
        "action": "drag", "from_ref": " f2:9 ", "to_x": 10, "to_y": 20
    }))
    .unwrap();
    assert!(
        matches!(str_ref.from, DragEndpoint::Target(ref v) if v.get("ref") == Some(&json!("f2:9")))
    );

    assert_eq!(
        parse_upload_files(&json!({"files": [" /tmp/a.pdf ", "/tmp/b.png"]})).unwrap(),
        vec!["/tmp/a.pdf".to_string(), "/tmp/b.png".to_string()]
    );
    assert!(parse_upload_files(&json!({})).is_err());
    assert!(parse_upload_files(&json!({"files": []})).is_err());
    assert!(parse_upload_files(&json!({"files": ["/tmp/a.pdf", "   "]})).is_err());
    assert!(parse_upload_files(&json!({"files": ["/tmp/a.pdf", 123]})).is_err());
}

#[test]
fn is_dialog_opened_detects_object_and_true_and_rejects_false_null_missing() {
    assert!(is_dialog_opened(
        &json!({"dialog_opened": {"type": "alert", "message": "Confirm?"}})
    ));
    assert!(is_dialog_opened(&json!({"dialog_opened": {}})));
    assert!(is_dialog_opened(&json!({"dialog_opened": true})));
    assert!(!is_dialog_opened(&json!({"dialog_opened": false})));
    assert!(!is_dialog_opened(&json!({"dialog_opened": null})));
    assert!(!is_dialog_opened(&json!({"dialog_opened": ""})));
    assert!(!is_dialog_opened(&json!({"dialog_opened": "false"})));
    assert!(!is_dialog_opened(&json!({"dialog_opened": 0})));
    assert!(!is_dialog_opened(&json!({"dialog_opened": []})));
    assert!(!is_dialog_opened(&json!({})));
    assert!(!is_dialog_opened(&json!(null)));
    assert!(!is_dialog_opened(&json!(true)));
    assert!(!is_dialog_opened(&json!([])));
}

#[test]
fn parse_wait_for_spec_validates_conditions_timeout_precedence_and_floor() {
    assert!(parse_wait_for_spec(&json!({"action": "wait_for"})).is_err());
    assert!(parse_wait_for_spec(&json!({
        "action": "wait_for",
        "selector": "",
        "text": "",
        "url_contains": "",
        "url_not_contains": "",
        "blocker_cleared": false
    }))
    .is_err());
    assert!(parse_wait_for_spec(&json!({
        "action": "wait_for",
        "selector": "   ",
        "text": "\t\n",
        "url_contains": "  ",
        "url_not_contains": " "
    }))
    .is_err());

    let pref = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "selector": "#ready",
        "timeout_ms": 1200,
        "ms": 9999
    }))
    .unwrap();
    assert_eq!(pref.timeout_ms, 1200);
    assert_eq!(pref.selector.as_deref(), Some("#ready"));
    assert_eq!(pref.condition_desc, "selector=\"#ready\"");

    let null_fallback = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "selector": "#ready",
        "text": "Loaded",
        "timeout_ms": null,
        "ms": 1800
    }))
    .unwrap();
    assert_eq!(null_fallback.timeout_ms, 1800);
    assert_eq!(
        null_fallback.condition_desc,
        "selector=\"#ready\" && text=\"Loaded\""
    );

    let ms_only = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "text": "Done",
        "ms": 2200
    }))
    .unwrap();
    assert_eq!(ms_only.timeout_ms, 2200);

    let neg_float_fallback = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "text": "Done",
        "timeout_ms": -50,
        "ms": 250.5
    }))
    .unwrap();
    assert_eq!(neg_float_fallback.timeout_ms, 5_000);

    let floor = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "text": "Done",
        "timeout_ms": 0
    }))
    .unwrap();
    assert_eq!(floor.timeout_ms, 100);

    let cap = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "url_contains": "/home",
        "timeout_ms": 999_999
    }))
    .unwrap();
    assert_eq!(cap.timeout_ms, 20_000);

    let url_not_cap = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "url_not_contains": "/challenge",
        "timeout_ms": 999_999
    }))
    .unwrap();
    assert_eq!(url_not_cap.timeout_ms, 120_000);

    let blk = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "blocker_cleared": true,
        "timeout_ms": 999_999
    }))
    .unwrap();
    assert_eq!(blk.timeout_ms, 120_000);
    assert!(blk.blocker_cleared);
}

#[test]
fn parse_wait_ms_accepts_ms_or_wait_ms_and_clamps() {
    assert_eq!(parse_wait_ms(&json!({"action": "wait_ms"})), 500);
    assert_eq!(
        parse_wait_ms(&json!({"action": "wait_ms", "ms": 120, "wait_ms": 900})),
        120
    );
    assert_eq!(
        parse_wait_ms(&json!({"action": "wait_ms", "ms": null, "wait_ms": 350})),
        350
    );
    assert_eq!(
        parse_wait_ms(&json!({"action": "wait_ms", "ms": "bad", "wait_ms": 400})),
        400
    );
    assert_eq!(
        parse_wait_ms(&json!({"action": "wait_ms", "wait_ms": 350})),
        350
    );
    assert_eq!(
        parse_wait_ms(&json!({"action": "wait_ms", "wait_ms": 99_999})),
        15_000
    );
    assert_eq!(
        parse_wait_ms(&json!({"action": "wait_ms", "ms": "bad"})),
        500
    );
    assert_eq!(parse_wait_ms(&json!({"action": "wait_ms", "ms": -10})), 500);
    assert_eq!(
        parse_wait_ms(&json!({"action": "wait_ms", "ms": 250.5})),
        500
    );
}

#[test]
fn parse_navigate_spec_validates_url_and_null_safe_timeout_clamp() {
    assert!(parse_navigate_spec(&json!({"action": "navigate"})).is_err());
    assert!(parse_navigate_spec(&json!({"action": "navigate", "url": "   "})).is_err());
    assert!(parse_navigate_spec(&json!({"action": "navigate", "url": 123})).is_err());

    let def = parse_navigate_spec(&json!({
        "action": "navigate",
        "url": " https://example.com/a "
    }))
    .unwrap();
    assert_eq!(def.url, "https://example.com/a");
    assert!(def.wait_for_load);
    assert_eq!(def.wait_ms, 8_000);

    let null_fb = parse_navigate_spec(&json!({
        "action": "navigate",
        "url": "https://example.com/b",
        "timeout_ms": null,
        "wait_ms": 1500,
        "wait_for_load": false
    }))
    .unwrap();
    assert_eq!(null_fb.wait_ms, 1500);
    assert!(!null_fb.wait_for_load);

    let neg_fb = parse_navigate_spec(&json!({
        "action": "navigate",
        "url": "https://example.com/neg",
        "timeout_ms": -500,
        "wait_ms": 2000
    }))
    .unwrap();
    assert_eq!(neg_fb.wait_ms, 2000);

    let floor = parse_navigate_spec(&json!({
        "action": "navigate",
        "url": "https://example.com/c",
        "timeout_ms": 0
    }))
    .unwrap();
    assert_eq!(floor.wait_ms, 500);

    let cap = parse_navigate_spec(&json!({
        "action": "navigate",
        "url": "https://example.com/d",
        "timeout_ms": 999_999
    }))
    .unwrap();
    assert_eq!(cap.wait_ms, 20_000);
}

#[test]
fn parse_emulate_spec_validates_metrics_bounds_and_non_empty() {
    assert!(parse_emulate_spec(&json!({"action": "emulate"})).is_err());
    assert!(parse_emulate_spec(&json!({"action": "emulate", "width": 1280})).is_err());
    assert!(parse_emulate_spec(&json!({"action": "emulate", "height": 720})).is_err());
    assert!(parse_emulate_spec(&json!({"action": "emulate", "width": 0, "height": 720})).is_err());
    assert!(
        parse_emulate_spec(&json!({"action": "emulate", "width": 1280, "height": -1})).is_err()
    );
    assert!(
        parse_emulate_spec(&json!({"action": "emulate", "width": 16_385, "height": 720})).is_err()
    );
    assert!(
        parse_emulate_spec(&json!({"action": "emulate", "width": 1280, "height": 16_385})).is_err()
    );
    assert!(parse_emulate_spec(&json!({
        "action": "emulate",
        "width": 1280,
        "height": 720,
        "device_scale_factor": 0.0
    }))
    .is_err());
    assert!(parse_emulate_spec(&json!({
        "action": "emulate",
        "width": 1280,
        "height": 720,
        "device_scale_factor": 12.0
    }))
    .is_err());
    assert!(parse_emulate_spec(&json!({
        "action": "emulate",
        "width": 1280,
        "height": 720,
        "mobile": "yes"
    }))
    .is_err());
    assert!(parse_emulate_spec(&json!({"action": "emulate", "dark_mode": "true"})).is_err());
    assert!(parse_emulate_spec(&json!({"action": "emulate", "reduced_motion": 1})).is_err());
    assert!(parse_emulate_spec(&json!({
        "action": "emulate",
        "dark_mode": true,
        "device_scale_factor": 2.0
    }))
    .is_err());
    assert!(parse_emulate_spec(&json!({
        "action": "emulate",
        "dark_mode": true,
        "mobile": true
    }))
    .is_err());

    let vp = parse_emulate_spec(&json!({
        "action": "emulate",
        "width": 390.4,
        "height": 844.6,
        "device_scale_factor": 3.0,
        "mobile": true,
        "dark_mode": true
    }))
    .unwrap();
    let m = vp.metrics.expect("metrics expected");
    assert_eq!((m.width, m.height), (390, 845));
    assert_eq!(m.device_scale_factor, 3.0);
    assert!(m.mobile);
    assert_eq!(vp.dark_mode, Some(true));
    assert_eq!(vp.reduced_motion, None);

    let media_only = parse_emulate_spec(&json!({
        "action": "emulate",
        "width": null,
        "height": null,
        "device_scale_factor": null,
        "mobile": null,
        "dark_mode": false,
        "reduced_motion": false
    }))
    .unwrap();
    assert!(media_only.metrics.is_none());
    assert_eq!(media_only.dark_mode, Some(false));
    assert_eq!(media_only.reduced_motion, Some(false));
}

#[test]
fn parse_block_urls_spec_validates_array_and_non_empty_strings() {
    for bad in [
        json!({"action": "block_urls"}),
        json!({"action": "block_urls", "patterns": null}),
        json!({"action": "block_urls", "patterns": "*.png"}),
        json!({"action": "block_urls", "patterns": 123}),
        json!({"action": "block_urls", "patterns": [123]}),
        json!({"action": "block_urls", "patterns": [null]}),
        json!({"action": "block_urls", "patterns": [""]}),
        json!({"action": "block_urls", "patterns": ["   "]}),
        json!({"action": "block_urls", "patterns": ["*.png", "  "]}),
    ] {
        assert!(
            parse_block_urls_spec(&bad).is_err(),
            "expected error for {bad}"
        );
    }

    let cleared = parse_block_urls_spec(&json!({"action": "block_urls", "patterns": []})).unwrap();
    assert!(cleared.is_empty());

    let trimmed = parse_block_urls_spec(&json!({
        "action": "block_urls",
        "patterns": [" *://ads.example/* ", "*.tracker.js"]
    }))
    .unwrap();
    assert_eq!(trimmed, vec!["*://ads.example/*", "*.tracker.js"]);
}

#[test]
fn parse_dialog_spec_rejects_malformed_accept_and_prompt_text() {
    for bad in [
        json!({"action": "dialog", "accept": "false"}),
        json!({"action": "dialog", "accept": 0}),
        json!({"action": "dialog", "accept": 1}),
        json!({"action": "dialog", "prompt_text": 123}),
        json!({"action": "dialog", "prompt_text": true}),
        json!({"action": "dialog", "prompt_text": {}}),
    ] {
        assert!(parse_dialog_spec(&bad).is_err(), "expected error for {bad}");
    }

    let def = parse_dialog_spec(&json!({"action": "dialog"})).unwrap();
    assert!(def.accept);
    assert_eq!(def.prompt_text, None);

    let nulls = parse_dialog_spec(&json!({
        "action": "dialog",
        "accept": null,
        "prompt_text": null
    }))
    .unwrap();
    assert!(nulls.accept);
    assert_eq!(nulls.prompt_text, None);

    let dismiss = parse_dialog_spec(&json!({
        "action": "dialog",
        "accept": false,
        "prompt_text": ""
    }))
    .unwrap();
    assert!(!dismiss.accept);
    assert_eq!(dismiss.prompt_text.as_deref(), Some(""));

    let prompt = parse_dialog_spec(&json!({
        "action": "dialog",
        "accept": true,
        "prompt_text": "confirmed"
    }))
    .unwrap();
    assert!(prompt.accept);
    assert_eq!(prompt.prompt_text.as_deref(), Some("confirmed"));
}

#[test]
fn parse_text_input_value_handles_null_fallthrough_and_rejects_non_strings() {
    for action in ["fill", "type"] {
        for bad in [
            json!({"action": action}),
            json!({"action": action, "text": null, "value": null}),
            json!({"action": action, "text": 123}),
            json!({"action": action, "value": 456}),
            json!({"action": action, "value": true}),
            json!({"action": action, "text": {}}),
            json!({"action": action, "value": []}),
        ] {
            assert!(
                parse_text_input_value(&bad, action).is_err(),
                "expected error for {action} {bad}"
            );
        }
        assert_eq!(
            parse_text_input_value(
                &json!({"action": action, "text": null, "value": "hi"}),
                action
            )
            .unwrap(),
            "hi"
        );
        assert_eq!(
            parse_text_input_value(
                &json!({"action": action, "value": null, "text": "yo"}),
                action
            )
            .unwrap(),
            "yo"
        );
        assert_eq!(
            parse_text_input_value(&json!({"action": action, "value": ""}), action).unwrap(),
            ""
        );
    }
    // Priority: fill prefers value, type prefers text
    assert_eq!(
        parse_text_input_value(&json!({"value": "v", "text": "t"}), "fill").unwrap(),
        "v"
    );
    assert_eq!(
        parse_text_input_value(&json!({"value": "v", "text": "t"}), "type").unwrap(),
        "t"
    );
}

#[test]
fn parse_select_value_handles_null_fallthrough_and_rejects_non_strings() {
    for bad in [
        json!({"action": "select"}),
        json!({"action": "select", "value": null, "text": null, "label": null}),
        json!({"action": "select", "value": 123}),
        json!({"action": "select", "text": false}),
        json!({"action": "select", "label": {}}),
        json!({"action": "select", "value": null, "label": []}),
    ] {
        assert!(
            parse_select_value(&bad).is_err(),
            "expected error for {bad}"
        );
    }
    assert_eq!(
        parse_select_value(&json!({"value": null, "text": null, "label": "Canada"})).unwrap(),
        "Canada"
    );
    assert_eq!(
        parse_select_value(&json!({"value": null, "text": "United States"})).unwrap(),
        "United States"
    );
    assert_eq!(parse_select_value(&json!({"value": ""})).unwrap(), "");
    assert_eq!(
        parse_select_value(&json!({"value": "us", "text": "US", "label": "USA"})).unwrap(),
        "us"
    );
}

#[test]
fn parse_pointer_coords_validates_pairs_and_rejects_invalid_coords() {
    assert_eq!(
        parse_pointer_coords(&json!({"action": "click", "ref": 1}), "click").unwrap(),
        None
    );
    assert_eq!(
        parse_pointer_coords(&json!({"action": "click", "x": null, "y": null}), "click").unwrap(),
        None
    );
    assert_eq!(
        parse_pointer_coords(&json!({"action": "click", "x": 0, "y": 0}), "click").unwrap(),
        Some((0.0, 0.0))
    );
    assert_eq!(
        parse_pointer_coords(&json!({"action": "hover", "x": 42.5, "y": 18.25}), "hover").unwrap(),
        Some((42.5, 18.25))
    );

    for (bad, needle) in [
        (
            json!({"action": "click", "x": 100}),
            "requires both 'x' and 'y'",
        ),
        (
            json!({"action": "click", "y": 200}),
            "requires both 'x' and 'y'",
        ),
        (
            json!({"action": "click", "x": 100, "y": null}),
            "requires both 'x' and 'y'",
        ),
        (
            json!({"action": "click", "x": null, "y": 200}),
            "requires both 'x' and 'y'",
        ),
        (
            json!({"action": "click", "x": "100", "y": 200}),
            "'x' must be a non-negative finite number",
        ),
        (
            json!({"action": "click", "x": 100, "y": "200"}),
            "'y' must be a non-negative finite number",
        ),
        (
            json!({"action": "click", "x": true, "y": 200}),
            "'x' must be a non-negative finite number",
        ),
        (
            json!({"action": "click", "x": -1, "y": 200}),
            "'x' must be a non-negative finite number",
        ),
        (
            json!({"action": "click", "x": 100, "y": -0.5}),
            "'y' must be a non-negative finite number",
        ),
    ] {
        let err = parse_pointer_coords(&bad, "click").unwrap_err().to_string();
        assert!(
            err.contains(needle),
            "expected '{needle}' in '{err}' for {bad}"
        );
    }
}

#[test]
fn resolve_drag_step_spec_rejects_non_string_selectors_and_negative_coords() {
    for (bad, needle) in [
        (
            json!({"from_selector": 123, "from_x": 10, "from_y": 20, "to_x": 30, "to_y": 40}),
            "drag 'from_selector' must be a non-empty string",
        ),
        (
            json!({"from_x": 10, "from_y": 20, "to_selector": true, "to_x": 30, "to_y": 40}),
            "drag 'to_selector' must be a non-empty string",
        ),
        (
            json!({"from_selector": "   ", "to_x": 30, "to_y": 40}),
            "drag 'from_selector' must be a non-empty string",
        ),
        (
            json!({"from_x": -1, "from_y": 20, "to_x": 30, "to_y": 40}),
            "drag 'from_x' must be a non-negative finite number",
        ),
        (
            json!({"from_x": 10, "from_y": -0.5, "to_x": 30, "to_y": 40}),
            "drag 'from_y' must be a non-negative finite number",
        ),
        (
            json!({"from_x": 10, "from_y": 20, "to_x": -10, "to_y": 40}),
            "drag 'to_x' must be a non-negative finite number",
        ),
        (
            json!({"from_x": 10, "from_y": 20, "to_x": 30, "to_y": -2}),
            "drag 'to_y' must be a non-negative finite number",
        ),
        (
            json!({"from_x": "10", "from_y": 20, "to_x": 30, "to_y": 40}),
            "drag 'from_x' must be a non-negative finite number",
        ),
    ] {
        let err = resolve_drag_step_spec(&bad).unwrap_err().to_string();
        assert!(
            err.contains(needle),
            "expected '{needle}' in '{err}' for {bad}"
        );
    }
}

#[test]
fn parse_wait_for_and_navigate_reject_invalid_condition_types_and_booleans() {
    for (bad, needle) in [
        (
            json!({"action": "wait_for", "selector": 123, "text": "ok"}),
            "wait_for 'selector' must be a non-empty string",
        ),
        (
            json!({"action": "wait_for", "selector": "   ", "text": "ok"}),
            "wait_for 'selector' must be a non-empty string",
        ),
        (
            json!({"action": "wait_for", "text": true}),
            "wait_for 'text' must be a non-empty string",
        ),
        (
            json!({"action": "wait_for", "text": "   ", "selector": "#ok"}),
            "wait_for 'text' must be a non-empty string",
        ),
        (
            json!({"action": "wait_for", "url_contains": 42}),
            "wait_for 'url_contains' must be a non-empty string",
        ),
        (
            json!({"action": "wait_for", "url_not_contains": ["login"]}),
            "wait_for 'url_not_contains' must be a non-empty string",
        ),
        (
            json!({"action": "wait_for", "selector": "#ready", "blocker_cleared": "true"}),
            "wait_for 'blocker_cleared' must be a boolean",
        ),
        (
            json!({"action": "wait_for", "blocker_cleared": 1}),
            "wait_for 'blocker_cleared' must be a boolean",
        ),
    ] {
        let err = parse_wait_for_spec(&bad).unwrap_err().to_string();
        assert!(
            err.contains(needle),
            "expected '{needle}' in '{err}' for {bad}"
        );
    }

    let wf_nulls = parse_wait_for_spec(&json!({
        "action": "wait_for",
        "selector": null,
        "text": "Ready",
        "url_contains": null,
        "url_not_contains": null,
        "blocker_cleared": null
    }))
    .unwrap();
    assert_eq!(wf_nulls.text.as_deref(), Some("Ready"));
    assert!(!wf_nulls.blocker_cleared);

    for bad in [
        json!({"action": "navigate", "url": "https://example.com", "wait_for_load": "false"}),
        json!({"action": "navigate", "url": "https://example.com", "wait_for_load": 0}),
    ] {
        let err = parse_navigate_spec(&bad).unwrap_err().to_string();
        assert!(
            err.contains("navigate 'wait_for_load' must be a boolean"),
            "expected boolean error in '{err}' for {bad}"
        );
    }

    let nav_null = parse_navigate_spec(&json!({
        "action": "navigate",
        "url": "https://example.com",
        "wait_for_load": null
    }))
    .unwrap();
    assert!(nav_null.wait_for_load);
}

#[test]
fn navigate_cdp_result_blocks_on_dialog_and_errors_on_error_text() {
    let blocked = classify_navigate_cdp_result(
        "https://example.com/next",
        &json!({
            "dialog_opened": {"type": "beforeunload", "message": "Leave site?"},
            "errorText": "net::ERR_ABORTED"
        }),
        None,
    )
    .unwrap()
    .expect("dialog_opened should take precedence and return blocked step payload");
    assert_eq!(blocked["action"], "navigate");
    assert_eq!(blocked["url"], "https://example.com/next");
    assert_eq!(blocked["ok"], false);
    assert_eq!(blocked["blocked_by_dialog"], true);
    assert_eq!(blocked["dialog_type"], "beforeunload");
    assert_eq!(blocked["dialog_message"], "Leave site?");
    assert_eq!(blocked["pending_dialog"]["type"], "beforeunload");
    assert!(blocked["hint"].as_str().is_some_and(|s| !s.is_empty()));

    let err = classify_navigate_cdp_result(
        "https://nonexistent.invalid",
        &json!({"frameId": "F1", "errorText": "net::ERR_NAME_NOT_RESOLVED"}),
        None,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("https://nonexistent.invalid") && err.contains("net::ERR_NAME_NOT_RESOLVED"),
        "expected url and errorText in error, got: {err}"
    );
}

#[test]
fn navigate_cdp_result_succeeds_when_no_dialog_and_no_error_text() {
    for ok_res in [
        json!({"frameId": "F1"}),
        json!({"frameId": "F1", "dialog_opened": null, "errorText": null}),
        json!({"frameId": "F1", "errorText": "   "}),
    ] {
        assert!(
            classify_navigate_cdp_result("https://example.com", &ok_res, None)
                .unwrap()
                .is_none(),
            "expected Ok(None) for clean navigate payload: {ok_res}"
        );
    }
}

#[test]
fn upload_cdp_result_blocks_on_dialog_and_succeeds_when_clean() {
    let blocked = classify_upload_cdp_result(
        2,
        &json!({"dialog_opened": {"type": "alert", "message": "Invalid file type"}}),
        None,
    );
    assert_eq!(blocked["action"], "upload");
    assert_eq!(blocked["ok"], false);
    assert_eq!(blocked["blocked_by_dialog"], true);
    assert_eq!(blocked["dialog_type"], "alert");
    assert_eq!(blocked["dialog_message"], "Invalid file type");
    assert_eq!(blocked["pending_dialog"]["type"], "alert");
    assert!(blocked["hint"].as_str().is_some_and(|s| !s.is_empty()));

    for clean in [json!({}), json!({"dialog_opened": null})] {
        let ok = classify_upload_cdp_result(2, &clean, None);
        assert_eq!(ok["action"], "upload");
        assert_eq!(ok["files"], 2);
        assert_eq!(ok["ok"], true);
        assert!(ok.get("blocked_by_dialog").is_none());
    }
}

#[test]
fn simple_step_cdp_result_blocks_on_dialog_object_and_bool_for_emulate_and_block_urls() {
    let blocked_emulate = classify_simple_step_cdp_result(
        "emulate",
        &json!({
            "dialog_opened": {"type": "alert", "message": "Resize blocked"}
        }),
    )
    .expect("dialog_opened object should produce blocked emulate payload");
    assert_eq!(blocked_emulate["action"], "emulate");
    assert_eq!(blocked_emulate["ok"], false);
    assert_eq!(blocked_emulate["blocked_by_dialog"], true);
    assert_eq!(blocked_emulate["dialog_type"], "alert");
    assert_eq!(blocked_emulate["dialog_message"], "Resize blocked");
    assert_eq!(blocked_emulate["pending_dialog"]["type"], "alert");
    assert!(blocked_emulate["hint"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    let blocked_urls =
        classify_simple_step_cdp_result("block_urls", &json!({"dialog_opened": true}))
            .expect("dialog_opened=true should produce blocked block_urls payload");
    assert_eq!(blocked_urls["action"], "block_urls");
    assert_eq!(blocked_urls["ok"], false);
    assert_eq!(blocked_urls["blocked_by_dialog"], true);
    assert_eq!(blocked_urls["dialog_type"], "unknown");
    assert_eq!(blocked_urls["dialog_message"], "");
    assert_eq!(blocked_urls["pending_dialog"]["type"], "unknown");
    assert!(blocked_urls["hint"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn simple_step_cdp_result_returns_none_for_clean_and_false_dialog_payloads() {
    for action in ["emulate", "block_urls"] {
        for clean in [
            json!({}),
            json!({"dialog_opened": null}),
            json!({"dialog_opened": false}),
        ] {
            assert!(
                classify_simple_step_cdp_result(action, &clean).is_none(),
                "expected None for clean {action} payload: {clean}"
            );
        }
    }
}
