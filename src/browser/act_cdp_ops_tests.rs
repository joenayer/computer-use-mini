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
