use super::frame_fence_parse::{MAX_GEOMETRY_JSON_DEPTH, MAX_GEOMETRY_JSON_VISITS};
use super::*;

#[test]
fn deterministic_frame_id_changes_when_window_moves_or_resizes() {
    let base = FrameSignature {
        pid: Some(1234),
        window_id: Some(9001),
        title: Some("Editor".to_string()),
        geometry: Some(WindowGeometry {
            x: 100,
            y: 200,
            width: 800,
            height: 600,
        }),
        mode: "hybrid".to_string(),
    };
    let same = base.clone();
    let moved = FrameSignature {
        geometry: Some(WindowGeometry {
            x: 140,
            y: 200,
            width: 800,
            height: 600,
        }),
        ..base.clone()
    };
    let id1 = compute_frame_id(&base);
    let id2 = compute_frame_id(&same);
    let id3 = compute_frame_id(&moved);
    assert!(id1.starts_with("frm_"));
    assert_eq!(id1.len(), 20);
    assert_eq!(id1, id2);
    assert_ne!(id1, id3);
}

#[test]
fn parses_x11_and_json_window_geometry() {
    assert_eq!(
        parse_geometry_from_text("window_id=42 pid=99 \"Docs\" 1280x720+10-20 app=chrome"),
        Some(WindowGeometry {
            x: 10,
            y: -20,
            width: 1280,
            height: 720,
        })
    );
    assert_eq!(
        extract_geometry_from_json(&json!({
            "bounds": {"x": 50, "y": 60, "width": 1000, "height": 500}
        })),
        Some(WindowGeometry {
            x: 50,
            y: 60,
            width: 1000,
            height: 500,
        })
    );
}

#[test]
fn verify_expected_frame_passes_on_unchanged_window_and_rejects_shifted_window() {
    let store = FrameFenceStore::new();
    let obs_payload = json!({
        "content": [{
            "type": "text",
            "text": "window_id=501 pid=42 \"Settings\" 800x600+0+0"
        }]
    });
    let sig = extract_frame_signature(
        "hybrid",
        &json!({"pid": 42, "window_id": 501}),
        &obs_payload,
    )
    .expect("signature");
    let recorded = store.record(sig);

    let same_windows = json!({
        "content": [{
            "type": "text",
            "text": json!({"windows": [{"pid": 42, "window_id": 501, "title": "Settings", "bounds": {"x": 0, "y": 0, "width": 800, "height": 600}}]}).to_string()
        }]
    });
    assert!(verify_expected_frame(
        &recorded.frame_id,
        store.get(&recorded.frame_id).as_ref(),
        &same_windows,
        Some(42),
        Some(501)
    )
    .is_ok());

    let moved_windows = json!({
        "content": [{
            "type": "text",
            "text": json!({"windows": [{"pid": 42, "window_id": 501, "title": "Settings", "bounds": {"x": 120, "y": 40, "width": 800, "height": 600}}]}).to_string()
        }]
    });
    let err = verify_expected_frame(
        &recorded.frame_id,
        store.get(&recorded.frame_id).as_ref(),
        &moved_windows,
        Some(42),
        Some(501),
    )
    .expect_err("shifted window must fail closed");
    assert_eq!(err["ok"], json!(false));
    assert_eq!(err["stale_frame"], json!(true));
    assert_eq!(err["expected_geometry"], json!("800x600+0+0"));
    assert_eq!(err["current_geometry"], json!("800x600+120+40"));
}

#[test]
fn verify_expected_frame_fails_closed_on_unknown_frame_or_missing_window() {
    let windows = json!({
        "content": [{
            "type": "text",
            "text": json!({"windows": [{"pid": 42, "window_id": 501, "title": "Settings", "bounds": {"x": 0, "y": 0, "width": 800, "height": 600}}]}).to_string()
        }]
    });
    let err = verify_expected_frame("frm_0000000000000000", None, &windows, Some(42), Some(501))
        .expect_err("unknown frame_id must fail closed");
    assert_eq!(err["stale_frame"], json!(true));

    let empty = json!({"content": [{"type": "text", "text": "{\"windows\": []}"}]});
    let missing = verify_expected_frame("frm_0000000000000000", None, &empty, Some(42), Some(501))
        .expect_err("missing window must fail closed");
    assert_eq!(missing["stale_frame"], json!(true));
}

#[test]
fn extract_geometry_from_json_respects_max_depth() {
    let leaf = json!({"x": 10, "y": 20, "width": 800, "height": 600});
    let wrap = |levels: usize| {
        let mut v = leaf.clone();
        for _ in 0..levels {
            v = json!({"bounds": v});
        }
        v
    };
    assert_eq!(
        extract_geometry_from_json(&wrap(MAX_GEOMETRY_JSON_DEPTH - 1)),
        Some(WindowGeometry {
            x: 10,
            y: 20,
            width: 800,
            height: 600,
        })
    );
    assert_eq!(
        extract_geometry_from_json(&wrap(MAX_GEOMETRY_JSON_DEPTH)),
        None
    );
    assert_eq!(extract_geometry_from_json(&wrap(64)), None);
}

#[test]
fn extract_geometry_from_json_respects_visit_budget() {
    // Build a 5-way branching tree of depth 4 (1 + 5 + 25 + 125 = 156 nodes > MAX_GEOMETRY_JSON_VISITS)
    // with a valid geometry only on the final `window_bounds` branch so traversal exhausts the budget.
    fn build_decoy(levels: usize) -> Value {
        if levels == 0 {
            return json!({});
        }
        let child = build_decoy(levels - 1);
        json!({
            "bounds": child.clone(),
            "frame": child.clone(),
            "rect": child.clone(),
            "geometry": child.clone(),
            "window_bounds": child,
        })
    }
    let decoy = build_decoy(3);
    let crafted = json!({
        "bounds": decoy.clone(),
        "frame": decoy.clone(),
        "rect": decoy.clone(),
        "geometry": decoy,
        "window_bounds": {"x": 1, "y": 2, "width": 300, "height": 200},
    });
    const {
        assert!(MAX_GEOMETRY_JSON_VISITS < 156);
    }
    assert_eq!(extract_geometry_from_json(&crafted), None);
}

#[test]
fn compute_frame_id_hashes_mode_when_title_is_whitespace_only() {
    let sig_a = FrameSignature {
        pid: None,
        window_id: None,
        title: Some("   \t ".to_string()),
        geometry: None,
        mode: "desktop".to_string(),
    };
    let sig_b = FrameSignature {
        mode: "hybrid".to_string(),
        ..sig_a.clone()
    };
    let sig_a_none = FrameSignature {
        title: None,
        ..sig_a.clone()
    };
    assert_ne!(compute_frame_id(&sig_a), compute_frame_id(&sig_b));
    assert_eq!(compute_frame_id(&sig_a), compute_frame_id(&sig_a_none));
}
