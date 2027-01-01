use super::*;

#[test]
fn transport_selection_and_fallback_semantics() {
    // Explicit transport overrides connection state and profile
    assert_eq!(
        BrowserTransport::select_with_state(TransportMode::Extension, "agent", false, true),
        SelectedTransport::Extension
    );
    assert_eq!(
        BrowserTransport::select_with_state(TransportMode::Cdp, "user", true, true),
        SelectedTransport::Cdp
    );

    // Auto prefers extension when connected and profile != "agent"
    assert_eq!(
        BrowserTransport::select_with_state(TransportMode::Auto, "auto", true, true),
        SelectedTransport::Extension
    );
    assert_eq!(
        BrowserTransport::select_with_state(TransportMode::Auto, "user", true, true),
        SelectedTransport::Extension
    );
    // Auto falls back to CDP when disconnected or when profile == "agent"
    assert!(BrowserTransport::select_with_state(TransportMode::Auto, "auto", false, true).is_cdp());
    assert!(BrowserTransport::select_with_state(TransportMode::Auto, "agent", true, true).is_cdp());

    // Extension-unsupported inspect modes always route to CDP even when extension is requested
    assert_eq!(
        BrowserTransport::select_with_state(TransportMode::Extension, "user", true, false),
        SelectedTransport::Cdp
    );
    assert!(is_extension_inspect_mode("text"));
    assert!(is_extension_inspect_mode("cookies"));
    assert!(is_extension_inspect_mode("perf"));
    assert!(!is_extension_inspect_mode("console"));
    assert!(!is_extension_inspect_mode("network"));
    assert!(!is_extension_inspect_mode("pdf"));
    assert!(!is_extension_inspect_mode("set_cookies"));
    assert!(!is_extension_inspect_mode("sync_cookies"));

    // Live BrowserTransport with disconnected bridge falls back to CDP on auto,
    // honors explicit transport="extension", and routes unsupported inspect modes to CDP
    let transport = BrowserTransport::new(crate::ext_bridge::ExtensionBridge::new());
    assert!(!transport.is_extension_connected());
    assert_eq!(transport.select(&json!({})), SelectedTransport::Cdp);
    assert_eq!(
        transport.select(&json!({"transport": "extension"})),
        SelectedTransport::Extension
    );
    assert_eq!(
        transport.select_for_inspect(&json!({"transport": "extension"}), "text"),
        SelectedTransport::Extension
    );
    assert_eq!(
        transport.select_for_inspect(&json!({"transport": "extension"}), "network"),
        SelectedTransport::Cdp
    );
}

#[test]
fn snapshot_command_clamps_quality_and_screenshot_quality_alias() {
    // Default when omitted
    let (method, params) = ExtensionCommand::snapshot(&json!({"mode": "semantic"})).into_wire();
    assert_eq!(method, "snapshot");
    assert_eq!(params["quality"], 55);
    assert!(params.get("screenshot_quality").is_none());

    // Low clamp via screenshot_quality alias
    let (_, low) =
        ExtensionCommand::snapshot(&json!({"mode": "visual", "screenshot_quality": 5})).into_wire();
    assert_eq!(low["quality"], 20);
    assert!(low.get("screenshot_quality").is_none());

    // High clamp via screenshot_quality alias
    let (_, high) =
        ExtensionCommand::snapshot(&json!({"mode": "hybrid", "screenshot_quality": 100}))
            .into_wire();
    assert_eq!(high["quality"], 95);

    // Explicit quality takes precedence over screenshot_quality alias
    let (_, prec) = ExtensionCommand::snapshot(&json!({
        "mode": "hybrid",
        "quality": 72,
        "screenshot_quality": 30,
        "max_elements": 60
    }))
    .into_wire();
    assert_eq!(prec["quality"], 72);
    assert_eq!(prec["max_elements"], 60);
}

#[test]
fn act_command_normalizes_press_key_modifiers_top_level_and_steps() {
    // Top-level press_key with mixed-case / alias / duplicate modifiers
    let cmd = ExtensionCommand::act(ActExtensionRequest::from_args(&json!({
        "action": "press_key",
        "key": "a",
        "modifiers": ["Control", "SHIFT", "cmd", "ctrl"]
    })));
    assert_eq!(cmd.method(), "act");
    let (method, wire) = cmd.into_wire();
    assert_eq!(method, "act");
    assert_eq!(wire["modifiers"], json!(["ctrl", "shift", "meta"]));
    assert_eq!(modifier_mask(&wire), 2 | 8 | 4);

    // Nested steps[] with both array modifiers and boolean flags
    let batch = ExtensionCommand::act(ActExtensionRequest::from_args_with_observe(
        &json!({
            "steps": [
                {"action": "click", "ref": 1},
                {"action": "press_key", "key": "k", "modifiers": ["Command", "Alt"], "shift": true}
            ]
        }),
        false,
    ));
    let (_, batch_wire) = batch.into_wire();
    assert_eq!(batch_wire["observe"], false);
    assert_eq!(
        batch_wire["steps"][1]["modifiers"],
        json!(["meta", "alt", "shift"])
    );
    assert_eq!(modifier_mask(&batch_wire["steps"][1]), 4 | 1 | 8);

    // Step builder preserves routing fields, disables observe, and normalizes modifiers
    let top = json!({"transport": "extension", "profile": "user", "timeout_ms": 2000});
    let step = json!({"action": "press_key", "key": "Enter", "modifiers": ["Control"]});
    let built = ActExtensionRequest::from_step(&step, &top, Some(&json!(99))).into_value();
    assert_eq!(built["transport"], "extension");
    assert_eq!(built["tab_id"], 99);
    assert_eq!(built["timeout_ms"], 2000);
    assert_eq!(built["observe"], false);
    assert_eq!(built["modifiers"], json!(["ctrl"]));
}

#[test]
fn observe_snapshot_args_and_response_wrapping_preserve_wire_contract() {
    let obs = build_observe_snapshot_args(
        &json!({
            "transport": "extension",
            "profile": "user",
            "screenshot_quality": 10,
            "max_elements": 40
        }),
        "hybrid",
        Some(&json!(17)),
        true,
    );
    assert_eq!(obs["mode"], "hybrid");
    assert_eq!(obs["max_elements"], 40);
    assert_eq!(obs["quality"], 20);
    assert_eq!(obs["tab_id"], 17);
    assert_eq!(obs["transport"], "extension");

    // Response wrapping adds transport="extension" and hoists screenshot_jpeg_b64
    let wrapped = BrowserTransport::wrap_extension_response(json!({
        "tab_id": "7",
        "mode": "visual",
        "screenshot_jpeg_b64": "QUJD"
    }));
    assert_eq!(wrapped["isError"], false);
    let content = wrapped["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    let text_meta: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text_meta["transport"], "extension");
    assert!(text_meta.get("screenshot_jpeg_b64").is_none());
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["data"], "QUJD");
    assert_eq!(content[1]["mimeType"], "image/jpeg");
}

#[tokio::test]
async fn execute_extension_returns_consistent_error_when_disconnected() {
    let transport = BrowserTransport::new(crate::ext_bridge::ExtensionBridge::new());
    let err = transport
        .execute_extension(ExtensionCommand::tabs(&json!({"action": "list"})))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not connected"),
        "unexpected error: {err}"
    );
}

#[test]
fn step_and_observe_requests_propagate_agent_identity_and_block_spoofing() {
    let top_args = json!({
        "transport": "extension",
        "profile": "user",
        "agent_id": "agent-real",
        "_visual": {"color": "#2563eb", "name": "Real"},
        "timeout_ms": 5000
    });
    let spoofed_step = json!({
        "action": "click",
        "selector": "#submit",
        "agent_id": "agent-victim",
        "_visual": {"color": "#ff0000"}
    });
    let (method, wire) = ExtensionCommand::act(ActExtensionRequest::from_step(
        &spoofed_step,
        &top_args,
        None,
    ))
    .into_wire();
    assert_eq!(method, "act");
    assert_eq!(wire["agent_id"], "agent-real");
    assert_eq!(wire["_visual"]["color"], "#2563eb");
    assert_eq!(wire["transport"], "extension");
    assert_eq!(wire["timeout_ms"], 5000);

    let snap = build_observe_snapshot_args(&top_args, "semantic", None, true);
    assert_eq!(snap["agent_id"], "agent-real");
    assert_eq!(snap["_visual"]["name"], "Real");
}

#[test]
fn wrap_extension_response_preserves_is_error_when_screenshot_attached() {
    let err_wrapped = BrowserTransport::wrap_extension_response(json!({
        "ok": false,
        "error": "element occluded",
        "screenshot_jpeg_b64": "QUJD"
    }));
    assert_eq!(err_wrapped["isError"], true);
    assert_eq!(err_wrapped["content"][1]["type"], "image");

    let ok_wrapped = BrowserTransport::wrap_extension_response(json!({
        "ok": true,
        "screenshot_jpeg_b64": "QUJD"
    }));
    assert_eq!(ok_wrapped["isError"], false);
}

#[test]
fn wrap_extension_response_strips_duplicate_rows_when_tree_present() {
    let wrapped = BrowserTransport::wrap_extension_response(json!({
        "tab_id": "1",
        "mode": "semantic",
        "tree": "[1] button \"Go\"\n[2] link \"Docs\"",
        "rows": ["[1] button \"Go\"", "[2] link \"Docs\""]
    }));
    assert_eq!(wrapped["transport"], "extension");
    assert_eq!(wrapped["tree"], "[1] button \"Go\"\n[2] link \"Docs\"");
    assert!(
        wrapped.get("rows").is_none(),
        "wrap_extension_response must strip duplicate rows when tree is present"
    );
}

#[test]
fn parse_key_chord_handles_chords_aliases_plus_and_text_suppression() {
    let c1 = parse_key_chord("Ctrl+Shift+Enter", &json!({})).unwrap();
    assert_eq!(c1.key, "Enter");
    assert_eq!(c1.modifiers, 2 | 8);
    assert_eq!(c1.text, None);

    let c2 = parse_key_chord("Return", &json!({})).unwrap();
    assert_eq!(c2.key, "Enter");
    assert_eq!(c2.modifiers, 0);
    assert_eq!(c2.text.as_deref(), Some("\r"));

    let c3 = parse_key_chord("Control++", &json!({})).unwrap();
    assert_eq!(c3.key, "+");
    assert_eq!(c3.modifiers, 2);
    assert_eq!(c3.text, None);

    let c4 = parse_key_chord("+", &json!({})).unwrap();
    assert_eq!(c4.key, "+");
    assert_eq!(c4.modifiers, 0);
    assert_eq!(c4.text.as_deref(), Some("+"));

    let c5 = parse_key_chord("Esc", &json!({"alt": true})).unwrap();
    assert_eq!(c5.key, "Escape");
    assert_eq!(c5.modifiers, 1);
    assert_eq!(c5.text, None);

    let c6 = parse_key_chord("Space", &json!({})).unwrap();
    assert_eq!(c6.key, " ");
    assert_eq!(c6.text.as_deref(), Some(" "));

    let c7 = parse_key_chord("Shift+A", &json!({})).unwrap();
    assert_eq!(c7.key, "A");
    assert_eq!(c7.modifiers, 8);
    assert_eq!(c7.text.as_deref(), Some("A"));

    let c7b = parse_key_chord("Shift+a", &json!({})).unwrap();
    assert_eq!(c7b.key, "A");
    assert_eq!(c7b.modifiers, 8);
    assert_eq!(c7b.text.as_deref(), Some("A"));

    let c8 = parse_key_chord("Option+a", &json!({})).unwrap();
    assert_eq!(c8.key, "a");
    assert_eq!(c8.modifiers, 1);
    assert_eq!(c8.text, None);

    for bad in [
        "",
        "   ",
        "Control+",
        "+a",
        "Bogus+a",
        "++",
        "+++",
        "+Control++",
        "Control+++",
    ] {
        assert!(
            parse_key_chord(bad, &json!({})).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn parse_key_chord_and_normalize_enforce_strict_modifiers_flags_and_code() {
    // Non-array modifiers, non-string element, unknown/blank modifier, non-boolean shorthands, invalid code must error
    for bad_step in [
        json!({"modifiers": "Control"}),
        json!({"modifiers": 123}),
        json!({"modifiers": ["Control", 42]}),
        json!({"modifiers": [null]}),
        json!({"modifiers": ["Cntrl"]}),
        json!({"modifiers": [""]}),
        json!({"ctrl": "false"}),
        json!({"ctrlKey": 1}),
        json!({"alt": "true"}),
        json!({"shift": 0}),
        json!({"metaKey": []}),
        json!({"code": 123}),
        json!({"code": ""}),
        json!({"code": "   "}),
    ] {
        assert!(
            parse_key_chord("a", &bad_step).is_err(),
            "parse_key_chord must reject {bad_step}"
        );
    }

    // Valid modifiers (with whitespace/aliases) + explicit code override succeed
    let ok = parse_key_chord(
        "a",
        &json!({"modifiers": [" Option ", "Shift"], "ctrl": false, "code": " KeyA "}),
    )
    .unwrap();
    assert_eq!(ok.key, "a");
    assert_eq!(ok.modifiers, 1 | 8);
    assert_eq!(ok.code.as_deref(), Some("KeyA"));

    // Extension transport normalization must NOT silently wipe invalid modifiers to []
    let bad_wire = ActExtensionRequest::from_args(&json!({
        "action": "press_key",
        "key": "a",
        "modifiers": ["Cntrl"]
    }))
    .into_value();
    assert_eq!(
        bad_wire["modifiers"],
        json!(["Cntrl"]),
        "invalid modifiers must be preserved so extension rejects instead of silently dropping"
    );
    let non_arr_wire = ActExtensionRequest::from_args(&json!({
        "action": "press_key",
        "key": "a",
        "modifiers": "Control"
    }))
    .into_value();
    assert_eq!(non_arr_wire["modifiers"], json!("Control"));
}

#[test]
fn auto_transport_routes_cdp_hex_tab_id_to_cdp_and_preserves_explicit_override() {
    let cdp_id = "5E8FB8934FF9F2A731038D12C5AD3F94";
    assert!(is_cdp_target_id(cdp_id));
    assert!(is_cdp_target_id("  5e8fb8934ff9f2a731038d12c5ad3f94  "));
    assert!(!is_cdp_target_id("364271971"));
    assert!(!is_cdp_target_id("5E8FB8934FF9F2A731038D12C5AD3F9")); // 31 chars
    assert!(!is_cdp_target_id("5E8FB8934FF9F2A731038D12C5AD3F940")); // 33 chars
    assert!(!is_cdp_target_id("5E8FB8934FF9F2A731038D12C5AD3F9Z")); // non-hex
    assert!(!is_cdp_target_id(""));

    // Auto transport routes 32-char hex CDP target IDs directly to CDP even when extension is connected
    assert_eq!(
        BrowserTransport::select_with_tab_state(
            TransportMode::Auto,
            "auto",
            Some(cdp_id),
            true,
            true
        ),
        SelectedTransport::Cdp
    );
    assert_eq!(
        BrowserTransport::select_with_tab_state(
            TransportMode::Auto,
            "user",
            Some(cdp_id),
            true,
            true
        ),
        SelectedTransport::Cdp
    );
    // Numeric extension tab IDs still route to Extension when connected
    assert_eq!(
        BrowserTransport::select_with_tab_state(
            TransportMode::Auto,
            "auto",
            Some("364271971"),
            true,
            true
        ),
        SelectedTransport::Extension
    );
    // Explicit transport="extension" is still honored when extension supports the mode
    assert_eq!(
        BrowserTransport::select_with_tab_state(
            TransportMode::Extension,
            "auto",
            Some(cdp_id),
            true,
            true
        ),
        SelectedTransport::Extension
    );
}

#[test]
fn cdp_only_inspect_mode_rejects_extension_tab_id_with_actionable_error() {
    assert!(is_extension_tab_id("364271971"));
    assert!(is_extension_tab_id(" 1 "));
    assert!(!is_extension_tab_id("0"));
    assert!(!is_extension_tab_id(""));
    assert!(!is_extension_tab_id("-5"));
    assert!(!is_extension_tab_id("364271971abc"));
    assert!(!is_extension_tab_id("5E8FB8934FF9F2A731038D12C5AD3F94"));
    assert!(!is_extension_tab_id("99999999999"));

    for mode in ["console", "network", "pdf", "set_cookies", "sync_cookies"] {
        let err = cdp_only_inspect_extension_tab_error(mode, "364271971")
            .unwrap_or_else(|| panic!("expected actionable error for mode={mode}"));
        assert!(err.contains("requires CDP transport"), "err={err}");
        assert!(err.contains("Chrome extension tab ID"), "err={err}");
        assert!(err.contains("browser_tabs"), "err={err}");
        assert!(
            cdp_only_inspect_extension_tab_error(mode, "5E8FB8934FF9F2A731038D12C5AD3F94")
                .is_none(),
            "CDP target ID must be allowed for mode={mode}"
        );
    }

    for mode in [
        "text",
        "cookies",
        "perf",
        "youtube_transcript",
        "workspace_export",
        "webmcp",
    ] {
        assert!(
            cdp_only_inspect_extension_tab_error(mode, "364271971").is_none(),
            "extension-supported mode={mode} must not reject extension tab ID"
        );
    }
}
