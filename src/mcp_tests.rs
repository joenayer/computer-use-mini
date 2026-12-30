use super::*;
use std::collections::HashMap;

#[test]
fn interpolates_step_templates() {
    let mut ctx = HashMap::new();
    ctx.insert(
        "s1".to_string(),
        json!({"stdout": "world", "pid": 1234, "alive": true, "nested": {"count": 42, "0": "zero_key"}}),
    );
    let input = json!({
        "cmd": "echo hello ${{steps.s1.stdout}} ${{steps.s1.nested.count}}",
        "pid": "${{steps.s1.pid}}",
        "alive": "${{steps.s1.alive}}",
        "num_key": "${{steps.s1.nested.0}}",
        "unchanged": "${{steps.missing.field}}"
    });
    let out = interpolate_value(&input, &ctx);
    assert_eq!(out["cmd"], "echo hello world 42");
    assert_eq!(out["pid"], json!(1234));
    assert_eq!(out["alive"], json!(true));
    assert_eq!(out["num_key"], json!("zero_key"));
    assert_eq!(out["unchanged"], "${{steps.missing.field}}");
}

fn value_matches_schema_branch(val: &Value, schema: &Value) -> bool {
    let Some(ty) = schema.get("type").and_then(|v| v.as_str()) else {
        return false;
    };
    let matches_type = match ty {
        "string" => val.is_string(),
        "boolean" => val.is_boolean(),
        "integer" => val.is_i64() || val.is_u64(),
        "number" => val.is_number(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        _ => false,
    };
    if !matches_type {
        return false;
    }
    if let Some(en) = schema.get("enum").and_then(|v| v.as_array()) {
        return en.contains(val);
    }
    true
}

#[test]
fn schemas_are_strict_and_annotated() {
    let defs = tool_definitions();
    let arr = defs.as_array().unwrap();
    assert_eq!(arr.len(), 21);
    for t in arr {
        assert!(t["annotations"].is_object());
        for (pname, prop) in t["inputSchema"]["properties"].as_object().unwrap() {
            let has_type = prop.get("type").is_some();
            let has_valid_any_of =
                prop.get("anyOf")
                    .and_then(|v| v.as_array())
                    .is_some_and(|branches| {
                        !branches.is_empty() && branches.iter().all(|b| b.get("type").is_some())
                    });
            assert!(
                has_type || has_valid_any_of,
                "untyped prop '{pname}' in {}",
                t["name"]
            );
        }
    }
}

#[test]
fn schemas_match_policy_all_tools_and_valid_defaults() {
    let defs = tool_definitions();
    let arr = defs.as_array().unwrap();
    let mut names: Vec<&str> = arr.iter().map(|t| t["name"].as_str().unwrap()).collect();
    let mut expected: Vec<&str> = policy::ALL_TOOLS.to_vec();
    names.sort_unstable();
    expected.sort_unstable();
    assert_eq!(names, expected, "tool_definitions drifted from ALL_TOOLS");

    for t in arr {
        let tname = t["name"].as_str().unwrap();
        let schema = &t["inputSchema"];
        let props = schema["properties"].as_object().unwrap();
        if let Some(req) = schema.get("required").and_then(|v| v.as_array()) {
            for r in req {
                let key = r.as_str().unwrap();
                assert!(
                    props.contains_key(key),
                    "required field '{key}' missing from properties in '{tname}'"
                );
            }
        }
        for (pname, prop) in props {
            if let Some(def) = prop.get("default") {
                let valid_default =
                    if let Some(branches) = prop.get("anyOf").and_then(|v| v.as_array()) {
                        branches.iter().any(|b| value_matches_schema_branch(def, b))
                    } else {
                        value_matches_schema_branch(def, prop)
                    };
                assert!(
                    valid_default,
                    "default for '{tname}.{pname}' does not match schema"
                );
            }
        }
    }

    let ro = PermissionSet::from_preset("readonly");
    let ro_defs = filtered_tool_definitions(&ro);
    let ro_names: Vec<&str> = ro_defs
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(ro_names.contains(&"fs_read"));
    assert!(!ro_names.contains(&"shell_exec"));
    assert!(!ro_names.contains(&"pty_start"));
    assert!(!ro_names.contains(&"fs_write"));
}

#[test]
fn browser_act_observe_schema_accepts_bool_or_mode_string() {
    let defs = tool_definitions();
    let browser_act = defs
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "browser_act")
        .expect("browser_act schema present");
    let observe = &browser_act["inputSchema"]["properties"]["observe"];
    assert_eq!(observe["default"], json!(false));
    let branches = observe["anyOf"]
        .as_array()
        .expect("observe should use anyOf");
    assert_eq!(branches.len(), 2);
    assert!(branches
        .iter()
        .any(|b| value_matches_schema_branch(&json!(true), b)));
    assert!(branches
        .iter()
        .any(|b| value_matches_schema_branch(&json!(false), b)));
    for mode in ["diff", "semantic", "hybrid"] {
        assert!(
            branches
                .iter()
                .any(|b| value_matches_schema_branch(&json!(mode), b)),
            "observe schema should accept '{mode}'"
        );
    }
    for invalid in [json!("visual"), json!("invalid"), json!(123), json!([])] {
        assert!(
            !branches
                .iter()
                .any(|b| value_matches_schema_branch(&invalid, b)),
            "observe schema should reject {invalid}"
        );
    }
}

#[test]
fn interpolates_step_templates_edge_cases() {
    let mut ctx = HashMap::new();
    ctx.insert(
        "0".to_string(),
        json!({
            "stdout": "${{steps.s2.secret}}",
            "self_ref": "${{steps.0.self_ref}}",
            "items": ["alpha", "beta"]
        }),
    );
    ctx.insert(
        "s2".to_string(),
        json!({"secret": "TOP_SECRET", "key": "items"}),
    );

    let input = json!({
        "by_idx": "${{steps.0.items.1}}",
        "oob": "${{steps.0.items.99}}",
        "neg": "${{steps.0.items.-1}}",
        "missing_idx": "${{steps.99.stdout}}",
        "empty_seg": "${{steps.0..items}}",
        "trailing_dot": "${{steps.0.items.}}",
        "second_order": "val=${{steps.0.stdout}}",
        "cyclic": "val=${{steps.0.self_ref}}",
        "nested": "${{steps.0.${{steps.s2.key}}}}"
    });

    let out = interpolate_value(&input, &ctx);
    assert_eq!(out["by_idx"], "beta");
    assert_eq!(out["oob"], "${{steps.0.items.99}}");
    assert_eq!(out["neg"], "${{steps.0.items.-1}}");
    assert_eq!(out["missing_idx"], "${{steps.99.stdout}}");
    assert_eq!(out["empty_seg"], "${{steps.0..items}}");
    assert_eq!(out["trailing_dot"], "${{steps.0.items.}}");
    // Single-pass: must NOT re-expand template syntax inside a step's output
    assert_eq!(out["second_order"], "val=${{steps.s2.secret}}");
    assert_eq!(out["cyclic"], "val=${{steps.0.self_ref}}");
    assert_eq!(out["nested"], "${{steps.0.${{steps.s2.key}}}}");
}

#[test]
fn interpolates_oversized_multibyte_payload_without_oom_or_panic() {
    let mut ctx = HashMap::new();
    // ~100 KiB of 4-byte emoji
    let big = "🚀".repeat(25_000);
    ctx.insert("s1".to_string(), json!({"blob": big}));

    // Amplification attempt: 20x 100 KiB = 2 MiB
    let repeated = "${{steps.s1.blob}}".repeat(20);
    let out = interpolate_value(&json!({"data": repeated}), &ctx);
    let s = out["data"].as_str().unwrap();
    assert!(s.len() <= MAX_INTERPOLATED_BYTES);
    assert!(std::str::from_utf8(s.as_bytes()).is_ok());

    // Exact match on oversized string (> MAX_INTERPOLATED_BYTES)
    let huge = "日".repeat(MAX_INTERPOLATED_BYTES); // 3x limit
    ctx.insert("s2".to_string(), json!({"huge": huge}));
    let out_exact = interpolate_value(&json!({"data": "${{steps.s2.huge}}"}), &ctx);
    let s_exact = out_exact["data"].as_str().unwrap();
    assert!(s_exact.len() <= MAX_INTERPOLATED_BYTES);
    assert!(std::str::from_utf8(s_exact.as_bytes()).is_ok());

    // Deeply nested JSON does not stack overflow
    let mut deep = json!("${{steps.s1.blob}}");
    for _ in 0..64 {
        deep = json!([deep]);
    }
    let _ = interpolate_value(&deep, &ctx);
}

#[test]
fn batch_is_error_propagates_blocked_and_policy_denied() {
    assert!(result_is_blocked(&json!({"blocked": true})));
    assert!(result_is_blocked(&json!({"policy_denied": true})));
    assert!(!result_is_blocked(&json!({"ok": true})));
    assert!(result_is_error(&json!({"isError": true})));
    assert!(result_is_error(&json!({"blocked": true})));

    // Blocked / policy-denied step MUST propagate isError even when continue_on_error=true
    assert!(batch_should_set_is_error(true, true, true));
    assert!(batch_should_set_is_error(true, true, false));
    // Non-blocked step error respects continue_on_error
    assert!(!batch_should_set_is_error(true, false, true));
    assert!(batch_should_set_is_error(true, false, false));
    assert!(!batch_should_set_is_error(false, false, false));
}

#[test]
fn jsonrpc_envelope_validation_handles_spec_edge_cases() {
    // Non-object -> -32600
    match parse_rpc_envelope(&json!([1, 2, 3])) {
        RpcEnvelope::Error(e) => {
            assert_eq!(e["error"]["code"], -32600);
            assert_eq!(e["id"], Value::Null);
        }
        _ => panic!("expected -32600 for non-object"),
    }

    // Invalid id types -> -32600 with id=null
    for bad_id in [json!({"a": 1}), json!([1]), json!(true)] {
        match parse_rpc_envelope(&json!({"jsonrpc": "2.0", "id": bad_id, "method": "ping"})) {
            RpcEnvelope::Error(e) => {
                assert_eq!(e["error"]["code"], -32600);
                assert_eq!(e["id"], Value::Null);
            }
            _ => panic!("expected -32600 for invalid id"),
        }
    }

    // Notification (missing id)
    assert!(matches!(
        parse_rpc_envelope(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
        RpcEnvelope::Notification
    ));

    // Explicit id=null is a Request, not a Notification
    match parse_rpc_envelope(&json!({"jsonrpc": "2.0", "id": null, "method": "ping"})) {
        RpcEnvelope::Request { id, method, .. } => {
            assert_eq!(id, Value::Null);
            assert_eq!(method, "ping");
        }
        _ => panic!("expected Request for explicit id=null"),
    }

    // Scalar params -> -32600
    match parse_rpc_envelope(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": 42})) {
        RpcEnvelope::Error(e) => assert_eq!(e["error"]["code"], -32600),
        _ => panic!("expected -32600 for scalar params"),
    }

    // Array params -> -32602 (MCP methods expect object params)
    match parse_rpc_envelope(
        &json!({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": [1, 2]}),
    ) {
        RpcEnvelope::Error(e) => {
            assert_eq!(e["error"]["code"], -32602);
            assert_eq!(e["id"], 2);
        }
        _ => panic!("expected -32602 for array params"),
    }
}

#[test]
fn provisioned_agent_cannot_spoof_browser_agent_id() {
    let tmp_path = std::env::temp_dir().join(format!(
        "mini_mcp_agent_id_test_{}.json",
        uuid::Uuid::new_v4().simple()
    ));
    let store = PolicyStore::load_from(tmp_path.clone());

    let mut spoofed_args = json!({"action": "list", "agent_id": "agent-b"});
    inject_browser_agent_identity(&store, Some("agent-a"), &mut spoofed_args);
    assert_eq!(spoofed_args["agent_id"], json!("agent-a"));
    assert_eq!(spoofed_args["_visual"]["id"], json!("agent-a"));

    // Primary agent (agent_id = None) retains explicit caller-supplied agent_id if provided.
    let mut primary_args = json!({"action": "list", "agent_id": "agent-b"});
    inject_browser_agent_identity(&store, None, &mut primary_args);
    assert_eq!(primary_args["agent_id"], json!("agent-b"));
    assert_eq!(primary_args["_visual"]["id"], json!("agent-b"));

    let _ = std::fs::remove_file(&tmp_path);
}

#[test]
fn browser_act_schema_actions_have_cdp_and_mv3_parity() {
    let defs = tool_definitions();
    let browser_act = defs
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "browser_act")
        .expect("browser_act schema present");
    let actions = browser_act["inputSchema"]["properties"]["action"]["enum"]
        .as_array()
        .expect("browser_act action enum present");
    let cdp_src = include_str!("browser/act_steps.rs");
    let mv3_src = [
        include_str!("../extension/background.js"),
        include_str!("../extension/lib/actions.js"),
        include_str!("../extension/lib/actions_injected.js"),
        include_str!("../extension/lib/inspect.js"),
        include_str!("../extension/lib/snapshot.js"),
    ]
    .join("\n");

    for val in actions {
        let act = val.as_str().expect("action string");
        // ask_user is intercepted in Rust before transport dispatch.
        if act == "ask_user" {
            continue;
        }
        let cdp_needle = format!("\"{act}\"");
        assert!(
            cdp_src.contains(&cdp_needle),
            "browser_act action '{act}' missing from CDP handler src/browser/act_steps.rs"
        );
        let mv3_needle = format!("action === \"{act}\"");
        assert!(
            mv3_src.contains(&mv3_needle),
            "browser_act action '{act}' missing from MV3 handler extension/lib/"
        );
    }
    assert!(
        mv3_src.contains("params.fetch_url"),
        "browser_eval fetch_url missing from MV3 handler extension/lib/inspect.js"
    );
    assert!(
        mv3_src.contains("step.modifiers"),
        "browser_act press_key modifiers missing from MV3 handler extension/lib/actions_injected.js"
    );
    assert!(
        mv3_src.contains("params.screenshot_quality"),
        "browser_snapshot screenshot_quality fallback missing from MV3 handler extension/lib/snapshot.js"
    );
}

#[test]
fn dom_walker_parity_between_cdp_and_mv3() {
    let cdp_dom = include_str!("browser/dom_js.rs");
    let mv3_snap = include_str!("../extension/lib/snapshot.js");
    for token in [
        "a,button,input,textarea,select,[role=\"button\"],[role=\"link\"],[role=\"textbox\"],",
        "[role=\"checkbox\"],[role=\"radio\"],[role=\"tab\"],[role=\"menuitem\"],",
        "[contenteditable=\"true\"],[onclick]",
        "window.__mcpRefMap",
        "data-mcp-ref",
        "__mcp_som_overlay__",
        "__mini_mcp_ind__",
        "data-mcp-som",
    ] {
        assert!(
            cdp_dom.contains(token),
            "CDP snapshot walker src/browser/dom_js.rs missing parity token: {token}"
        );
        assert!(
            mv3_snap.contains(token),
            "MV3 snapshot walker extension/lib/snapshot.js missing parity token: {token}"
        );
    }
}

#[test]
fn tool_defs_and_batch_validation_envelope_are_consistent() {
    let defs = tool_definitions();
    let arr = defs.as_array().unwrap();
    let find = |name: &str| {
        arr.iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool '{name}'"))
    };

    let snap = find("browser_snapshot");
    assert!(snap["inputSchema"]["properties"]
        .get("screenshot_quality")
        .is_none());

    for tool_name in ["browser_act", "browser_eval", "browser_inspect"] {
        let t = find(tool_name);
        assert_eq!(
            t["inputSchema"]["properties"]["transport"]["default"],
            json!("auto"),
            "{tool_name} should expose optional transport parameter"
        );
    }

    let inspect = find("browser_inspect");
    assert_eq!(inspect["annotations"]["destructiveHint"], json!(true));
    assert_eq!(
        inspect["inputSchema"]["properties"]["limit"]["type"],
        json!("integer")
    );

    let adv = find("desktop_advanced");
    assert_eq!(
        adv["inputSchema"]["properties"]["confirm_destructive"]["type"],
        json!("boolean")
    );

    let (body, imgs, is_err, had_blocked) = batch::batch_validation_err("bad input");
    assert!(imgs.is_empty());
    assert!(is_err);
    assert!(!had_blocked);
    assert_eq!(body["batch_results"], json!([]));
    assert_eq!(body["had_error"], json!(true));
    assert_eq!(body["had_blocked"], json!(false));
    assert_eq!(body["error"], json!("bad input"));
}

#[test]
fn server_instructions_is_concise_and_covers_routing_ladder() {
    let instr = crate::sysinfo_mod::server_instructions();
    assert!(
        instr.len() <= 900,
        "server_instructions should stay ~100 tokens (<= 900 chars), got {}",
        instr.len()
    );
    for required in [
        "fast_fetch",
        "visibility=\"headless\"",
        "visibility=\"background\"",
        "visibility=\"visible\"",
        "fs_*",
        "shell_exec",
        "desktop_observe",
        "browser_tabs(action=\"finish\")",
    ] {
        assert!(
            instr.contains(required),
            "server_instructions missing '{required}': {instr}"
        );
    }
}

#[test]
fn browser_tool_schemas_support_iframe_refs_root_scoping_and_silent_tab_default() {
    let tools = tool_definitions();
    let arr = tools.as_array().expect("tool_definitions array");
    let find = |name: &str| {
        arr.iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };
    let tabs = find("browser_tabs");
    assert_eq!(
        tabs["inputSchema"]["properties"]["isolated_window"]["default"],
        json!(false)
    );
    let snap = find("browser_snapshot");
    assert!(snap["inputSchema"]["properties"]["root_ref"]["anyOf"].is_array());
    assert_eq!(
        snap["inputSchema"]["properties"]["interactive_only"]["type"],
        json!("boolean")
    );
    let act = find("browser_act");
    assert_eq!(
        act["inputSchema"]["properties"]["ref"]["anyOf"],
        json!([{"type": "integer"}, {"type": "string"}])
    );

    // Zero-flash background tab wording & close-when-done / anti-desktop-browser guidance
    let tabs_desc = tabs["description"].as_str().unwrap_or_default();
    assert!(
        tabs_desc.contains("background") && tabs_desc.contains("close"),
        "browser_tabs description should mention background default and close-when-done: {tabs_desc}"
    );
    let vis_desc = tabs["inputSchema"]["properties"]["visibility"]["description"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !vis_desc.contains("minimized dedicated window"),
        "visibility description must not advertise minimized window for background: {vis_desc}"
    );
    let desktop_act = find("desktop_act");
    let da_desc = desktop_act["description"].as_str().unwrap_or_default();
    assert!(
        da_desc.contains("browser_*"),
        "desktop_act description must redirect browser automation to browser_*: {da_desc}"
    );
    assert_eq!(
        desktop_act["inputSchema"]["properties"]["allow_browser_desktop"]["type"],
        json!("boolean")
    );
    assert_eq!(
        desktop_act["inputSchema"]["properties"]["allow_browser_desktop"]["default"],
        json!(false)
    );
    let instr = crate::sysinfo_mod::server_instructions();
    assert!(
        instr.contains("action=\"close\"") && !instr.contains("minimized dedicated window"),
        "server_instructions should instruct close-when-done and background tab (not minimized window): {instr}"
    );
}

#[test]
fn system_info_sections_validation_rejects_bad_types_and_trims() {
    // Omitted or null -> None (all sections)
    assert_eq!(parse_system_info_sections(&json!({})).unwrap(), None);
    assert_eq!(
        parse_system_info_sections(&json!({"sections": null})).unwrap(),
        None
    );
    // Empty array -> Some([]) (all sections)
    assert_eq!(
        parse_system_info_sections(&json!({"sections": []})).unwrap(),
        Some(vec![])
    );
    // Valid strings trimmed
    assert_eq!(
        parse_system_info_sections(&json!({"sections": ["  hardware ", "mcp"]})).unwrap(),
        Some(vec!["hardware".to_string(), "mcp".to_string()])
    );
    // Non-array sections must fail fast
    for bad in [
        json!({"sections": "hardware"}),
        json!({"sections": 123}),
        json!({"sections": true}),
        json!({"sections": {"a": 1}}),
    ] {
        let err = parse_system_info_sections(&bad)
            .expect_err(&format!("expected error for {bad}"))
            .to_string();
        assert!(
            err.contains("sections") && err.contains("array"),
            "unexpected error for {bad}: {err}"
        );
    }
    // Non-string or blank elements must fail fast (not silently drop into all-sections)
    for bad in [
        json!({"sections": [123]}),
        json!({"sections": ["hardware", 42]}),
        json!({"sections": [null]}),
        json!({"sections": [""]}),
        json!({"sections": ["   "]}),
    ] {
        let err = parse_system_info_sections(&bad)
            .expect_err(&format!("expected error for {bad}"))
            .to_string();
        assert!(
            err.contains("non-empty string"),
            "unexpected error for {bad}: {err}"
        );
    }
    // Over-cap (> 32 entries) must fail fast
    let too_many: Vec<&str> = vec!["hardware"; 33];
    let err = parse_system_info_sections(&json!({"sections": too_many}))
        .expect_err("expected >32 cap error")
        .to_string();
    assert!(err.contains("32"), "unexpected cap error: {err}");
}

#[test]
fn jsonrpc_envelope_rejects_blank_method() {
    for bad_method in ["", "   ", "\t\n"] {
        match parse_rpc_envelope(&json!({"jsonrpc": "2.0", "id": 1, "method": bad_method})) {
            RpcEnvelope::Error(e) => {
                assert_eq!(e["error"]["code"], -32600);
                assert_eq!(e["id"], 1);
            }
            _ => panic!("expected -32600 for blank method {bad_method:?}"),
        }
        // Even without id (would-be notification), blank method is Invalid Request
        match parse_rpc_envelope(&json!({"jsonrpc": "2.0", "method": bad_method})) {
            RpcEnvelope::Error(e) => {
                assert_eq!(e["error"]["code"], -32600);
                assert_eq!(e["id"], Value::Null);
            }
            _ => panic!("expected -32600 for blank notification method {bad_method:?}"),
        }
    }
}

#[test]
fn tools_call_name_validation_rejects_whitespace_only() {
    assert_eq!(
        extract_tool_call_name(&json!({"name": "system_info"})),
        Some("system_info")
    );
    assert_eq!(extract_tool_call_name(&json!({"name": ""})), None);
    assert_eq!(extract_tool_call_name(&json!({"name": "   "})), None);
    assert_eq!(extract_tool_call_name(&json!({"name": 123})), None);
    assert_eq!(extract_tool_call_name(&json!({})), None);
}

#[test]
fn initialize_protocol_version_rejects_non_string() {
    assert_eq!(
        negotiate_protocol_version(&json!({})).unwrap(),
        "2025-06-18"
    );
    assert_eq!(
        negotiate_protocol_version(&json!({"protocolVersion": null})).unwrap(),
        "2025-06-18"
    );
    assert_eq!(
        negotiate_protocol_version(&json!({"protocolVersion": "2024-11-05"})).unwrap(),
        "2024-11-05"
    );
    assert_eq!(
        negotiate_protocol_version(&json!({"protocolVersion": "2099-01-01"})).unwrap(),
        "2025-06-18"
    );
    for bad in [
        json!({"protocolVersion": 20250618}),
        json!({"protocolVersion": true}),
        json!({"protocolVersion": []}),
    ] {
        let err = negotiate_protocol_version(&bad).expect_err(&format!("expected error for {bad}"));
        assert!(err.contains("protocolVersion"), "unexpected error: {err}");
    }
}
