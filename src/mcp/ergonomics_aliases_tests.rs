use super::super::{enrich_error_result, normalize_tool_args};
use crate::mcp::protocol::{suggest_closest_tool_in, unknown_tool_error_for_perms};
use serde_json::{json, Value};

fn norm(tool: &str, mut v: Value) -> Value {
    normalize_tool_args(tool, &mut v);
    v
}

#[test]
fn normalize_action_aliases_across_fs_browser_desktop_and_pty() {
    for (tool, raw, want) in [
        ("fs_write", "  RM  ", "delete"),
        ("fs_write", "pdf", "write_pdf"),
        ("fs_write", "create_directory", "mkdir"),
        ("browser_tabs", "new_tab", "open"),
        ("browser_tabs", "switch", "focus"),
        ("desktop_clipboard", "copy", "write"),
        ("pty_manage", "ps", "processes"),
    ] {
        assert_eq!(norm(tool, json!({"action": raw}))["action"], json!(want));
    }

    let mv = norm(
        "fs_write",
        json!({"action": "rename", "path": "/a", "dest": "/b"}),
    );
    assert_eq!(mv["action"], json!("move"));
    assert_eq!(mv["destination"], json!("/b"));

    let act = norm(
        "browser_act",
        json!({"steps": [
            {"action": "goto", "url": "https://example.com"},
            {"action": "input", "css": "#q", "value": "rust"},
            {"action": "keypress", "key_name": "Enter"},
            {"action": "wait", "ms": 250},
            {"action": "wait", "ms": null, "selector": "#results"}
        ]}),
    );
    assert_eq!(act["steps"][0]["action"], json!("navigate"));
    assert_eq!(act["steps"][1]["action"], json!("fill"));
    assert_eq!(act["steps"][1]["selector"], json!("#q"));
    assert_eq!(act["steps"][1]["text"], json!("rust"));
    assert_eq!(act["steps"][2]["action"], json!("press_key"));
    assert_eq!(act["steps"][2]["key"], json!("Enter"));
    assert_eq!(act["steps"][3]["action"], json!("wait_ms"));
    assert_eq!(act["steps"][4]["action"], json!("wait_for"));

    let da = norm(
        "desktop_act",
        json!({"action": "type", "app_name": "Notepad", "steps": [{"action": "shortcut"}]}),
    );
    assert_eq!(da["action"], json!("type_text"));
    assert_eq!(da["app"], json!("Notepad"));
    assert_eq!(da["steps"][0]["action"], json!("hotkey"));
}

#[test]
fn normalize_batch_trims_sub_tool_and_enforces_policy_precheck() {
    let perms = crate::policy::PermissionSet::from_preset("coder");
    let mut batch = norm(
        "batch",
        json!({"calls": [{"tool": " shell_exec ", "args": {"cmd": "sudo apt update"}}]}),
    );
    assert_eq!(
        batch["calls"][0]["args"]["command"],
        json!("sudo apt update")
    );
    assert!(crate::policy::enforce_tool_policy(&perms, "batch", &mut batch).is_err());
}

#[test]
fn enrich_error_result_dedupes_json_hint_in_content_blocks() {
    let mut val = json!({
        "isError": true,
        "error": "ref [9] is stale",
        "content": [{"type": "text", "text": "{\"error\":\"ref [9] is stale\",\"hint\":\"ok\"}"}]
    });
    enrich_error_result("browser_act", &mut val);
    assert_eq!(val["content"].as_array().unwrap().len(), 1);
}

#[test]
fn semantic_tool_alias_suggests_canonical_and_respects_filtered_defs() {
    let full = crate::mcp::tool_definitions();
    for (wrong, expected) in [
        ("bash", "shell_exec"),
        ("read_file", "fs_read"),
        ("write_file", "fs_write"),
        ("edit_file", "fs_edit"),
        ("grep", "fs_search"),
        ("ls", "fs_list"),
        ("screenshot", "browser_snapshot"),
        ("click", "browser_act"),
        ("new_tab", "browser_tabs"),
        ("eval_js", "browser_eval"),
        ("clipboard", "desktop_clipboard"),
        ("sysinfo", "system_info"),
    ] {
        assert_eq!(
            suggest_closest_tool_in(wrong, &full).as_deref(),
            Some(expected)
        );
    }

    let ro = json!([{"name": "fs_read"}, {"name": "fs_list"}]);
    assert_eq!(suggest_closest_tool_in("bash", &ro), None);
    assert_eq!(
        suggest_closest_tool_in("read_file", &ro).as_deref(),
        Some("fs_read")
    );

    let mut restricted = crate::policy::PermissionSet::from_preset("coder");
    restricted
        .tools
        .insert("shell_exec".into(), crate::policy::ToolLevel::Off);
    assert!(!unknown_tool_error_for_perms("bash", &restricted).contains("shell_exec"));
}

#[test]
fn coerce_common_scalars_parses_safe_fields_and_never_touches_security_flags() {
    let sh = norm(
        "shell_exec",
        json!({"cmd": "echo hi", "timeout_ms": "5000", "sudo": "true", "confirm_destructive": "true"}),
    );
    assert_eq!(sh["timeout_ms"], json!(5000));
    assert_eq!(sh["sudo"], json!("true"));
    assert_eq!(sh["confirm_destructive"], json!("true"));

    let rd = norm(
        "fs_read",
        json!({"path": "/a", "offset": "-25", "limit": "100", "max_chars": "x"}),
    );
    assert_eq!(rd["offset"], json!(-25));
    assert_eq!(rd["limit"], json!(100));
    assert_eq!(rd["max_chars"], json!("x"));
    assert_eq!(
        norm("fs_list", json!({"path": "/tmp", "depth": "3"}))["depth"],
        json!(3)
    );

    let ed = norm(
        "fs_edit",
        json!({"path": "/a", "dry_run": "TRUE", "edits": [{"expected_replacements": "2", "replace_all": "false"}]}),
    );
    assert_eq!(ed["dry_run"], json!(true));
    assert_eq!(ed["edits"][0]["expected_replacements"], json!(2));
    assert_eq!(ed["edits"][0]["replace_all"], json!(false));

    let ba = norm(
        "browser_act",
        json!({"tab_id": "007", "steps": [{"action": "wait", "ms": "250", "tab_id": "007"}]}),
    );
    assert_eq!(ba["tab_id"], json!("007"));
    assert_eq!(ba["steps"][0]["action"], json!("wait_ms"));
    assert_eq!(ba["steps"][0]["ms"], json!(250));
    assert_eq!(ba["steps"][0]["tab_id"], json!("007"));

    let da = norm(
        "desktop_act",
        json!({"steps": [{"action": "click", "timeout_ms": "1500"}]}),
    );
    assert_eq!(da["steps"][0]["timeout_ms"], json!(1500));

    let b = norm(
        "batch",
        json!({"calls": [{"tool": "fs_read", "args": {"path": "/a", "limit": "50", "sudo": "true"}}]}),
    );
    assert_eq!(b["calls"][0]["args"]["limit"], json!(50));
    assert_eq!(b["calls"][0]["args"]["sudo"], json!("true"));
}
