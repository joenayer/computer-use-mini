use super::super::{enrich_error_result, normalize_tool_args};
use crate::mcp::protocol::suggest_closest_tool_in;
use serde_json::json;

#[test]
fn normalize_action_aliases_across_fs_browser_desktop_and_pty() {
    let mut rm = json!({"action": "rm", "path": "/tmp/x"});
    normalize_tool_args("fs_write", &mut rm);
    assert_eq!(rm["action"], json!("delete"));

    let mut mv = json!({"action": "rename", "path": "/tmp/a", "dest": "/tmp/b"});
    normalize_tool_args("fs_write", &mut mv);
    assert_eq!(mv["action"], json!("move"));
    assert_eq!(mv["destination"], json!("/tmp/b"));

    let mut mk = json!({"action": "create_directory", "path": "/tmp/d"});
    normalize_tool_args("fs_write", &mut mk);
    assert_eq!(mk["action"], json!("mkdir"));

    let mut tab = json!({"action": "new_tab", "url": "https://example.com"});
    normalize_tool_args("browser_tabs", &mut tab);
    assert_eq!(tab["action"], json!("open"));

    let mut sw = json!({"action": "switch", "tab_id": 1});
    normalize_tool_args("browser_tabs", &mut sw);
    assert_eq!(sw["action"], json!("focus"));

    let mut act = json!({
        "steps": [
            {"action": "goto", "url": "https://example.com"},
            {"action": "input", "css": "#q", "value": "rust"},
            {"action": "keypress", "key_name": "Enter"},
            {"action": "wait", "ms": 250},
            {"action": "wait", "selector": "#results"}
        ]
    });
    normalize_tool_args("browser_act", &mut act);
    assert_eq!(act["steps"][0]["action"], json!("navigate"));
    assert_eq!(act["steps"][1]["action"], json!("fill"));
    assert_eq!(act["steps"][1]["selector"], json!("#q"));
    assert_eq!(act["steps"][1]["text"], json!("rust"));
    assert_eq!(act["steps"][2]["action"], json!("press_key"));
    assert_eq!(act["steps"][2]["key"], json!("Enter"));
    assert_eq!(act["steps"][3]["action"], json!("wait_ms"));
    assert_eq!(act["steps"][4]["action"], json!("wait_for"));

    let mut da = json!({
        "action": "type",
        "app_name": "Notepad",
        "steps": [{"action": "shortcut", "keys": ["ctrl", "s"]}]
    });
    normalize_tool_args("desktop_act", &mut da);
    assert_eq!(da["action"], json!("type_text"));
    assert_eq!(da["app"], json!("Notepad"));
    assert_eq!(da["steps"][0]["action"], json!("hotkey"));

    let mut cb = json!({"action": "copy", "text": "hello"});
    normalize_tool_args("desktop_clipboard", &mut cb);
    assert_eq!(cb["action"], json!("write"));

    let mut pm = json!({"action": "ps"});
    normalize_tool_args("pty_manage", &mut pm);
    assert_eq!(pm["action"], json!("processes"));
}

#[test]
fn normalize_batch_trims_sub_tool_and_enforces_policy_precheck() {
    let perms = crate::policy::PermissionSet::from_preset("coder");
    let mut batch = json!({
        "calls": [
            {"tool": " shell_exec ", "args": {"cmd": "sudo apt update"}}
        ]
    });
    normalize_tool_args("batch", &mut batch);
    assert_eq!(
        batch["calls"][0]["args"]["command"],
        json!("sudo apt update")
    );
    assert!(
        crate::policy::enforce_tool_policy(&perms, "batch", &mut batch).is_err(),
        "whitespace-padded batch tool must still normalize and fail policy pre-check"
    );
}

#[test]
fn enrich_error_result_dedupes_json_hint_in_content_blocks() {
    let mut val = json!({
        "isError": true,
        "error": "ref [9] is stale",
        "content": [
            {"type": "text", "text": "{\"error\":\"ref [9] is stale\",\"hint\":\"already hinted\"}"}
        ]
    });
    enrich_error_result("browser_act", &mut val);
    let blocks = val["content"].as_array().expect("content array");
    assert_eq!(
        blocks.len(),
        1,
        "must not append duplicate hint when JSON hint exists"
    );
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
            Some(expected),
            "{wrong} should suggest {expected}"
        );
    }

    // Permission-filtered defs: must NOT suggest shell_exec if it is absent from defs
    let readonly_defs = json!([
        {"name": "fs_read"},
        {"name": "fs_list"}
    ]);
    assert_eq!(suggest_closest_tool_in("bash", &readonly_defs), None);
    assert_eq!(
        suggest_closest_tool_in("read_file", &readonly_defs).as_deref(),
        Some("fs_read")
    );
}
