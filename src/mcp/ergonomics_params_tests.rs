use super::super::{attach_recovery_hint, enrich_error_result, normalize_tool_args};
use super::{attach_unknown_param_hint, enrich_unknown_param_hint, unknown_param_hint};
use serde_json::{json, Value};

fn norm(tool: &str, mut v: Value) -> Value {
    normalize_tool_args(tool, &mut v);
    v
}

#[test]
fn normalize_camelcase_aliases_for_fs_read_fs_search_and_pty_start() {
    let rd = norm(
        "fs_read",
        json!({"filePath": "/tmp/demo.txt", "maxChars": "4096"}),
    );
    assert_eq!(rd["path"], json!("/tmp/demo.txt"));
    assert_eq!(rd["max_chars"], json!(4096));
    assert!(rd.get("filePath").is_none());
    assert!(rd.get("maxChars").is_none());

    let sr = norm(
        "fs_search",
        json!({"pattern": "todo", "ignoreCase": "true", "maxResults": "25", "includeHidden": "false"}),
    );
    assert_eq!(sr["ignore_case"], json!(true));
    assert_eq!(sr["max_results"], json!(25));
    assert_eq!(sr["include_hidden"], json!(false));

    let ps1 = norm(
        "pty_start",
        json!({"cmd": "bash", "timeoutMs": "1500", "workingDir": "/tmp"}),
    );
    assert_eq!(ps1["command"], json!("bash"));
    assert_eq!(ps1["timeout_ms"], json!(1500));
    assert_eq!(ps1["cwd"], json!("/tmp"));

    let ps2 = norm(
        "pty_start",
        json!({"command": "bash", "workingDirectory": "/var/tmp"}),
    );
    assert_eq!(ps2["cwd"], json!("/var/tmp"));
}

#[test]
fn unknown_param_hint_suggests_typos_and_ignores_aliases_and_internal_keys() {
    let perms = crate::policy::PermissionSet::from_preset("full");
    let h1 = unknown_param_hint(
        "shell_exec",
        &json!({"comand": "echo hi", "timout_ms": 5000}),
        &perms,
    )
    .expect("typo hint");
    assert!(h1.contains("'comand' (did you mean 'command'?)"), "{h1}");
    assert!(
        h1.contains("'timout_ms' (did you mean 'timeout_ms'?)"),
        "{h1}"
    );

    let h2 = unknown_param_hint(
        "browser_act",
        &json!({"action": "click", "selecter": "#go"}),
        &perms,
    )
    .expect("selector typo");
    assert!(h2.contains("'selecter' (did you mean 'selector'?)"), "{h2}");

    // Short unrelated key ("foo") must not suggest unrelated 3-char param ("cwd").
    let short_unrelated =
        unknown_param_hint("shell_exec", &json!({"foo": 1}), &perms).expect("short key hint");
    assert!(
        !short_unrelated.contains("did you mean"),
        "short unrelated key must not match cwd: {short_unrelated}"
    );

    // Long unrelated key must not substring-match 1-2 char params (e.g. desktop_act 'x'/'y').
    let long_unrelated = unknown_param_hint(
        "desktop_act",
        &json!({"action": "click", "my_extra_flag": 1}),
        &perms,
    )
    .expect("long key hint");
    assert!(
        !long_unrelated.contains("did you mean"),
        "long key must not match 1-char param x/y: {long_unrelated}"
    );

    // Disabled tool must never leak its parameter schema.
    let mut restricted = crate::policy::PermissionSet::from_preset("coder");
    restricted
        .tools
        .insert("shell_exec".into(), crate::policy::ToolLevel::Off);
    assert_eq!(
        unknown_param_hint("shell_exec", &json!({"comand": "echo hi"}), &restricted),
        None
    );

    // Known aliases normalize cleanly and must NOT trigger unknown-parameter hints.
    assert_eq!(
        unknown_param_hint(
            "shell_exec",
            &json!({"cmd": "echo ok", "workingDir": "/tmp", "timeoutMs": "3000", "_agent_id": "a1"}),
            &perms,
        ),
        None
    );

    // Unknown tool or empty object produces no hint.
    assert_eq!(
        unknown_param_hint("nonexistent_tool", &json!({"foo": 1}), &perms),
        None
    );
    assert_eq!(unknown_param_hint("shell_exec", &json!({}), &perms), None);

    // Caps output cleanly at 3 unknown keys + "+N more".
    let capped = unknown_param_hint(
        "shell_exec",
        &json!({"zzz1": 1, "zzz2": 2, "zzz3": 3, "zzz4": 4}),
        &perms,
    )
    .expect("capped hint");
    assert!(capped.contains("+1 more"), "{capped}");
}

#[test]
fn attach_and_enrich_unknown_param_hint_merge_idempotently_and_skip_blocked() {
    let perms = crate::policy::PermissionSet::from_preset("full");
    let args = json!({"comand": "echo hi"});
    let base = attach_recovery_hint("shell_exec", "missing required parameter 'command'");
    let merged = attach_unknown_param_hint("shell_exec", &args, &perms, &base);
    assert_eq!(merged.matches("Hint:").count(), 1, "{merged}");
    assert!(
        merged.contains("Unknown parameter for shell_exec: 'comand' (did you mean 'command'?)"),
        "{merged}"
    );
    assert_eq!(
        merged,
        attach_unknown_param_hint("shell_exec", &args, &perms, &merged),
        "must stay idempotent"
    );

    // Leading "Hint: " without a preceding newline merges cleanly into one Hint.
    let leading = attach_unknown_param_hint("shell_exec", &args, &perms, "Hint: check command");
    assert_eq!(leading.matches("Hint:").count(), 1, "{leading}");
    assert!(leading.starts_with("Hint: Unknown parameter for shell_exec: 'comand'"));
    assert!(leading.ends_with("check command"));

    // Respects existing JSON hint without duplicating.
    let json_hinted = r#"{"error":"bad","hint":"custom"}"#;
    assert_eq!(
        attach_unknown_param_hint("shell_exec", &args, &perms, json_hinted),
        json_hinted
    );

    // Structured content block merge + idempotency.
    let mut err_val = json!({
        "isError": true,
        "error": "missing required parameter 'command'",
        "content": [{"type": "text", "text": "missing required parameter 'command'"}]
    });
    enrich_error_result("shell_exec", &mut err_val);
    enrich_unknown_param_hint("shell_exec", &args, &perms, &mut err_val);
    enrich_unknown_param_hint("shell_exec", &args, &perms, &mut err_val);
    let blocks = err_val["content"].as_array().expect("content array");
    assert_eq!(blocks.len(), 2, "must merge into single Hint block");
    let hint_text = blocks[1]["text"].as_str().unwrap_or("");
    assert!(hint_text.starts_with("Hint: Unknown parameter for shell_exec: 'comand'"));
    assert!(hint_text.contains("shell_exec accepts params:"));

    // Blocked / policy-denied payloads must never be mutated.
    let mut blocked = json!({
        "blocked": true,
        "policy_denied": true,
        "isError": true,
        "reason": "missing approval",
        "content": [{"type": "text", "text": "{\"blocked\":true}"}]
    });
    let before = blocked.clone();
    enrich_unknown_param_hint("shell_exec", &args, &perms, &mut blocked);
    assert_eq!(blocked, before);
}
