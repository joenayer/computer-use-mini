use super::*;
use serde_json::json;

#[test]
fn normalize_tool_args_maps_common_aliases_without_overwriting_canonical() {
    let mut sh = json!({"cmd": "echo hi", "working_dir": "/tmp"});
    normalize_tool_args("shell_exec", &mut sh);
    assert_eq!(sh["command"], json!("echo hi"));
    assert_eq!(sh["cwd"], json!("/tmp"));
    assert!(sh.get("cmd").is_none());
    assert!(sh.get("working_dir").is_none());

    let mut rd = json!({"file_path": "/tmp/a.txt"});
    normalize_tool_args("fs_read", &mut rd);
    assert_eq!(rd["path"], json!("/tmp/a.txt"));

    let mut wr = json!({"filepath": "/tmp/b.txt", "text": "hello", "dest": "/tmp/c.txt"});
    normalize_tool_args("fs_write", &mut wr);
    assert_eq!(wr["path"], json!("/tmp/b.txt"));
    assert_eq!(wr["content"], json!("hello"));
    assert_eq!(wr["destination"], json!("/tmp/c.txt"));

    let mut ed = json!({
        "file": "/tmp/a.txt",
        "old_text": "foo",
        "new_text": "bar",
        "edits": [{"filepath": "/tmp/b.txt", "search": "x", "replace": "y"}]
    });
    normalize_tool_args("fs_edit", &mut ed);
    assert_eq!(ed["path"], json!("/tmp/a.txt"));
    assert_eq!(ed["old_string"], json!("foo"));
    assert_eq!(ed["new_string"], json!("bar"));
    assert_eq!(ed["edits"][0]["path"], json!("/tmp/b.txt"));
    assert_eq!(ed["edits"][0]["old_string"], json!("x"));
    assert_eq!(ed["edits"][0]["new_string"], json!("y"));

    let mut sr = json!({"query": "needle", "directory": "/tmp"});
    normalize_tool_args("fs_search", &mut sr);
    assert_eq!(sr["pattern"], json!("needle"));
    assert_eq!(sr["path"], json!("/tmp"));

    let mut ls = json!({"dir": "/tmp"});
    normalize_tool_args("fs_list", &mut ls);
    assert_eq!(ls["path"], json!("/tmp"));

    let mut ps = json!({"cmd": "bash", "workdir": "/tmp"});
    normalize_tool_args("pty_start", &mut ps);
    assert_eq!(ps["command"], json!("bash"));
    assert_eq!(ps["cwd"], json!("/tmp"));

    let mut pi = json!({"pty_id": "s1", "data": "ls\n"});
    normalize_tool_args("pty_io", &mut pi);
    assert_eq!(pi["session_id"], json!("s1"));
    assert_eq!(pi["input"], json!("ls\n"));

    let mut ev = json!({"code": "1+1"});
    normalize_tool_args("browser_eval", &mut ev);
    assert_eq!(ev["expression"], json!("1+1"));

    let mut ins = json!({"type": "text"});
    normalize_tool_args("browser_inspect", &mut ins);
    assert_eq!(ins["mode"], json!("text"));

    let mut da = json!({
        "app_name": "Notepad",
        "action": "click",
        "steps": [{"app_name": "Calc", "action": "click"}]
    });
    normalize_tool_args("desktop_act", &mut da);
    assert_eq!(da["app"], json!("Notepad"));
    assert_eq!(da["steps"][0]["app"], json!("Calc"));
}

#[test]
fn normalize_tool_args_preserves_canonical_and_runs_before_policy() {
    let mut sh = json!({"command": "ls", "cmd": "whoami"});
    normalize_tool_args("shell_exec", &mut sh);
    assert_eq!(sh["command"], json!("ls"));

    let mut null_canon = json!({"command": null, "cmd": "ls"});
    normalize_tool_args("shell_exec", &mut null_canon);
    assert_eq!(null_canon["command"], json!("ls"));

    // Security invariant: aliased destructive/sudo command normalizes to canonical `command`
    // so policy::enforce_tool_policy still catches it (both single-tool and batch).
    let mut sudo_alias = json!({"cmd": "sudo apt update"});
    normalize_tool_args("shell_exec", &mut sudo_alias);
    let perms = crate::policy::PermissionSet::from_preset("coder");
    assert!(crate::policy::enforce_tool_policy(&perms, "shell_exec", &mut sudo_alias).is_err());

    let mut batch = json!({"calls": [{"tool": "shell_exec", "args": {"cmd": "sudo apt update"}}]});
    normalize_tool_args("batch", &mut batch);
    assert_eq!(
        batch["calls"][0]["args"]["command"],
        json!("sudo apt update")
    );
    assert!(crate::policy::enforce_tool_policy(&perms, "batch", &mut batch).is_err());
}

#[test]
fn normalize_tool_args_handles_browser_act_top_level_and_steps() {
    let mut act = json!({
        "action": "fill",
        "css": "#email",
        "value": "a@b.com"
    });
    normalize_tool_args("browser_act", &mut act);
    assert_eq!(act["selector"], json!("#email"));
    assert_eq!(act["text"], json!("a@b.com"));

    let mut steps = json!({
        "steps": [
            {"action": "fill", "css": "#user", "value": "alice"},
            {"action": "press_key", "key_name": "Enter"},
            {"action": "select", "selector": "#role", "value": "admin"}
        ]
    });
    normalize_tool_args("browser_act", &mut steps);
    assert_eq!(steps["steps"][0]["selector"], json!("#user"));
    assert_eq!(steps["steps"][0]["text"], json!("alice"));
    assert_eq!(steps["steps"][1]["key"], json!("Enter"));
    assert_eq!(steps["steps"][2]["value"], json!("admin"));
    assert!(steps["steps"][2].get("text").is_none());
}

#[test]
fn recovery_hint_for_error_gives_actionable_guidance() {
    let stale =
        recovery_hint_for_error("browser_act", "ref [42] is stale or not found in snapshot")
            .expect("stale ref hint");
    assert!(stale.contains("browser_snapshot"), "{stale}");
    assert_eq!(
        recovery_hint_for_error("shell_exec", "fatal: detached HEAD"),
        None
    );
    assert_eq!(
        recovery_hint_for_error("fs_read", "ESTALE: stale file handle"),
        None
    );

    for msg in [
        "missing required parameter 'path'",
        "edit[0] missing 'old_string'",
        "edit[0] 'old_string' must not be empty",
        "fs_edit 'expected_replacements' exceeds platform limit",
    ] {
        let h = recovery_hint_for_error("fs_edit", msg).expect(msg);
        assert!(h.contains("fs_edit accepts params:"), "{msg} -> {h}");
    }

    let mismatch = recovery_hint_for_error("fs_edit", "old_string not found in file")
        .expect("edit mismatch hint");
    assert!(mismatch.contains("fs_read"), "{mismatch}");

    let not_found = recovery_hint_for_error("fs_read", "No such file or directory (os error 2)")
        .expect("enoent");
    assert!(
        not_found.contains("fs_list") || not_found.contains("fs_search"),
        "{not_found}"
    );

    let timeout =
        recovery_hint_for_error("shell_exec", "command timed out after 30000ms").expect("timeout");
    assert!(timeout.contains("pty_start"), "{timeout}");

    let browser = recovery_hint_for_error("browser_snapshot", "Chrome extension not connected")
        .expect("browser hint");
    assert!(browser.contains("browser_tabs"), "{browser}");

    assert_eq!(
        recovery_hint_for_error("shell_exec", "exit code 1"),
        None,
        "generic shell exit should not add noise"
    );
}

#[test]
fn attach_recovery_hint_is_idempotent_and_concise() {
    let first = attach_recovery_hint("fs_read", "No such file or directory");
    assert!(first.contains("\nHint:"), "{first}");
    assert_eq!(first, attach_recovery_hint("fs_read", &first));
    assert_eq!(
        recovery_hint_for_error("desktop_act", "failed (hint: pass app)"),
        None
    );
    let raw_json_err =
        attach_recovery_hint("fs_read", r#"{"isError":true,"error":"No such file"}"#);
    assert!(raw_json_err.contains("\nHint:"), "{raw_json_err}");
}

#[test]
fn enrich_error_result_adds_hint_and_skips_blocked_payloads() {
    let mut err_val = json!({
        "isError": true,
        "error": "ref [9] is stale",
        "content": [{"type": "text", "text": "ref [9] is stale"}]
    });
    enrich_error_result("browser_act", &mut err_val);
    enrich_error_result("browser_act", &mut err_val);
    let blocks = err_val["content"].as_array().expect("content array");
    assert_eq!(blocks.len(), 2, "must stay idempotent without coalescing");
    assert!(blocks[1]["text"]
        .as_str()
        .unwrap_or("")
        .contains("browser_snapshot"));

    let mut blocked = json!({
        "blocked": true,
        "policy_denied": true,
        "isError": true,
        "reason": "missing approval",
        "content": [{"type": "text", "text": "{\"blocked\":true}"}]
    });
    let before = blocked.clone();
    enrich_error_result("shell_exec", &mut blocked);
    assert_eq!(blocked, before, "blocked payloads must never be mutated");
}

#[test]
fn normalize_batch_mcp_aliases_and_camelcase_coercion() {
    let mut b = json!({"continueOnError": "true", "returnMode": "last", "calls": [
        {"name": "shell_exec", "retries": "2", "retryDelayMs": "250", "arguments": {"cmd": "echo hi", "timeoutMs": "3000", "workingDir": "/tmp", "confirmDestructive": "true"}},
        {"name": "fs_edit", "params": {"filePath": "/tmp/a", "oldString": "x", "newString": "y", "dryRun": "TRUE", "edits": [{"expectedReplacements": "2", "replaceAll": "false"}]}},
        {"name": "batch", "arguments": {"calls": [{"name": "shell_exec", "arguments": {"cmd": "echo nested"}}]}}
    ]});
    normalize_tool_args("batch", &mut b);
    assert_eq!(b["continue_on_error"], json!(true));
    assert_eq!(b["return_mode"], json!("last"));
    assert_eq!(
        b["calls"][0],
        json!({"tool": "shell_exec", "retries": 2, "retry_delay_ms": 250, "args": {"command": "echo hi", "timeout_ms": 3000, "cwd": "/tmp", "confirmDestructive": "true"}})
    );
    assert_eq!(
        b["calls"][1]["args"],
        json!({"path": "/tmp/a", "old_string": "x", "new_string": "y", "dry_run": true, "edits": [{"expected_replacements": 2, "replace_all": false}]})
    );
    assert!(b["calls"][2]["args"]["calls"][0].get("tool").is_none());
}
