use super::*;
use serde_json::json;

#[test]
fn classifies_high_risk_scoped_shell_and_desktop_actions() {
    for cmd in [
        "rm -rf /tmp/demo",
        "/bin/rm -rf /tmp/demo",
        "sudo rm -r -f /tmp/demo",
        "sudo -u root rm -rf /tmp/demo",
        "doas -u root rm -rf /tmp/demo",
        "nice -n 10 rm -rf /tmp/demo",
        "env -u FOO rm -rf /tmp/demo",
        "exec -a foo rm -rf /tmp/demo",
        "env FOO=1 command rm -rf /tmp/demo",
        "echo ok && rm -rf /tmp/demo",
        "echo \"$(rm -rf /tmp/demo)\"",
        "echo \"`rm -rf /tmp/demo`\"",
        "git push --force origin main",
        "git -C /repo push --force origin main",
        "git push origin +main",
        "git reset --hard HEAD~1",
        "chmod -cR 777 /tmp/demo",
        "kill -s KILL 1234",
        "kill --signal=KILL 1234",
        "kill -sKILL 1234",
        "find /tmp/demo -delete",
        "rmdir /s /q C:\\temp\\demo",
        "rmdir /s/q C:\\temp\\demo",
        "del /f C:\\temp\\demo.txt",
        "curl -s http://127.0.0.1:8790/api/admin/state",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": cmd})).is_some(),
            "Expected high-risk classification for command: {cmd}"
        );
    }

    assert!(
        classify_scoped_high_risk("pty_manage", &json!({"action": "kill", "pid": 12345})).is_some()
    );
    assert!(classify_scoped_high_risk(
        "desktop_advanced",
        &json!({"op": "run_script", "params": {"script": "echo pwn"}})
    )
    .is_some());
    assert!(classify_scoped_high_risk(
        "desktop_act",
        &json!({"action": "press_key", "key": "F4", "modifiers": ["alt"]})
    )
    .is_some());
    assert!(classify_scoped_high_risk(
        "desktop_act",
        &json!({"action": "hotkey", "keys": ["alt", "F4"]})
    )
    .is_some());
    assert!(classify_scoped_high_risk(
        "desktop_act",
        &json!({"action": "kill_app", "app": "firefox"})
    )
    .is_some());
    // Aliases, op/type/cmd, nested args/params, and opt/windows modifiers
    for alias_payload in [
        json!({"action": "kill", "app": "firefox"}),
        json!({"op": "kill_app", "app": "firefox"}),
        json!({"cmd": "kill_app", "params": {"app": "firefox"}}),
        json!({"action": "shortcut", "keys": ["alt", "F4"]}),
        json!({"type": "hotkey", "keys": ["opt", "F4"]}),
        json!({"action": "press", "key": "F4", "modifiers": ["opt"]}),
        json!({"action": "press_key", "combo": "windows+Q"}),
        json!({"steps": [{"args": {"action": "hotkey", "keys": ["alt", "F4"]}}]}),
    ] {
        assert!(
            classify_scoped_high_risk("desktop_act", &alias_payload).is_some(),
            "Expected destructive desktop_act classification for alias payload: {alias_payload}"
        );
    }
    assert!(classify_scoped_high_risk(
        "desktop_act",
        &json!({"steps": [{"action": "wait_ms", "ms": 50}, {"action": "key_combo", "combo": "Shift+Delete"}]})
    )
    .is_some());

    // Safe everyday actions & segment-boundary non-matches must NOT trigger the confirm gate
    for safe_cmd in [
        "ls -la",
        "cargo test",
        "rm foo.txt && grep -r bar .",
        "echo \"rm -rf /tmp/demo\"",
        "printf 'git push --force'",
        "rm -- -rf",
        "grep -rn \"pkill\" src/",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "Unexpected false positive for safe command: {safe_cmd}"
        );
    }
    assert!(classify_scoped_high_risk(
        "desktop_act",
        &json!({"action": "click", "x": 10, "y": 20})
    )
    .is_none());
    assert!(
        classify_scoped_high_risk("desktop_advanced", &json!({"op": "takeover_status"})).is_none()
    );
}

#[test]
fn detects_synthetic_desktop_input_across_all_schemas() {
    assert!(is_synthetic_desktop_input(
        "desktop_act",
        &json!({"action": "click"})
    ));
    assert!(is_synthetic_desktop_input(
        "desktop_advanced",
        &json!({"op": "run_script", "params": {"script": "1"}})
    ));
    assert!(is_synthetic_desktop_input(
        "desktop_advanced",
        &json!({"op": "RUN_SCRIPT"})
    ));
    for browser_op in [
        "browser_click",
        "browser_type",
        "browser_pointer",
        "browser_select",
        "browser_navigate",
        "browser_dialog",
        "page",
    ] {
        assert!(
            is_synthetic_desktop_input("desktop_advanced", &json!({"op": browser_op})),
            "Expected {browser_op} to arm synthetic input cooldown"
        );
    }
    assert!(!is_synthetic_desktop_input(
        "desktop_advanced",
        &json!({"op": "takeover_status"})
    ));
    assert!(is_synthetic_desktop_input(
        "desktop_clipboard",
        &json!({"action": "write", "text": "x"})
    ));
    assert!(is_synthetic_desktop_input(
        "desktop_clipboard",
        &json!({"action": "SET", "text": "x"})
    ));
    assert!(!is_synthetic_desktop_input(
        "desktop_clipboard",
        &json!({"action": "read"})
    ));
    assert!(!is_synthetic_desktop_input(
        "desktop_observe",
        &json!({"mode": "windows"})
    ));
}

#[test]
fn attestation_fails_closed_on_missing_nonce_untrusted_event_or_recent_synthetic_input() {
    let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

    for origin in ["mouse", "keyboard", "touch", "pen", "pointer"] {
        let valid = ConfirmAttestation {
            confirm_nonce: Some(nonce.to_string()),
            trusted_event: Some(true),
            input_origin: Some(origin.to_string()),
        };
        assert!(verify_approval_attestation(nonce, &valid, false).is_ok());
    }

    let valid = ConfirmAttestation {
        confirm_nonce: Some(nonce.to_string()),
        trusted_event: Some(true),
        input_origin: Some("pointer".to_string()),
    };

    // Recent synthetic desktop input fails closed even with valid nonce + trusted_event
    assert!(verify_approval_attestation(nonce, &valid, true).is_err());

    // Synthetic DOM event (trusted_event=false or None) fails closed
    let untrusted = ConfirmAttestation {
        trusted_event: Some(false),
        ..valid.clone()
    };
    assert!(verify_approval_attestation(nonce, &untrusted, false).is_err());

    // Wrong or missing nonce fails closed
    let wrong_nonce = ConfirmAttestation {
        confirm_nonce: Some("00000000000000000000000000000000".to_string()),
        ..valid.clone()
    };
    assert!(verify_approval_attestation(nonce, &wrong_nonce, false).is_err());

    // Unverified/unknown input_origin fails closed
    let bad_origin = ConfirmAttestation {
        input_origin: Some("mcp_client".to_string()),
        ..valid
    };
    assert!(verify_approval_attestation(nonce, &bad_origin, false).is_err());
}

#[test]
fn confirm_gate_tracks_synthetic_input_cooldown_and_locks_concurrent_tools() {
    let gate = ConfirmGate::new();
    assert!(!gate.synthetic_input_recently_active());
    gate.record_synthetic_input();
    assert!(gate.synthetic_input_recently_active());
    gate.clear_synthetic_input_for_test();
    assert!(!gate.synthetic_input_recently_active());

    // Lockout rules while a Confirm Gate prompt is pending (both Scoped and Full)
    for (tool, args, level) in [
        ("desktop_act", json!({"action": "click"}), ToolLevel::Full),
        (
            "desktop_clipboard",
            json!({"action": "write", "text": "x"}),
            ToolLevel::Full,
        ),
        (
            "desktop_clipboard",
            json!({"action": "set", "text": "x"}),
            ToolLevel::Full,
        ),
        (
            "desktop_advanced",
            json!({"op": "run_script"}),
            ToolLevel::Full,
        ),
        (
            "desktop_advanced",
            json!({"op": "browser_click"}),
            ToolLevel::Full,
        ),
        (
            "desktop_advanced",
            json!({"op": "set_config"}),
            ToolLevel::Full,
        ),
        (
            "desktop_advanced",
            json!({"op": "unknown_op"}),
            ToolLevel::Full,
        ),
        ("browser_act", json!({"action": "click"}), ToolLevel::Full),
        ("browser_eval", json!({"script": "1"}), ToolLevel::Full),
        (
            "fs_write",
            json!({"path": "/tmp/a", "content": "x"}),
            ToolLevel::Full,
        ),
        ("fs_edit", json!({"path": "/tmp/a"}), ToolLevel::Full),
        (
            "pty_manage",
            json!({"action": "kill", "pid": 1}),
            ToolLevel::Full,
        ),
        ("shell_exec", json!({"command": "echo hi"}), ToolLevel::Full),
        (
            "shell_exec",
            json!({"command": "echo hi"}),
            ToolLevel::Scoped,
        ),
        ("pty_start", json!({"command": "bash"}), ToolLevel::Full),
        ("pty_io", json!({"session_id": "s1"}), ToolLevel::Full),
    ] {
        assert!(
            is_locked_during_confirm_gate(tool, &args, level),
            "Expected {tool} ({level:?}) to be locked during active Confirm Gate"
        );
    }

    // Read-only / passive tools remain unlocked
    for (tool, args, level) in [
        (
            "desktop_clipboard",
            json!({"action": "read"}),
            ToolLevel::Full,
        ),
        (
            "desktop_observe",
            json!({"mode": "windows"}),
            ToolLevel::Scoped,
        ),
        ("pty_manage", json!({"action": "list"}), ToolLevel::Full),
        (
            "desktop_advanced",
            json!({"op": "get_config"}),
            ToolLevel::Full,
        ),
        (
            "desktop_advanced",
            json!({"op": "takeover_status"}),
            ToolLevel::Full,
        ),
        ("fs_read", json!({"path": "/tmp/a"}), ToolLevel::Full),
        ("browser_snapshot", json!({}), ToolLevel::Full),
    ] {
        assert!(
            !is_locked_during_confirm_gate(tool, &args, level),
            "Expected read-only {tool} ({level:?}) to stay unlocked"
        );
    }
}

#[test]
fn deeply_nested_shell_substitution_fails_closed() {
    // 5 levels of nested $(...) reaches depth=5 > MAX_SHELL_SUBSTITUTION_DEPTH (4) and fails closed
    let deep_obfuscated = "echo $(echo $(echo $(echo $(echo $(rm -rf /tmp/x)))))";
    let hit = classify_scoped_high_risk("shell_exec", &json!({"command": deep_obfuscated}))
        .expect("deeply nested shell substitution must fail closed");
    assert_eq!(hit.category, "excessive_shell_nesting");

    // Even benign-looking commands at depth=5 fail closed
    let deep_benign = "echo $(echo $(echo $(echo $(echo $(echo hi)))))";
    let hit_benign = classify_scoped_high_risk("shell_exec", &json!({"command": deep_benign}))
        .expect("excessive nesting must fail closed regardless of inner command");
    assert_eq!(hit_benign.category, "excessive_shell_nesting");

    // Exact boundary: 4 levels of benign $(...) (depth=4 <= 4) remains allowed
    let boundary_depth4 = "echo $(echo $(echo $(echo $(echo hi))))";
    assert!(
        classify_scoped_high_risk("shell_exec", &json!({"command": boundary_depth4})).is_none(),
        "depth=4 benign substitution should remain allowed at exact boundary"
    );

    // Nested POSIX backticks unescape one layer per recursion so inner destructive commands are caught
    let nested_bt = r#"echo `echo \`rm -rf /tmp/x\``"#;
    let bt_hit = classify_scoped_high_risk("shell_exec", &json!({"command": nested_bt}))
        .expect("nested POSIX backtick destructive command must be caught");
    assert_eq!(bt_hit.category, "recursive_delete");

    // Mixed $(...) + backtick nesting exceeding depth=4 fails closed
    let mixed_deep = "echo $(echo $(echo $(echo `echo $(echo hi)`)))";
    let mixed_hit = classify_scoped_high_risk("shell_exec", &json!({"command": mixed_deep}))
        .expect("mixed $(...) and backtick nesting > 4 must fail closed");
    assert_eq!(mixed_hit.category, "excessive_shell_nesting");
}

#[test]
fn git_destructive_ref_operations_are_high_risk_while_safe_delete_is_allowed() {
    for cmd in [
        "git branch -D feature/old",
        "git -C /tmp branch -D feature/old",
        "git branch --delete --force feature/old",
        "git branch -df feature/old",
        "git push --delete origin feature/old",
        "git --git-dir=/tmp/.git push --delete origin feature/old",
        "git push -d origin feature/old",
        "git push origin :feature/old",
        "git push origin :refs/heads/main",
        "git push origin -- :feature/old",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high risk for `{cmd}`"));
        assert_eq!(
            hit.category, "git_destructive_ref",
            "wrong category for `{cmd}`"
        );
    }

    // Safe merged branch deletion, normal push, --dry-run, and `--` literal branch names remain ungated
    for safe_cmd in [
        "git branch -d feature/merged",
        "git branch --delete feature/merged",
        "git branch -d -- -D",
        "git push origin main",
        "git push origin feature/new",
        "git push --dry-run origin main",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "safe git command `{safe_cmd}` should not be flagged as high risk"
        );
    }
}

#[test]
fn admin_api_access_matches_root_query_and_encoded_paths() {
    for cmd in [
        "curl http://127.0.0.1:8787/api/admin",
        "curl http://127.0.0.1:8787/api/admin?format=json",
        "curl http://127.0.0.1:8787/api/admin%2fconfirm",
        "curl http://127.0.0.1:8787/api/%61dmin",
        "curl http://127.0.0.1:8787/api/./admin",
        "curl http://127.0.0.1:8787/api/x/../admin/confirm",
        "python3 -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/admin')\"",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected admin_api_access for `{cmd}`"));
        assert_eq!(hit.category, "admin_api_access", "wrong category for `{cmd}`");
    }

    // Non-admin API endpoints remain ungated
    assert!(
        classify_scoped_high_risk(
            "shell_exec",
            &json!({"command": "curl http://127.0.0.1:8787/api/health"})
        )
        .is_none(),
        "non-admin /api/health endpoint should not trigger admin_api_access"
    );
}

#[test]
fn confirm_gate_locks_mutating_browser_tabs_clipboard_and_batch_fail_closed() {
    // 1. Mutating or malformed browser_tabs calls must be locked during active Confirm Gate
    for args in [
        json!({"action": "open", "url": "http://127.0.0.1:8787/ui"}),
        json!({"action": "close", "tab_id": 1}),
        json!({"action": "activate", "tab_id": 1}),
        json!({"action": "focus", "tab_id": 1}),
        json!({"action": "navigate", "url": "https://example.com"}),
        json!({"action": "release", "tab_id": 1}),
        json!({"action": "finish"}),
        json!({"action": ""}),
        json!({"action": 123}),
    ] {
        assert!(
            is_locked_during_confirm_gate("browser_tabs", &args, ToolLevel::Full),
            "expected browser_tabs({args}) to be locked during active Confirm Gate"
        );
    }

    // Read-only browser_tabs list (explicit or default) remains unlocked
    for args in [
        json!({}),
        json!({"action": null}),
        json!({"action": "list"}),
        json!({"action": " LIST "}),
    ] {
        assert!(
            !is_locked_during_confirm_gate("browser_tabs", &args, ToolLevel::Full),
            "expected read-only browser_tabs({args}) to stay unlocked"
        );
    }

    // 2. Non-read or malformed desktop_clipboard actions fail closed during Confirm Gate
    for args in [
        json!({"action": "write", "text": "x"}),
        json!({"action": "set", "text": "x"}),
        json!({"action": "clear"}),
        json!({"action": ""}),
        json!({"action": 42}),
    ] {
        assert!(
            is_locked_during_confirm_gate("desktop_clipboard", &args, ToolLevel::Full),
            "expected desktop_clipboard({args}) to be locked during active Confirm Gate"
        );
    }
    for args in [
        json!({}),
        json!({"action": null}),
        json!({"action": "read"}),
        json!({"action": " READ "}),
    ] {
        assert!(
            !is_locked_during_confirm_gate("desktop_clipboard", &args, ToolLevel::Full),
            "expected read-only desktop_clipboard({args}) to stay unlocked"
        );
    }

    // 3. Batch calls containing any locked sub-tool, nested batch, or malformed calls fail closed
    for args in [
        json!({}),
        json!({"calls": "not-an-array"}),
        json!({"calls": [{"tool": ""}]}),
        json!({"calls": [{"tool": "batch", "args": {"calls": []}}]}),
        json!({"calls": [
            {"tool": "fs_read", "args": {"path": "/tmp/a"}},
            {"tool": "browser_tabs", "args": {"action": "close", "tab_id": 1}}
        ]}),
        json!({"calls": [
            {"tool": "browser_tabs", "args": {"action": "list"}},
            {"tool": "shell_exec", "args": {"command": "echo hi"}}
        ]}),
        json!({"calls": [
            {"tool": "desktop_clipboard", "args": {"action": "clear"}}
        ]}),
    ] {
        assert!(
            is_locked_during_confirm_gate("batch", &args, ToolLevel::Full),
            "expected batch({args}) to be locked during active Confirm Gate"
        );
    }

    // Purely read-only batch remains unlocked
    let ro_batch = json!({
        "calls": [
            {"tool": "fs_read", "args": {"path": "/tmp/a"}},
            {"tool": "browser_tabs", "args": {"action": "list"}},
            {"tool": "desktop_clipboard", "args": {"action": "read"}}
        ]
    });
    assert!(
        !is_locked_during_confirm_gate("batch", &ro_batch, ToolLevel::Full),
        "expected purely read-only batch to stay unlocked"
    );

    // 4. Case-insensitive tool/sub_tool normalization, non-object args, and null-args edge cases
    for bad_args in [json!([]), json!("list"), json!(123)] {
        assert!(
            is_locked_during_confirm_gate("browser_tabs", &bad_args, ToolLevel::Full),
            "expected non-object browser_tabs({bad_args}) to fail closed"
        );
        assert!(
            is_locked_during_confirm_gate("desktop_clipboard", &bad_args, ToolLevel::Full),
            "expected non-object desktop_clipboard({bad_args}) to fail closed"
        );
    }
    assert!(!is_locked_during_confirm_gate(
        "browser_tabs",
        &Value::Null,
        ToolLevel::Full
    ));
    assert!(!is_locked_during_confirm_gate(
        "desktop_clipboard",
        &Value::Null,
        ToolLevel::Full
    ));
    assert!(is_locked_during_confirm_gate(
        "Browser_Tabs",
        &json!({"action": "close", "tab_id": 1}),
        ToolLevel::Full
    ));
    assert!(is_locked_during_confirm_gate(
        "SHELL_EXEC",
        &json!({"command": "echo hi"}),
        ToolLevel::Full
    ));
    assert!(is_locked_during_confirm_gate(
        "DESKTOP_ACT",
        &json!({}),
        ToolLevel::Full
    ));
    for adversarial_batch in [
        json!({"calls": ["bad"]}),
        json!({"calls": [{}]}),
        json!({"calls": [{"tool": "   "}]}),
        json!({"calls": [{"tool": " batch ", "args": {"calls": []}}]}),
        json!({"calls": [{"tool": "BATCH", "args": {"calls": []}}]}),
        json!({"calls": [{"tool": "SHELL_EXEC"}]}),
        json!({"calls": [{"tool": "Browser_Tabs", "args": {"action": "open"}}]}),
    ] {
        assert!(
            is_locked_during_confirm_gate("BATCH", &adversarial_batch, ToolLevel::Full),
            "expected adversarial batch({adversarial_batch}) to fail closed"
        );
    }
}

#[test]
fn classifies_wrapped_shell_and_eval_commands_recursively() {
    // Wrapped destructive commands across POSIX shells, eval, PowerShell, and Windows cmd
    // must be recursively inspected and classified as high-risk.
    for (cmd, expected_cat) in [
        ("bash -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("sh -c 'git push --force origin main'", "git_force_push"),
        ("zsh -lc 'git reset --hard HEAD~1'", "git_reset_hard"),
        ("dash -eu -c 'pkill -9 node'", "destructive_system_command"),
        (
            "bash -o pipefail -c 'chmod -R 777 ./app'",
            "recursive_permission_change",
        ),
        // POSIX -c boolean option followed by --, short flags, or -o/-O option pairs
        ("bash -c -- 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("bash -c -e 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "bash -c -o pipefail 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        ("bash -O extglob -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("bash +O extglob -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("bash -Oextglob -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        // Combined short-flag clusters ending in o/O
        (
            "bash -euo pipefail -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        ("bash -co pipefail 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "bash -eO extglob -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "bash +euo pipefail -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "sudo -u root bash -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        ("fish --command='git clean -fd'", "git_clean_force"),
        (
            "fish -C 'rm -rf ./tmp/demo' -c 'echo ok'",
            "recursive_delete",
        ),
        ("fish -C'rm -rf ./tmp/demo' -c'echo ok'", "recursive_delete"),
        ("fish -c'git push --force origin main'", "git_force_push"),
        (
            "fish --init-command='git reset --hard HEAD~1' -c 'echo ok'",
            "git_reset_hard",
        ),
        ("eval 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("eval -- git push --force origin main", "git_force_push"),
        (
            "pwsh -NoProfile -Command 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "pwsh -NoProfile -Co 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "pwsh -NoProfile -Com 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "pwsh -NoProfile -Comm 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "powershell -ExecutionPolicy Bypass -c 'Stop-Process -Name foo'",
            "destructive_system_command",
        ),
        ("cmd /c 'rmdir /s /q C:\\temp\\demo'", "recursive_delete"),
        (
            "cmd.exe /d /s /k 'del /f C:\\temp\\demo.txt'",
            "recursive_delete",
        ),
        ("cmd /crmdir /s /q C:\\temp\\demo", "recursive_delete"),
        // Nested shell wrappers within depth limit still detect inner high-risk payload
        (
            "sh -c \"bash -c 'git branch -D release'\"",
            "git_destructive_ref",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for wrapped cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for wrapped cmd: {cmd}"
        );
    }

    // Depth boundary: depth 4 safe nesting is allowed; depth 5 (> MAX_SHELL_SUBSTITUTION_DEPTH = 4) fails closed
    assert!(
        classify_scoped_high_risk(
            "shell_exec",
            &json!({"command": "eval eval eval eval echo hi"})
        )
        .is_none(),
        "depth-4 safe eval nesting should remain allowed"
    );
    for deep_wrapped in [
        "eval eval eval eval eval echo hi",
        r#"sh -c "sh -c \"sh -c \\\"sh -c \\\\\\\"sh -c \\\\\\\\\\\\\\\"echo hi\\\\\\\\\\\\\\\"\\\\\\\"\\\"\"" "#,
    ] {
        let deep_hit = classify_scoped_high_risk("shell_exec", &json!({"command": deep_wrapped}))
            .unwrap_or_else(|| panic!("deeply nested wrapper must fail closed: {deep_wrapped}"));
        assert_eq!(deep_hit.category, "excessive_shell_nesting");
    }

    // Case-insensitive and whitespace-trimmed tool normalization in classify_scoped_high_risk
    for tool_name in ["SHELL_EXEC", "  SHELL_EXEC  "] {
        assert!(classify_scoped_high_risk(
            tool_name,
            &json!({"command": "bash -c 'rm -rf ./tmp/demo'"})
        )
        .is_some());
    }

    // Safe wrapped commands and non-inline script invocations must NOT false-positive
    for safe_cmd in [
        "bash -c 'ls -la'",
        "sh -lc 'echo \"rm -rf /tmp/demo\"'",
        "bash -o noclobber -c 'echo ok'",
        "bash -eonoclobber script.sh",
        "bash script.sh -c 'rm -rf ./tmp/demo'",
        "bash -- -c 'rm -rf ./tmp/demo'",
        "eval 'echo hello'",
        "pwsh -NoProfile -Command 'Get-ChildItem'",
        "pwsh -File deploy.ps1 -Command 'Remove-Item -Recurse ./tmp'",
        "cmd /c 'dir'",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe wrapped cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_xargs_and_find_exec_commands_recursively() {
    for (cmd, expected_cat) in [
        ("echo ./tmp/demo | xargs rm -rf", "recursive_delete"),
        (
            "echo ./tmp/demo | xargs -0 -n 1 -P 4 -r -- rm -rf",
            "recursive_delete",
        ),
        ("echo ./tmp/demo | xargs -0r rm -rf", "recursive_delete"),
        ("echo ./tmp/demo | xargs -0n 1 rm -rf", "recursive_delete"),
        (
            "echo main | xargs -I {} git push --force origin {}",
            "git_force_push",
        ),
        (
            "echo main | xargs -I{} bash -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "echo foo | xargs --max-args 1 --no-run-if-empty chmod -R 777",
            "recursive_permission_change",
        ),
        (
            "echo foo | xargs --max-args=1 git reset --hard",
            "git_reset_hard",
        ),
        ("find ./tmp -type f -exec rm -rf {} +", "recursive_delete"),
        (
            "find . -exec echo ok \\; -exec chmod -R 777 {} \\;",
            "recursive_permission_change",
        ),
        (
            "find . -exec bash -c 'rm -rf ./tmp/demo' \\;",
            "recursive_delete",
        ),
        ("find . -execdir git reset --hard \\;", "git_reset_hard"),
        ("find . -ok rm -rf {} \\;", "recursive_delete"),
        ("find . -okdir rm -rf {} \\;", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Excessive xargs nesting (> MAX_SHELL_SUBSTITUTION_DEPTH = 4) fails closed
    let deep = classify_scoped_high_risk(
        "shell_exec",
        &json!({"command": "xargs xargs xargs xargs xargs echo hi"}),
    )
    .expect("deeply nested xargs must fail closed");
    assert_eq!(deep.category, "excessive_shell_nesting");

    // Safe xargs and find -exec invocations must NOT false-positive
    for safe_cmd in [
        "echo foo | xargs -0",
        "echo foo | xargs echo 'rm -rf ./tmp/demo'",
        "echo foo | xargs ls -la",
        "find . -name '*.log' -exec ls -la {} +",
        "find . -name '*.log' -exec echo 'rm -rf ./tmp/demo' \\;",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_find_delete_strict_plus_and_xargs_long_prefixes() {
    for (cmd, expected_cat) in [
        // Active find -delete primary
        ("find ./tmp -type f -delete", "recursive_delete"),
        ("find . -name -exec -delete", "recursive_delete"),
        ("find . -exec echo ok \\; -delete", "recursive_delete"),
        ("find . -exec echo ok {} + -delete", "recursive_delete"),
        // Strict {} + termination: standalone `+` not preceded by `{}` (or on -ok/-okdir) must not truncate the clause
        ("find . -exec xargs -I + rm -rf {} \\;", "recursive_delete"),
        (
            "find . -execdir xargs -I + chmod -R 777 {} \\;",
            "recursive_permission_change",
        ),
        ("find . -ok xargs -I + rm -rf {} \\;", "recursive_delete"),
        (
            "find . -okdir xargs -I + chmod -R 777 {} \\;",
            "recursive_permission_change",
        ),
        // GNU xargs unambiguous long-option prefixes
        ("echo ./tmp | xargs --max-a 1 rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --max-p 4 rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --max-c 100 rm -rf", "recursive_delete"),
        (
            "echo ./tmp | xargs --arg /tmp/list rm -rf",
            "recursive_delete",
        ),
        ("echo ./tmp | xargs --del '\\n' rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --proc SLOT rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --max-l rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --rep rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --no-run rm -rf", "recursive_delete"),
        (
            "echo ./tmp | xargs --max-a=1 git reset --hard",
            "git_reset_hard",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe find/xargs commands where `-delete` is a literal argument or inside an inert -exec must NOT false-positive
    for safe_cmd in [
        "find . -name -delete -print",
        "find . -path -delete -print",
        "find . -exec echo -delete \\;",
        "find . -exec xargs -I + echo {} \\;",
        "echo foo | xargs --max-a 1 echo 'rm -rf ./tmp/demo'",
        "echo foo | xargs --proc SLOT ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_find_leading_options_strict_newerxy_and_edge_cases() {
    for (cmd, expected_cat) in [
        // GNU find `--` only terminates leading options (-H/-L/-P/-O/-D); predicates after `--` remain active
        ("find -- -delete", "recursive_delete"),
        ("find -H -- -delete", "recursive_delete"),
        ("find -D tree -- -delete", "recursive_delete"),
        ("find -- -D -delete", "recursive_delete"),
        ("find . -D -delete", "recursive_delete"),
        ("find -- -exec rm -rf {} \\;", "recursive_delete"),
        // Invalid -newerXY suffix must fail closed (arity 0) rather than swallowing -delete
        ("find . -newerzz -delete", "recursive_delete"),
        ("find . -newerXt -delete", "recursive_delete"),
        // GNU xargs ambiguous prefixes and optional-arg `=` forms must not swallow inner command
        ("echo ./tmp | xargs --max rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --m rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --eof=END rm -rf", "recursive_delete"),
        (
            "echo ./tmp | xargs --max-lines=1 rm -rf",
            "recursive_delete",
        ),
        ("echo ./tmp | xargs --replace=X rm -rf", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe edge cases: leading -D before `--`, valid -newerXY, 2-arg -fprintf, and strict {} + / -ok clauses
    for safe_cmd in [
        "find -D -delete .",
        "find . -newermt -delete -print",
        "find . -newerBa -delete -print",
        "find . -fprintf /tmp/out -delete -print",
        "find . -exec echo + -delete \\;",
        "find . -exec echo foo{} + -delete \\;",
        "find . -ok echo {} + -delete \\;",
        "find . -exec echo -delete {} +",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_env_split_string_su_and_script_wrappers_recursively() {
    for (cmd, expected_cat) in [
        // GNU env -S / --split-string wrapper bypasses
        ("env -S 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("env --split-string 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("env --split-string='rm -rf ./tmp/demo'", "recursive_delete"),
        ("env -iS 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "env -u FOO -S 'chmod -R 777 ./tmp'",
            "recursive_permission_change",
        ),
        (
            "env -S 'FOO=1 bash -c \"rm -rf ./tmp/demo\"'",
            "recursive_delete",
        ),
        ("env -S 'rm -rf' ./tmp/demo", "recursive_delete"),
        // -S consumed as the variable name by -u, falling through to normal env unwrapping
        ("env -u -S rm -rf ./tmp/demo", "recursive_delete"),
        // GNU env optional =SIG flags must NOT swallow following -S / --split-string
        (
            "env --default-signal -S 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "env --ignore-signal -S 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "env --block-signal -S 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "env --ignore-signal --split-string='rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        // GNU env -S \_ escape, leading flags inside -S, and empty first -S
        (r"env -S 'rm\_-rf\_./tmp/demo'", "recursive_delete"),
        ("env -S '-i rm -rf ./tmp/demo'", "recursive_delete"),
        ("env -S '' -S 'rm -rf ./tmp/demo'", "recursive_delete"),
        // su -c / --command / --session-command wrapper bypasses
        ("su -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("su root -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "su - root -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("su --command='rm -rf ./tmp/demo' root", "recursive_delete"),
        ("su --command 'git reset --hard' root", "git_reset_hard"),
        (
            "su --session-command='rm -rf ./tmp/demo' root",
            "recursive_delete",
        ),
        ("su -lc 'rm -rf ./tmp/demo' root", "recursive_delete"),
        // script -c / --command wrapper bypasses
        (
            "script -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script -q -c 'chmod -R 777 ./tmp' /dev/null",
            "recursive_permission_change",
        ),
        (
            "script -qc 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script --command='git reset --hard' /dev/null",
            "git_reset_hard",
        ),
        (
            "script --command 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        // util-linux script optional -t / --timing must NOT swallow following -c / --command
        (
            "script -t -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script -qt -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script --timing -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script --timing --command='rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe env -S, su, and script invocations must NOT false-positive
    for safe_cmd in [
        "env -S 'ls -la ./tmp'",
        "env --split-string='echo rm -rf ./tmp/demo'",
        "su - root -c 'ls -la'",
        "su -s /bin/bash root",
        "su -- -c 'rm -rf ./tmp/demo'",
        "script -q -c 'ls -la' /dev/null",
        "script /tmp/typescript",
        "script -t/tmp/cmd.log /tmp/typescript",
        "script -- -c 'rm -rf ./tmp/demo'",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
