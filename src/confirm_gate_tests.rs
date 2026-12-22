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
