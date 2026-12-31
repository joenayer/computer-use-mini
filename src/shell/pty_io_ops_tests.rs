use crate::shell::pty_ring::check_split_line_guard;
use crate::shell::PtyManager;
use serde_json::json;

#[test]
fn split_line_guard_blocks_line_discipline_decoy_on_empty_followup() {
    for (label, decoy) in [
        ("DEL", "rmx\x7f -rf /etc"),
        ("BS", "rmz\x08 -rf /etc"),
        ("Ctrl-U", "echo safe\x15rm -rf /etc"),
    ] {
        assert!(
            check_split_line_guard(decoy, "", false).is_some(),
            "{label} empty follow-up (bare Enter) must still cook and block pending line-discipline decoys"
        );
        assert!(
            check_split_line_guard(decoy, "", true).is_none(),
            "{label} explicit confirm_destructive=true should allow confirmed pending command"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn pty_io_blocks_empty_input_send_enter_on_guarded_pending_line() {
    let mgr = PtyManager::new();
    let started = mgr
        .start(&json!({
            "command": "cat",
            "wait_ms": 50
        }))
        .await
        .unwrap();
    let sid = started["session_id"].as_str().unwrap().to_string();

    // Stage a guarded command without executing it (confirmed staging).
    let staged = mgr
        .io(&json!({
            "session_id": sid,
            "input": "systemctl stop mini-mcpd",
            "send_enter": false,
            "confirm_destructive": true,
            "wait_ms": 20
        }))
        .await
        .unwrap();
    assert!(staged.get("blocked").is_none());

    // Passing input: "" with send_enter: true and confirm_destructive: false must NOT bypass
    // the pending-line command guard.
    let blocked = mgr
        .io(&json!({
            "session_id": sid,
            "input": "",
            "send_enter": true,
            "confirm_destructive": false,
            "wait_ms": 20
        }))
        .await
        .unwrap();
    assert_eq!(
        blocked["blocked"], true,
        "empty input + send_enter=true must still enforce guard on pending_line: {blocked}"
    );

    // Blocked bare/empty Enter must leave pending_line intact so a second unconfirmed Enter
    // is also blocked.
    let blocked_again = mgr
        .io(&json!({
            "session_id": sid,
            "send_enter": true,
            "confirm_destructive": false,
            "wait_ms": 20
        }))
        .await
        .unwrap();
    assert_eq!(
        blocked_again["blocked"], true,
        "second unconfirmed bare Enter must remain blocked: {blocked_again}"
    );

    let _ = mgr
        .manage(&json!({"action": "kill", "session_id": sid}))
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn pty_io_blocks_bare_send_enter_on_line_discipline_decoy_pending_line() {
    let mgr = PtyManager::new();
    let started = mgr
        .start(&json!({
            "command": "cat",
            "wait_ms": 50
        }))
        .await
        .unwrap();
    let sid = started["session_id"].as_str().unwrap().to_string();

    // Stage an erase-character decoy command without executing it.
    let staged = mgr
        .io(&json!({
            "session_id": sid,
            "input": "rmx\x7f -rf /etc",
            "send_enter": false,
            "confirm_destructive": true,
            "wait_ms": 20
        }))
        .await
        .unwrap();
    assert!(staged.get("blocked").is_none());

    // Bare send_enter: true without confirm_destructive must cook line-discipline edits
    // via check_split_line_guard before executing pending_line.
    let blocked = mgr
        .io(&json!({
            "session_id": sid,
            "send_enter": true,
            "confirm_destructive": false,
            "wait_ms": 20
        }))
        .await
        .unwrap();
    assert_eq!(
        blocked["blocked"], true,
        "bare send_enter=true must cook line-discipline decoys in pending_line: {blocked}"
    );

    let _ = mgr
        .manage(&json!({"action": "kill", "session_id": sid}))
        .await;
}
