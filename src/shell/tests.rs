#[cfg(unix)]
use super::exec::kill_process_group_args;
use super::exec::{
    fold_output, shell_exec, should_pipe_windows_ps_via_stdin, wrap_powershell_utf8_command,
    PS_UTF8_PREFIX, WINDOWS_PS_STDIN_THRESHOLD,
};
use super::pty::{PtyManager, MAX_PTY_SESSIONS};
use super::pty_ring::{
    check_split_line_guard, pty_enter_bytes, update_pending_line, PtyRing, MAX_PENDING_LINE_BYTES,
    MAX_PTY_BUFFER,
};
use crate::guard;
use serde_json::json;
#[cfg(unix)]
use std::process::Stdio;
use std::time::Duration;

#[test]
fn pty_ring_wraparound_past_512kb_with_monotonic_cursor() {
    let mut ring = PtyRing::new(MAX_PTY_BUFFER);
    let chunk = vec![b'A'; 1024];
    for _ in 0..600 {
        ring.push(&chunk);
    }

    assert_eq!(ring.total_written(), 600 * 1024);
    assert_eq!(ring.len(), MAX_PTY_BUFFER);
    assert_eq!(ring.base_offset(), 600 * 1024 - MAX_PTY_BUFFER);

    // First read after wraparound should return the full retained 512 KB window
    let first = ring.read_new();
    assert_eq!(first.len(), MAX_PTY_BUFFER);
    assert!(ring.read_new().is_empty());

    // Subsequent writes past 512 KB must remain visible to peek_unread (wait_for) and read_new
    let marker = b"MARKER_AFTER_WRAP\n";
    ring.push(marker);
    assert_eq!(ring.total_written(), 600 * 1024 + marker.len());
    assert_eq!(ring.len(), MAX_PTY_BUFFER);
    assert_eq!(
        ring.base_offset(),
        600 * 1024 + marker.len() - MAX_PTY_BUFFER
    );
    assert_eq!(ring.peek_unread(), marker);
    assert_eq!(ring.read_new(), marker);
    assert!(ring.read_new().is_empty());

    // Single write larger than MAX_PTY_BUFFER retains only the trailing window
    let big = vec![b'Z'; MAX_PTY_BUFFER + 4096];
    ring.push(&big);
    assert_eq!(ring.len(), MAX_PTY_BUFFER);
    assert_eq!(ring.peek_unread().len(), MAX_PTY_BUFFER);
    assert_eq!(ring.read_new().len(), MAX_PTY_BUFFER);
    assert!(ring.read_new().is_empty());
}

#[test]
fn pty_ring_tracks_last_output_at() {
    let mut ring = PtyRing::new(1024);
    assert!(ring.last_output_at().is_none());
    ring.push(b"");
    assert!(ring.last_output_at().is_none());
    ring.push(b"hi");
    let first = ring.last_output_at().expect("timestamp set");
    std::thread::sleep(Duration::from_millis(5));
    ring.push(b"!");
    let second = ring.last_output_at().expect("timestamp updated");
    assert!(second >= first);
}

#[test]
fn fold_output_multibyte_utf8_safe() {
    let text = "🚀".repeat(200);
    let (folded, truncated) = fold_output(&text, 50);
    assert!(truncated);
    assert!(folded.contains("bytes omitted"));
    assert!(std::str::from_utf8(folded.as_bytes()).is_ok());
}

#[test]
fn fold_output_handles_zero_and_tiny_limits_on_multibyte_utf8() {
    let text = "🚀日本語テスト";
    for max_chars in [0, 1, 2, 3, 5] {
        let (folded, truncated) = fold_output(text, max_chars);
        assert!(truncated);
        assert!(std::str::from_utf8(folded.as_bytes()).is_ok());
    }
    let (exact, truncated) = fold_output(text, text.len());
    assert!(!truncated);
    assert_eq!(exact, text);
}

#[test]
fn pty_ring_wraparound_and_tail_preserve_utf8_boundaries() {
    // 4-byte emoji with non-multiple-of-4 ring capacity (19 bytes)
    let mut ring = PtyRing::new(19);
    let chunk = "🚀".repeat(10); // 40 bytes
    ring.push(chunk.as_bytes());
    let all = ring.read_all();
    assert!(
        std::str::from_utf8(&all).is_ok(),
        "oversized push must align to UTF-8 boundary"
    );
    assert!(all.len() <= 19);

    // Incremental push causing drain mid-character
    ring.push("日本語".as_bytes()); // 9 bytes
    let all2 = ring.read_all();
    assert!(
        std::str::from_utf8(&all2).is_ok(),
        "incremental drain must align to UTF-8 boundary"
    );
    assert!(all2.len() <= 19);

    // read_tail with cut landing mid-multibyte char
    let tail = ring.read_tail(5);
    assert!(
        std::str::from_utf8(&tail).is_ok(),
        "read_tail must align to UTF-8 boundary"
    );
    assert!(tail.len() <= 5);
}

#[test]
fn split_line_guard_blocks_fragmented_destructive_commands() {
    let mut pending = String::new();
    let part1 = "system";
    let part2 = "ctl stop mini-mcpd";
    assert!(guard::check_command_guard(part1, false).is_none());
    assert!(guard::check_command_guard(part2, false).is_none());
    assert!(check_split_line_guard(&pending, part1, false).is_none());
    update_pending_line(&mut pending, part1, false);
    assert_eq!(pending, part1);

    // Second fragment completes a guarded command
    assert!(
        check_split_line_guard(&pending, part2, false).is_some(),
        "split command across pty_io chunks must be blocked"
    );
    // Allowed when explicitly confirmed
    assert!(check_split_line_guard(&pending, part2, true).is_none());

    // Enter clears pending buffer
    update_pending_line(&mut pending, "echo ok", true);
    assert!(pending.is_empty());

    // Pending buffer caps memory safely on multibyte UTF-8
    let huge = "🚀".repeat(2000); // 8000 bytes > MAX_PENDING_LINE_BYTES
    update_pending_line(&mut pending, &huge, false);
    assert!(pending.len() <= MAX_PENDING_LINE_BYTES);
    assert!(std::str::from_utf8(pending.as_bytes()).is_ok());
}

#[tokio::test]
async fn pty_manage_blocks_system_and_self_pid_and_rejects_overflow() {
    let mgr = PtyManager::new();

    let res0 = mgr
        .manage(&json!({"action": "kill", "pid": 0}))
        .await
        .unwrap();
    assert_eq!(res0["blocked"], true);

    let res1 = mgr
        .manage(&json!({"action": "kill", "pid": 1}))
        .await
        .unwrap();
    assert_eq!(res1["blocked"], true);

    let res_self = mgr
        .manage(&json!({"action": "kill", "pid": std::process::id()}))
        .await
        .unwrap();
    assert_eq!(res_self["blocked"], true);

    let res_overflow = mgr
        .manage(&json!({"action": "kill", "pid": u64::MAX}))
        .await;
    assert!(res_overflow.is_err());
}

#[tokio::test]
async fn shell_exec_timeout_reaps_child_cleanly() {
    let res = shell_exec(&json!({
        "command": "sleep 30",
        "timeout_ms": 150
    }))
    .await
    .unwrap();
    assert_eq!(res["timed_out"], true);
}

#[tokio::test]
async fn pty_io_blocks_split_destructive_input_and_kill_reaps() {
    let mgr = PtyManager::new();
    let started = mgr
        .start(&json!({
            "command": "cat",
            "wait_ms": 50
        }))
        .await
        .unwrap();
    let sid = started["session_id"].as_str().unwrap().to_string();
    assert_eq!(mgr.active_count(), 1);

    let r1 = mgr
        .io(&json!({
            "session_id": sid,
            "input": "system",
            "send_enter": false,
            "wait_ms": 20
        }))
        .await
        .unwrap();
    assert!(r1.get("blocked").is_none());

    let r2 = mgr
        .io(&json!({
            "session_id": sid,
            "input": "ctl stop mini-mcpd",
            "send_enter": true,
            "wait_ms": 20
        }))
        .await
        .unwrap();
    assert_eq!(r2["blocked"], true);

    let killed = mgr
        .manage(&json!({"action": "kill", "session_id": sid}))
        .await
        .unwrap();
    assert_eq!(killed["killed"], true);
    assert_eq!(mgr.active_count(), 0);
}

#[cfg(unix)]
#[test]
fn kill_process_group_uses_double_dash_separator_for_negative_pgid() {
    let args = kill_process_group_args(42424);
    assert_eq!(args, ["-s", "KILL", "--", "-42424"]);
    // Verify `/bin/kill -s 0 -- -<bogus>` targets only that PGID (ESRCH), never `-1`.
    let status = std::process::Command::new("/bin/kill")
        .args(["-s", "0", "--", "-999999"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
}

#[tokio::test]
async fn pty_active_count_excludes_naturally_exited_sessions() {
    let manager = PtyManager::new();
    let started = manager
        .start(&json!({"command": "exit", "wait_ms": 0}))
        .await
        .unwrap();
    let id = started["session_id"].as_str().unwrap();

    let exited = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(session) = manager
                .list_sessions()
                .into_iter()
                .find(|session| session["session_id"] == id && session["alive"] == false)
            {
                break session;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(exited.is_ok(), "terminal should have exited");
    assert_eq!(manager.active_count(), 0);
}

#[tokio::test]
async fn shell_exec_scrubs_sensitive_env_vars() {
    #[cfg(unix)]
    let command = "printf '%s|%s|%s|%s' \"$MINI_MCP_SECRET_PATH\" \"$OAUTH_UPSTREAM\" \"$MINI_MCP_EXT_TOKEN\" \"$SAFE_TEST_VAR\"";
    #[cfg(windows)]
    let command = "Write-Output \"$env:MINI_MCP_SECRET_PATH|$env:OAUTH_UPSTREAM|$env:MINI_MCP_EXT_TOKEN|$env:SAFE_TEST_VAR\"";

    let res = shell_exec(&json!({
        "command": command,
        "env": {
            "MINI_MCP_SECRET_PATH": "/mcp-leaked-secret",
            "OAUTH_UPSTREAM": "https://leaked-upstream.example",
            "MINI_MCP_EXT_TOKEN": "leaked-ext-token",
            "SAFE_TEST_VAR": "kept"
        }
    }))
    .await
    .unwrap();
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "|||kept");
}

#[test]
fn pty_enter_bytes_matches_platform() {
    #[cfg(windows)]
    assert_eq!(pty_enter_bytes(), b"\r");
    #[cfg(not(windows))]
    assert_eq!(pty_enter_bytes(), b"\n");
}

#[test]
fn powershell_utf8_wrapping_applies_only_to_windows_powershell() {
    let wrapped = wrap_powershell_utf8_command("powershell.exe", "echo '日本語'");
    assert_eq!(
        wrapped,
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; echo '日本語'"
    );
    let wrapped_ci = wrap_powershell_utf8_command("PowerShell.EXE", "Get-Date");
    assert!(wrapped_ci.starts_with(PS_UTF8_PREFIX));
    let pwsh = wrap_powershell_utf8_command("pwsh.exe", "echo '日本語'");
    assert_eq!(pwsh, "echo '日本語'");
}

#[tokio::test]
async fn shell_exec_expands_tilde_cwd() {
    let home = guard::user_home_dir();
    #[cfg(unix)]
    let command = "pwd -P";
    #[cfg(windows)]
    let command = "(Get-Location).Path";

    let res = shell_exec(&json!({
        "command": command,
        "cwd": "~"
    }))
    .await
    .unwrap();
    assert_eq!(res["exit_code"], 0);
    let actual = std::path::PathBuf::from(res["stdout"].as_str().unwrap().trim());
    let expected = std::fs::canonicalize(&home).unwrap_or(home);
    let actual_canon = std::fs::canonicalize(&actual).unwrap_or(actual);
    assert_eq!(actual_canon, expected);
}

#[tokio::test]
async fn pty_start_expands_tilde_cwd_and_io_hints_on_unknown_session() {
    let mgr = PtyManager::new();

    // No active sessions -> actionable suggestion to list or start
    let err_empty = mgr
        .io(&json!({"session_id": "pty-missing"}))
        .await
        .unwrap_err()
        .to_string();
    assert!(err_empty.contains("unknown PTY session 'pty-missing'"));
    assert!(err_empty.contains("Call pty_manage(action=\"list\") or pty_start(...)"));

    // Start a PTY with cwd: "~" and verify it runs inside user_home_dir
    let home = guard::user_home_dir();
    let expected = std::fs::canonicalize(&home).unwrap_or(home);
    #[cfg(unix)]
    let cmd = "printf 'PTY_TEST_CWD=%s:PTY_TEST_CWD_END\\n' \"$(pwd -P)\"; sleep 5";
    #[cfg(windows)]
    let cmd = "Write-Output ('PTY_TEST_CWD=' + (Get-Location).Path + ':PTY_TEST_CWD_END'); Start-Sleep -Seconds 5";

    let started = mgr
        .start(&json!({
            "command": cmd,
            "cwd": "~",
            "cols": 500,
            "wait_ms": 0
        }))
        .await
        .unwrap();
    let sid = started["session_id"].as_str().unwrap().to_string();

    let output = mgr
        .io(&json!({
            "session_id": sid,
            "wait_for": ":PTY_TEST_CWD_END",
            "read_mode": "all",
            "wait_ms": 5_000
        }))
        .await;

    // With an active session -> hint lists active session IDs
    let err_active = mgr.io(&json!({"session_id": "pty-nope"})).await;

    let _ = mgr
        .manage(&json!({"action": "kill", "session_id": sid}))
        .await;

    let output = output.unwrap();
    let out = output["output"].as_str().unwrap();
    let actual = out
        .split_once("PTY_TEST_CWD=")
        .and_then(|(_, rest)| rest.split_once(":PTY_TEST_CWD_END"))
        .map(|(path, _)| std::path::PathBuf::from(path));
    let actual_canon = actual.map(|path| std::fs::canonicalize(&path).unwrap_or(path));
    assert_eq!(
        actual_canon.as_deref(),
        Some(expected.as_path()),
        "expected PTY output to contain home dir '{}', got: {output}",
        expected.display(),
    );

    let err_active = err_active.unwrap_err().to_string();
    assert!(err_active.contains("unknown PTY session 'pty-nope'"));
    assert!(err_active.contains(&format!("active sessions: [{sid}]")));
}

#[test]
fn pty_split_line_guard_blocks_backspace_and_del_decoys() {
    let pending = String::new();
    let blocked = check_split_line_guard(&pending, "rmx\x7f -rf /etc\n", false);
    assert!(
        blocked.is_some(),
        "DEL decoy should be normalized and blocked"
    );

    let blocked_bs = check_split_line_guard(&pending, "rmz\x08 -rf /etc\n", false);
    assert!(
        blocked_bs.is_some(),
        "BS decoy should be normalized and blocked"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn shell_exec_drains_large_stdout_without_sigpipe() {
    // Emit >2 MiB (MAX_STREAM_CAPTURE) and verify exit_code == 0 + truncated == true
    let res = shell_exec(&json!({
        "command": "python3 -c \"import sys; sys.stdout.write('A' * (3 * 1024 * 1024))\"",
        "timeout_ms": 15000
    }))
    .await
    .unwrap();
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["truncated"], true);
}

#[test]
fn windows_ps_stdin_threshold_triggers_above_8192_bytes() {
    let at_limit = "a".repeat(WINDOWS_PS_STDIN_THRESHOLD);
    let over_limit = "a".repeat(WINDOWS_PS_STDIN_THRESHOLD + 1);
    assert!(!should_pipe_windows_ps_via_stdin(&at_limit));
    assert!(should_pipe_windows_ps_via_stdin(&over_limit));
}

#[tokio::test]
async fn pty_concurrent_starts_never_exceed_max_pty_sessions() {
    let mgr = PtyManager::new();
    let total_attempts = MAX_PTY_SESSIONS + 4;
    #[cfg(unix)]
    let cmd = "sleep 30";
    #[cfg(windows)]
    let cmd = "Start-Sleep -Seconds 30";

    let mut handles = Vec::with_capacity(total_attempts);
    for _ in 0..total_attempts {
        let m = mgr.clone();
        handles.push(tokio::spawn(async move {
            m.start(&json!({
                "command": cmd,
                "wait_ms": 0
            }))
            .await
        }));
    }

    let mut succeeded = Vec::new();
    let mut rejected = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(v) => succeeded.push(v["session_id"].as_str().unwrap().to_string()),
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("maximum active PTY sessions"),
                    "unexpected error under concurrency: {msg}"
                );
                rejected += 1;
            }
        }
    }

    assert!(
        succeeded.len() <= MAX_PTY_SESSIONS,
        "succeeded {} > MAX_PTY_SESSIONS ({MAX_PTY_SESSIONS})",
        succeeded.len()
    );
    assert_eq!(succeeded.len(), MAX_PTY_SESSIONS);
    assert_eq!(rejected, 4);
    assert_eq!(mgr.active_count(), MAX_PTY_SESSIONS);

    // Clean up all sessions and verify permits are released for reuse.
    mgr.shutdown_all();
    assert_eq!(mgr.active_count(), 0);

    let reused = mgr
        .start(&json!({
            "command": cmd,
            "wait_ms": 0
        }))
        .await
        .expect("slot permit should be released after shutdown_all");
    let reused_sid = reused["session_id"].as_str().unwrap();
    assert!(mgr.kill_session(reused_sid).await);
    assert_eq!(mgr.active_count(), 0);
}
