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

#[tokio::test]
async fn shell_exec_invalid_cwd_returns_clear_error() {
    let missing =
        std::env::temp_dir().join(format!("mini-mcp-missing-cwd-{}", uuid::Uuid::new_v4()));
    let missing_str = missing.to_string_lossy().to_string();
    let err = shell_exec(&json!({
        "command": "echo hi",
        "cwd": missing_str
    }))
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("invalid cwd") && err.contains("does not exist") && err.contains(&missing_str),
        "expected clear missing cwd error naming path, got: {err}"
    );

    // Also test a path that exists as a regular file, not a directory.
    let file_path =
        std::env::temp_dir().join(format!("mini-mcp-file-cwd-{}.tmp", uuid::Uuid::new_v4()));
    std::fs::write(&file_path, b"not a dir").unwrap();
    let file_str = file_path.to_string_lossy().to_string();
    let file_err = shell_exec(&json!({
        "command": "echo hi",
        "cwd": file_str
    }))
    .await
    .unwrap_err()
    .to_string();
    let _ = std::fs::remove_file(&file_path);
    assert!(
        file_err.contains("invalid cwd")
            && file_err.contains("not a directory")
            && file_err.contains(&file_str),
        "expected clear non-directory cwd error, got: {file_err}"
    );
}

#[tokio::test]
async fn shell_exec_timeout_includes_diagnostics_partial_output_and_hint() {
    #[cfg(unix)]
    let cmd = "printf 'PARTIAL_OUT\\n'; printf 'PARTIAL_ERR\\n' >&2; sleep 30";
    #[cfg(windows)]
    let cmd = "Write-Output 'PARTIAL_OUT'; [Console]::Error.WriteLine('PARTIAL_ERR'); Start-Sleep -Seconds 30";

    // Use >= 1500ms so `/bin/bash` (or Windows PowerShell) reliably spawns and
    // flushes both streams even under 2-vCPU CI runner contention.
    const TIMEOUT_MS: u64 = 2_000;
    let res = shell_exec(&json!({
        "command": cmd,
        "timeout_ms": TIMEOUT_MS
    }))
    .await
    .unwrap();
    assert_eq!(res["timed_out"], true);
    assert_eq!(res["timeout_ms"], TIMEOUT_MS);
    assert!(res["elapsed_ms"].as_u64().is_some());
    assert!(res["duration_ms"].as_u64().is_some());
    let hint = res["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains("timeout_ms") && hint.contains("pty_start"),
        "expected actionable timeout hint, got: {hint}"
    );
    let out = res["stdout"].as_str().unwrap_or("");
    let err = res["stderr"].as_str().unwrap_or("");
    assert!(
        out.contains("PARTIAL_OUT"),
        "expected partial stdout before timeout, got: {res}"
    );
    assert!(
        err.contains("PARTIAL_ERR"),
        "expected partial stderr before timeout, got: {res}"
    );
}

#[tokio::test]
async fn shell_exec_truncation_surfaces_flags_and_hint() {
    #[cfg(unix)]
    let cmd = "printf '%0.sX' {1..600}";
    #[cfg(windows)]
    let cmd = "Write-Output ('X' * 600)";

    let res = shell_exec(&json!({
        "command": cmd,
        "max_output_chars": 120
    }))
    .await
    .unwrap();
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["truncated"], true);
    assert_eq!(res["stdout_truncated"], true);
    assert_eq!(res["stderr_truncated"], false);
    let hint = res["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains("fs_read"),
        "expected truncation hint mentioning fs_read, got: {hint}"
    );

    // Non-truncated output should not emit a truncation hint.
    let small = shell_exec(&json!({
        "command": "echo short",
        "max_output_chars": 500
    }))
    .await
    .unwrap();
    assert_eq!(small["truncated"], false);
    assert!(small.get("hint").is_none());
}

#[tokio::test]
async fn pty_manage_unknown_session_hint_and_list_metadata() {
    let mgr = PtyManager::new();

    // 0 active sessions -> clear error mentioning 0 PTY sessions and suggesting list/start
    let err_empty = mgr
        .manage(&json!({"action": "kill", "session_id": "pty-doesnotexist"}))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err_empty.contains("pty-doesnotexist")
            && err_empty.contains("0 PTY sessions")
            && err_empty.contains("pty_manage(action=\"list\")")
            && err_empty.contains("pty_start"),
        "unexpected empty-sessions manage error: {err_empty}"
    );

    // Start one session and verify list includes uptime_secs + idle_secs and unknown kill lists it
    #[cfg(unix)]
    let cmd = "sleep 30";
    #[cfg(windows)]
    let cmd = "Start-Sleep -Seconds 30";
    let started = mgr
        .start(&json!({"command": cmd, "wait_ms": 20}))
        .await
        .unwrap();
    let sid = started["session_id"].as_str().unwrap().to_string();

    let listed = mgr.manage(&json!({"action": "list"})).await.unwrap();
    let sessions = listed["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["session_id"], sid);
    assert!(sessions[0]["uptime_secs"].as_u64().is_some());
    assert!(sessions[0]["idle_secs"].as_u64().is_some());

    let err_active = mgr
        .manage(&json!({"action": "kill", "session_id": "pty-wrong"}))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err_active.contains("pty-wrong")
            && err_active.contains(&sid)
            && err_active.contains("pty_manage(action=\"list\")")
            && err_active.contains("pty_start"),
        "unexpected active-sessions manage error: {err_active}"
    );

    let killed = mgr
        .manage(&json!({"action": "kill", "session_id": sid}))
        .await
        .unwrap();
    assert_eq!(killed["killed"], true);
}

#[tokio::test]
async fn shell_exec_validates_params_fail_fast() {
    for (bad, needle) in [
        (
            json!({"command": "   "}),
            "shell_exec 'command' must be a non-empty string",
        ),
        (
            json!({"command": 123}),
            "shell_exec 'command' must be a non-empty string",
        ),
        (
            json!({"command": "echo ok", "sudo": "true"}),
            "shell_exec 'sudo' must be a boolean",
        ),
        (
            json!({"command": "echo ok", "confirm_destructive": "true"}),
            "shell_exec 'confirm_destructive' must be a boolean",
        ),
        (
            json!({"command": "echo ok", "cwd": 123}),
            "shell_exec 'cwd' must be a non-empty string",
        ),
        (
            json!({"command": "echo ok", "cwd": "   "}),
            "shell_exec 'cwd' must be a non-empty string",
        ),
        (
            json!({"command": "echo ok", "timeout_ms": -1}),
            "shell_exec 'timeout_ms' must be a non-negative integer",
        ),
        (
            json!({"command": "echo ok", "timeout_ms": "5000"}),
            "shell_exec 'timeout_ms' must be a non-negative integer",
        ),
        (
            json!({"command": "echo ok", "max_output_chars": 1.5}),
            "shell_exec 'max_output_chars' must be a non-negative integer",
        ),
        (
            json!({"command": "echo ok", "env": "FOO=bar"}),
            "shell_exec 'env' must be an object",
        ),
        (
            json!({"command": "echo ok", "env": {"FOO": 123}}),
            "shell_exec 'env.FOO' must be a string",
        ),
        (
            json!({"command": "echo ok", "env": {"": "v"}}),
            "shell_exec 'env' contains invalid variable name",
        ),
        (
            json!({"command": "echo ok", "env": {"A=B": "v"}}),
            "shell_exec 'env' contains invalid variable name",
        ),
        (
            json!({"command": "echo ok", "env": {"A,B": "v"}}),
            "shell_exec 'env' contains invalid variable name",
        ),
        (
            json!({"command": "echo ok", "env": {"A\0B": "v"}}),
            "shell_exec 'env' contains invalid variable name",
        ),
        (
            json!({"command": "echo ok", "env": {"FOO": "a\0b"}}),
            "shell_exec 'env.FOO' must not contain NUL bytes",
        ),
    ] {
        let err = shell_exec(&bad)
            .await
            .expect_err(&format!("expected shell_exec validation error for {bad}"))
            .to_string();
        assert!(
            err.contains(needle),
            "expected error containing {needle:?} for {bad}, got: {err}"
        );
    }
}

#[tokio::test]
async fn pty_start_io_and_manage_validate_params_fail_fast() {
    let mgr = PtyManager::new();

    for (bad, needle) in [
        (
            json!({"command": "   "}),
            "pty_start 'command' must be a non-empty string",
        ),
        (
            json!({"command": 42}),
            "pty_start 'command' must be a non-empty string",
        ),
        (
            json!({"cwd": 42}),
            "pty_start 'cwd' must be a non-empty string",
        ),
        (
            json!({"cwd": "/nonexistent-beta29-cwd-dir-99999"}),
            "invalid cwd",
        ),
        (
            json!({"cols": -5}),
            "pty_start 'cols' must be a non-negative integer",
        ),
        (
            json!({"rows": "40"}),
            "pty_start 'rows' must be a non-negative integer",
        ),
        (
            json!({"wait_ms": 1.5}),
            "pty_start 'wait_ms' must be a non-negative integer",
        ),
        (
            json!({"confirm_destructive": "yes"}),
            "pty_start 'confirm_destructive' must be a boolean",
        ),
    ] {
        let err = mgr
            .start(&bad)
            .await
            .expect_err(&format!("expected pty_start validation error for {bad}"))
            .to_string();
        assert!(
            err.contains(needle),
            "expected pty_start error containing {needle:?} for {bad}, got: {err}"
        );
    }

    for (bad, needle) in [
        (
            json!({"session_id": "   "}),
            "pty_io 'session_id' must be a non-empty string",
        ),
        (
            json!({"session_id": "s1", "input": 123}),
            "pty_io 'input' must be a string",
        ),
        (
            json!({"session_id": "s1", "send_enter": "true"}),
            "pty_io 'send_enter' must be a boolean",
        ),
        (
            json!({"session_id": "s1", "confirm_destructive": 1}),
            "pty_io 'confirm_destructive' must be a boolean",
        ),
        (
            json!({"session_id": "s1", "signal": 9}),
            "pty_io 'signal' must be a non-empty string",
        ),
        (
            json!({"session_id": "s1", "read_mode": "full"}),
            "pty_io 'read_mode' must be one of: new, all, tail",
        ),
        (
            json!({"session_id": "s1", "read_mode": 123}),
            "pty_io 'read_mode' must be one of: new, all, tail",
        ),
        (
            json!({"session_id": "s1", "wait_ms": -1}),
            "pty_io 'wait_ms' must be a non-negative integer",
        ),
        (
            json!({"session_id": "s1", "wait_idle_ms": "100"}),
            "pty_io 'wait_idle_ms' must be a non-negative integer",
        ),
        (
            json!({"session_id": "s1", "max_output_chars": -10}),
            "pty_io 'max_output_chars' must be a non-negative integer",
        ),
        (
            json!({"session_id": "s1", "cols": "120"}),
            "pty_io 'cols' must be a non-negative integer",
        ),
        (
            json!({"session_id": "s1", "rows": -5}),
            "pty_io 'rows' must be a non-negative integer",
        ),
        (
            json!({"session_id": "s1", "wait_for": 123}),
            "pty_io 'wait_for' must be a string",
        ),
        (
            json!({"session_id": "s1", "wait_for": "[unclosed"}),
            "invalid wait_for regex",
        ),
    ] {
        let err = mgr
            .io(&bad)
            .await
            .expect_err(&format!("expected pty_io validation error for {bad}"))
            .to_string();
        assert!(
            err.contains(needle),
            "expected pty_io error containing {needle:?} for {bad}, got: {err}"
        );
    }

    assert_eq!(
        super::validate::parse_pty_read_mode(&json!({"read_mode": " ALL "})).unwrap(),
        "all"
    );

    let tmp_file = std::env::temp_dir().join(format!("beta29_cwd_file_{}.tmp", std::process::id()));
    std::fs::write(&tmp_file, b"not a dir").expect("write temp file");
    let file_cwd_err = mgr
        .start(&json!({"cwd": tmp_file.to_string_lossy()}))
        .await
        .expect_err("regular file cwd must fail pty_start preflight")
        .to_string();
    let _ = std::fs::remove_file(&tmp_file);
    assert!(
        file_cwd_err.contains("invalid cwd"),
        "expected invalid cwd error for file path, got: {file_cwd_err}"
    );

    for (bad, needle) in [
        (
            json!({"action": 123}),
            "pty_manage 'action' must be a non-empty string",
        ),
        (
            json!({"action": ""}),
            "pty_manage 'action' must be a non-empty string",
        ),
        (
            json!({"action": "   "}),
            "pty_manage 'action' must be a non-empty string",
        ),
        (
            json!({"action": "list", "confirm_destructive": "true"}),
            "pty_manage 'confirm_destructive' must be a boolean",
        ),
        (
            json!({"action": "kill", "session_id": "   "}),
            "pty_manage 'session_id' must be a non-empty string",
        ),
        (
            json!({"action": "kill", "session_id": 123}),
            "pty_manage 'session_id' must be a non-empty string",
        ),
        (
            json!({"action": "kill", "pid": "1234"}),
            "pty_manage 'pid' must be a non-negative integer",
        ),
        (
            json!({"action": "kill", "pid": -1}),
            "pty_manage 'pid' must be a non-negative integer",
        ),
        (
            json!({"action": "kill", "pid": u64::from(u32::MAX) + 1}),
            "exceeds u32::MAX",
        ),
        (
            json!({"action": "processes", "filter": 123}),
            "pty_manage 'filter' must be a string",
        ),
        (
            json!({"action": "processes", "limit": -5}),
            "pty_manage 'limit' must be a non-negative integer",
        ),
    ] {
        let err = mgr
            .manage(&bad)
            .await
            .expect_err(&format!("expected pty_manage validation error for {bad}"))
            .to_string();
        assert!(
            err.contains(needle),
            "expected pty_manage error containing {needle:?} for {bad}, got: {err}"
        );
    }
}
