use super::PtySession;
use crate::guard;
use crate::shell::exec::{contains_sudo_word, fold_output, strip_ansi_str};
use crate::shell::pty_ring::{check_split_line_guard, pty_enter_bytes, update_pending_line};
use anyhow::Result;
use portable_pty::PtySize;
use serde_json::{json, Value};
use std::io::Write;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub(super) async fn dispatch_pty_signal(
    sess: &Arc<PtySession>,
    session_id: &str,
    signal: &str,
) -> Result<()> {
    guard::log_audit(
        "pty_signal",
        json!({"session_id": session_id, "signal": signal, "pid": sess.pid}),
    );
    match signal {
        "SIGINT" => {
            sess.pending_line
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let sess_w = sess.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut w = sess_w.writer.lock().unwrap_or_else(|e| e.into_inner());
                w.write_all(&[0x03])?;
                w.flush()?;
                Ok(())
            })
            .await??;
        }
        "EOF" => {
            sess.pending_line
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let sess_w = sess.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut w = sess_w.writer.lock().unwrap_or_else(|e| e.into_inner());
                w.write_all(&[0x04])?;
                w.flush()?;
                Ok(())
            })
            .await??;
        }
        "SIGTERM" => {
            let sess_sig = sess.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let mut ch = sess_sig.child.lock().unwrap_or_else(|e| e.into_inner());
                if !matches!(ch.try_wait(), Ok(None)) {
                    return;
                }
                if let Some(pid) = sess_sig.pid {
                    if pid <= 1 {
                        return;
                    }
                    #[cfg(unix)]
                    {
                        let _ = std::process::Command::new("/bin/kill")
                            .args(["-s", "TERM", "--", &pid.to_string()])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        let _ = std::process::Command::new("taskkill")
                            .args(["/T", "/PID", &pid.to_string()])
                            .creation_flags(CREATE_NO_WINDOW)
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                }
            })
            .await;
        }
        _ => {}
    }
    Ok(())
}

/// Enforce split-line and line-discipline guards before writing `input` and/or Enter to the PTY.
/// Normalizes `Some("")` to `None` so `input: ""` + `send_enter: true` cannot bypass pending-line
/// guard enforcement. Returns `Ok(Some(blocked_json))` if blocked, or `Ok(None)` if written.
pub(super) async fn write_pty_input_or_enter(
    sess: &Arc<PtySession>,
    session_id: &str,
    input: Option<String>,
    send_enter: bool,
    confirm: bool,
) -> Result<Option<Value>> {
    let input = input.filter(|s| !s.is_empty());

    if let Some(text) = input {
        let pending_snapshot = sess
            .pending_line
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(reason) = check_split_line_guard(&pending_snapshot, &text, confirm) {
            let (preview, _) = fold_output(&format!("{pending_snapshot}{text}"), 1024);
            guard::log_audit(
                "pty_io_blocked",
                json!({
                    "session_id": session_id,
                    "input": preview,
                    "reason": reason,
                    "split_line": true
                }),
            );
            return Ok(Some(json!({
                "blocked": true,
                "reason": reason,
                "session_id": session_id
            })));
        }
        let is_sudo = contains_sudo_word(&text);
        if confirm || is_sudo {
            guard::log_audit(
                "pty_io",
                json!({
                    "session_id": session_id,
                    "input_len": text.len(),
                    "confirm_destructive": confirm,
                    "sudo": is_sudo
                }),
            );
        }
        {
            let mut pending = sess.pending_line.lock().unwrap_or_else(|e| e.into_inner());
            update_pending_line(&mut pending, &text, send_enter);
        }
        let sess_w = sess.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut w = sess_w.writer.lock().unwrap_or_else(|e| e.into_inner());
            w.write_all(text.as_bytes())?;
            if send_enter {
                w.write_all(pty_enter_bytes())?;
            }
            w.flush()?;
            Ok(())
        })
        .await??;
    } else if send_enter {
        let pending_snapshot = sess
            .pending_line
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !pending_snapshot.is_empty() {
            if let Some(reason) = check_split_line_guard(&pending_snapshot, "", confirm) {
                let (preview, _) = fold_output(&pending_snapshot, 1024);
                guard::log_audit(
                    "pty_io_blocked",
                    json!({
                        "session_id": session_id,
                        "input": preview,
                        "reason": reason,
                        "split_line": true
                    }),
                );
                return Ok(Some(json!({
                    "blocked": true,
                    "reason": reason,
                    "session_id": session_id
                })));
            }
        }
        sess.pending_line
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let sess_w = sess.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut w = sess_w.writer.lock().unwrap_or_else(|e| e.into_inner());
            w.write_all(pty_enter_bytes())?;
            w.flush()?;
            Ok(())
        })
        .await??;
    }

    Ok(None)
}

pub(super) fn resize_pty(sess: &Arc<PtySession>, cols: u64, rows: u64) {
    let _ = sess
        .master
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .resize(PtySize {
            rows: rows.clamp(2, 200) as u16,
            cols: cols.clamp(10, 500) as u16,
            pixel_width: 0,
            pixel_height: 0,
        });
}

pub(super) struct PtyOutputWaitState {
    pub(super) matched_wait_for: Option<bool>,
    pub(super) idle_reached: Option<bool>,
}

pub(super) async fn wait_for_pty_output(
    sess: &Arc<PtySession>,
    wait_for_re: Option<&regex::Regex>,
    wait_idle_ms: Option<u64>,
    wait_ms_explicit: Option<u64>,
    wait_ms: u64,
) -> PtyOutputWaitState {
    let mut matched_pattern = false;
    let mut idle_reached = false;
    if let Some(re) = wait_for_re {
        let max_wait = wait_ms_explicit.unwrap_or(5_000).clamp(50, 30_000);
        let deadline = Instant::now() + Duration::from_millis(max_wait);
        loop {
            let current_clean = {
                let ring = sess.ring.lock().unwrap_or_else(|e| e.into_inner());
                strip_ansi_str(&String::from_utf8_lossy(ring.peek_unread()))
            };
            if re.is_match(&current_clean) {
                matched_pattern = true;
                break;
            }
            let still_alive = sess
                .child
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .try_wait()
                .map(|status| status.is_none())
                .unwrap_or(false);
            if !still_alive || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    } else if let Some(idle_ms) = wait_idle_ms {
        let start = Instant::now();
        let max_wait = wait_ms_explicit.unwrap_or(5_000).clamp(idle_ms, 30_000);
        let deadline = start + Duration::from_millis(max_wait);
        let idle_dur = Duration::from_millis(idle_ms);
        loop {
            let last_at = {
                let ring = sess.ring.lock().unwrap_or_else(|e| e.into_inner());
                ring.last_output_at()
            };
            let now = Instant::now();
            let quiet_for = match last_at {
                Some(t) if t >= start => now.saturating_duration_since(t),
                _ => now.saturating_duration_since(start),
            };
            if quiet_for >= idle_dur {
                idle_reached = true;
                break;
            }
            let still_alive = sess
                .child
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .try_wait()
                .map(|status| status.is_none())
                .unwrap_or(false);
            if !still_alive || now >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    } else if wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }
    PtyOutputWaitState {
        matched_wait_for: wait_for_re.map(|_| matched_pattern),
        idle_reached: if wait_for_re.is_some() {
            None
        } else {
            wait_idle_ms.map(|_| idle_reached)
        },
    }
}

pub(super) fn read_and_format_pty_output(
    sess: &Arc<PtySession>,
    session_id: &str,
    read_mode: &str,
    max_chars: usize,
    wait_state: PtyOutputWaitState,
) -> Value {
    let alive = sess
        .child
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .try_wait()
        .map(|status| status.is_none())
        .unwrap_or(false);

    let (slice, total_bytes) = {
        let mut ring = sess.ring.lock().unwrap_or_else(|e| e.into_inner());
        let total = ring.total_written();
        let bytes = match read_mode {
            "all" => ring.read_all(),
            "tail" => ring.read_tail(max_chars),
            _ => ring.read_new(),
        };
        (bytes, total)
    };

    let clean = strip_ansi_str(&String::from_utf8_lossy(&slice));
    let (output, truncated) = fold_output(&clean, max_chars);

    let mut resp = json!({
        "session_id": session_id,
        "pid": sess.pid,
        "alive": alive,
        "output": output,
        "total_bytes": total_bytes,
        "truncated": truncated
    });
    if let Some(matched_pattern) = wait_state.matched_wait_for {
        resp["matched_wait_for"] = json!(matched_pattern);
    }
    if let Some(idle_reached) = wait_state.idle_reached {
        resp["idle_reached"] = json!(idle_reached);
    }
    resp
}

#[cfg(test)]
#[path = "pty_io_ops_tests.rs"]
mod tests;
