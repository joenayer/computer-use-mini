#[path = "pty_io_ops.rs"]
mod io_ops;

#[cfg(windows)]
use super::exec::resolve_windows_shell;
use super::exec::{contains_sudo_word, fold_output, kill_process_group};
use super::pty_ring::{format_unknown_pty_session_err, PtyRing, MAX_PTY_BUFFER};
use super::SENSITIVE_ENV_VARS;
use crate::guard;
use anyhow::{anyhow, Result};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(super) const MAX_PTY_SESSIONS: usize = 32;

pub(super) struct PtySession {
    pub(super) id: String,
    pub(super) command: String,
    pub(super) pid: Option<u32>,
    pub(super) started_at: Instant,
    pub(super) writer: Arc<Mutex<Box<dyn Write + Send>>>,
    pub(super) master: Mutex<Box<dyn MasterPty + Send>>,
    pub(super) child: Mutex<Box<dyn Child + Send + Sync>>,
    pub(super) ring: Arc<Mutex<PtyRing>>,
    pub(super) pending_line: Mutex<String>,
    /// Atomic slot reservation acquired before spawning; released on exit, kill, or Drop.
    slot_permit: Mutex<Option<OwnedSemaphorePermit>>,
}

impl PtySession {
    fn is_alive(&self) -> bool {
        matches!(
            self.child
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .try_wait(),
            Ok(None)
        )
    }

    pub(super) fn release_slot(&self) {
        self.slot_permit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

pub(super) fn terminate_and_reap_session(sess: Arc<PtySession>) {
    let mut ch = sess.child.lock().unwrap_or_else(|e| e.into_inner());
    let still_running = matches!(ch.try_wait(), Ok(None));
    if still_running {
        if let Some(pid) = sess.pid {
            kill_process_group(pid);
        }
        let _ = ch.kill();
        let _ = ch.wait();
    }
    drop(ch);
    sess.release_slot();
}

fn prune_exited_sessions_locked(map: &mut HashMap<String, Arc<PtySession>>) {
    map.retain(|_, session| {
        if session.is_alive() {
            true
        } else {
            session.release_slot();
            false
        }
    });
}

fn prune_exited_sessions_now(sessions: &Mutex<HashMap<String, Arc<PtySession>>>) {
    let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
    prune_exited_sessions_locked(&mut map);
}

pub(super) fn prune_exited_sessions(sessions: &Mutex<HashMap<String, Arc<PtySession>>>) {
    let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() < MAX_PTY_SESSIONS {
        return;
    }
    prune_exited_sessions_locked(&mut map);
}

pub(super) fn unknown_pty_session_err(
    session_id: &str,
    sessions: &HashMap<String, Arc<PtySession>>,
) -> anyhow::Error {
    let mut active_ids: Vec<String> = sessions.keys().cloned().collect();
    active_ids.sort();
    anyhow!(
        "{}",
        format_unknown_pty_session_err(session_id, &active_ids)
    )
}

#[derive(Clone)]
pub struct PtyManager {
    pub(super) sessions: Arc<Mutex<HashMap<String, Arc<PtySession>>>>,
    session_slots: Arc<Semaphore>,
}

impl Default for PtyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            session_slots: Arc::new(Semaphore::new(MAX_PTY_SESSIONS)),
        }
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|session| session.is_alive())
            .count()
    }

    pub fn list_sessions(&self) -> Vec<Value> {
        prune_exited_sessions(&self.sessions);
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .values()
            .map(|s| {
                json!({
                    "session_id": s.id,
                    "pid": s.pid,
                    "command": s.command,
                    "alive": s.is_alive(),
                    "uptime_secs": s.started_at.elapsed().as_secs(),
                    "buffer_bytes": s.ring.lock().unwrap_or_else(|e| e.into_inner()).len()
                })
            })
            .collect()
    }

    pub(super) async fn kill_session_detailed(&self, sid: &str) -> Result<Option<u32>> {
        let removed = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            match map.remove(sid) {
                Some(sess) => Ok(sess),
                None => Err(unknown_pty_session_err(sid, &map)),
            }
        }?;
        let pid = removed.pid;
        let reap_sess = removed.clone();
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || terminate_and_reap_session(reap_sess)),
        )
        .await;
        // Note: `terminate_and_reap_session` releases the semaphore slot once reaping completes
        // (or on Drop if the blocking task finishes later), preventing >MAX_PTY_SESSIONS live procs.
        guard::log_audit("pty_kill", json!({"session_id": sid, "pid": pid}));
        Ok(pid)
    }

    pub async fn kill_session(&self, sid: &str) -> bool {
        self.kill_session_detailed(sid).await.is_ok()
    }

    pub fn shutdown_all(&self) {
        let drained: Vec<Arc<PtySession>> = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(_, sess)| sess).collect()
        };
        if drained.is_empty() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                for sess in drained {
                    terminate_and_reap_session(sess.clone());
                    sess.release_slot();
                }
                let _ = tx.send(());
            });
        } else {
            std::thread::spawn(move || {
                for sess in drained {
                    terminate_and_reap_session(sess.clone());
                    sess.release_slot();
                }
                let _ = tx.send(());
            });
        }
        let _ = rx.recv_timeout(Duration::from_secs(3));
    }

    pub async fn start(&self, args: &Value) -> Result<Value> {
        #[cfg(unix)]
        let default_shell = "/bin/bash";
        #[cfg(windows)]
        let default_shell = resolve_windows_shell();

        let command = super::validate::parse_optional_nonempty_str(args, "pty_start", "command")?
            .unwrap_or(default_shell)
            .to_string();
        let cwd = super::validate::parse_optional_nonempty_str(args, "pty_start", "cwd")?
            .map(|s| s.to_string());
        let cols = super::validate::parse_optional_u64(args, "pty_start", "cols")?
            .unwrap_or(120)
            .clamp(10, 500) as u16;
        let rows = super::validate::parse_optional_u64(args, "pty_start", "rows")?
            .unwrap_or(40)
            .clamp(2, 200) as u16;
        let wait_ms = super::validate::parse_optional_u64(args, "pty_start", "wait_ms")?
            .unwrap_or(400)
            .min(10_000);
        let confirm =
            super::validate::parse_optional_bool(args, "pty_start", "confirm_destructive")?;

        if let Some(reason) = guard::check_command_guard(&command, confirm) {
            guard::log_audit(
                "pty_start_blocked",
                json!({
                    "command": command,
                    "reason": reason,
                    "cwd": cwd
                }),
            );
            return Ok(json!({"blocked": true, "reason": reason}));
        }

        let resolved_cwd = match cwd.as_deref() {
            Some(dir) => Some(super::exec::validate_cwd(dir)?),
            None => None,
        };

        if confirm || contains_sudo_word(&command) {
            guard::log_audit(
                "pty_start",
                json!({
                    "command": command,
                    "confirm_destructive": confirm,
                    "sudo": contains_sudo_word(&command),
                    "cwd": cwd
                }),
            );
        }

        // Atomically reserve a session slot BEFORE spawning to eliminate the TOCTOU race.
        // If all permits are currently held, prune naturally exited sessions once and retry.
        let slot_permit = match self.session_slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                prune_exited_sessions_now(&self.sessions);
                self.session_slots.clone().try_acquire_owned().map_err(|_| {
                    anyhow!(
                        "maximum active PTY sessions ({MAX_PTY_SESSIONS}) reached; terminate an existing session via pty_manage(action='kill')"
                    )
                })?
            }
        };

        let sessions = self.sessions.clone();
        let cmd_clone = command.clone();

        let (id, pid) = tokio::task::spawn_blocking(move || -> Result<(String, Option<u32>)> {
            let pty_system = native_pty_system();
            let pair = pty_system.openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })?;

            #[cfg(unix)]
            let mut cb = {
                let mut b = CommandBuilder::new("/bin/bash");
                b.args(["-lc", &cmd_clone]);
                b
            };
            #[cfg(windows)]
            let mut cb = {
                let shell_exe = resolve_windows_shell();
                let mut b = CommandBuilder::new(shell_exe);
                if cmd_clone.eq_ignore_ascii_case("powershell.exe")
                    || cmd_clone.eq_ignore_ascii_case("powershell")
                    || cmd_clone.eq_ignore_ascii_case("pwsh.exe")
                    || cmd_clone.eq_ignore_ascii_case("pwsh")
                {
                    b.args(["-NoLogo", "-NoProfile"]);
                } else {
                    b.args(["-NoLogo", "-NoProfile", "-Command", &cmd_clone]);
                }
                b
            };
            if let Some(dir) = &resolved_cwd {
                cb.cwd(dir);
            }
            cb.env("TERM", "xterm-256color");
            for &var in SENSITIVE_ENV_VARS {
                cb.env_remove(var);
            }

            let child = pair.slave.spawn_command(cb)?;
            let pid = child.process_id();
            let mut reader = pair.master.try_clone_reader()?;
            let writer = Arc::new(Mutex::new(pair.master.take_writer()?));
            // The terminal reader must not keep the input pipe alive after session teardown.
            #[cfg(windows)]
            let initial_writer = Arc::downgrade(&writer);

            let ring = Arc::new(Mutex::new(PtyRing::new(MAX_PTY_BUFFER)));
            let ring_bg = ring.clone();
            std::thread::spawn(move || {
                let mut tmp = [0u8; 4096];
                #[cfg(windows)]
                let mut initial_bytes = 0;
                loop {
                    match reader.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            // ConPTY with inherited cursor waits for the terminal to report a
                            // position. Only answer the initial query, even if split over reads.
                            #[cfg(windows)]
                            {
                                const QUERY: &[u8] = b"\x1b[6n";
                                if initial_bytes < QUERY.len() {
                                    let take = n.min(QUERY.len() - initial_bytes);
                                    if tmp[..take] == QUERY[initial_bytes..initial_bytes + take] {
                                        initial_bytes += take;
                                        if initial_bytes == QUERY.len() {
                                            if let Some(input) = initial_writer.upgrade() {
                                                let mut input =
                                                    input.lock().unwrap_or_else(|e| e.into_inner());
                                                let _ = input.write_all(b"\x1b[1;1R");
                                                let _ = input.flush();
                                            }
                                        }
                                    } else {
                                        initial_bytes = QUERY.len();
                                    }
                                }
                            }
                            let mut r = ring_bg.lock().unwrap_or_else(|e| e.into_inner());
                            r.push(&tmp[..n]);
                        }
                    }
                }
            });

            let id = format!("pty-{}", &uuid::Uuid::new_v4().to_string()[..8]);
            let sess = Arc::new(PtySession {
                id: id.clone(),
                command: cmd_clone,
                pid,
                started_at: Instant::now(),
                writer,
                master: Mutex::new(pair.master),
                child: Mutex::new(child),
                ring,
                pending_line: Mutex::new(String::new()),
                slot_permit: Mutex::new(Some(slot_permit)),
            });

            {
                let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                map.insert(id.clone(), sess);
            }
            Ok((id, pid))
        })
        .await??;

        if wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        }

        let io_res = self
            .io(&json!({
                "session_id": id,
                "wait_ms": 0,
                "read_mode": "new"
            }))
            .await?;

        Ok(json!({
            "session_id": id,
            "pid": pid,
            "command": command,
            "alive": io_res["alive"],
            "output": io_res["output"]
        }))
    }

    pub async fn io(&self, args: &Value) -> Result<Value> {
        let session_id =
            super::validate::parse_required_nonempty_str(args, "pty_io", "session_id")?.trim();
        let input =
            super::validate::parse_optional_str(args, "pty_io", "input")?.map(|s| s.to_string());
        let send_enter = super::validate::parse_optional_bool(args, "pty_io", "send_enter")?;
        let confirm = super::validate::parse_optional_bool(args, "pty_io", "confirm_destructive")?;
        let signal = super::validate::parse_optional_nonempty_str(args, "pty_io", "signal")?
            .map(|s| s.trim().to_ascii_uppercase());
        let read_mode = super::validate::parse_pty_read_mode(args)?;
        let wait_ms_explicit = super::validate::parse_optional_u64(args, "pty_io", "wait_ms")?;
        let wait_idle_ms = super::validate::parse_optional_u64(args, "pty_io", "wait_idle_ms")?
            .map(|v| v.clamp(50, 15_000));
        let wait_ms = wait_ms_explicit
            .unwrap_or(if input.is_some() || signal.is_some() {
                400
            } else {
                0
            })
            .min(30_000);
        let max_chars = super::validate::parse_optional_u64(args, "pty_io", "max_output_chars")?
            .unwrap_or(16_000)
            .min(MAX_PTY_BUFFER as u64) as usize;
        let resize_cols = super::validate::parse_optional_u64(args, "pty_io", "cols")?;
        let resize_rows = super::validate::parse_optional_u64(args, "pty_io", "rows")?;
        let wait_for_re = match super::validate::parse_optional_str(args, "pty_io", "wait_for")? {
            Some(pat) if !pat.is_empty() => Some(
                regex::RegexBuilder::new(pat)
                    .size_limit(2 * 1024 * 1024)
                    .build()
                    .map_err(|e| anyhow!("invalid wait_for regex: {e}"))?,
            ),
            _ => None,
        };

        if let Some(ref sig) = signal {
            if !matches!(sig.as_str(), "SIGINT" | "SIGTERM" | "EOF") {
                return Err(anyhow!(
                    "unsupported signal '{sig}'; use SIGINT, SIGTERM, or EOF"
                ));
            }
        }

        if let Some(ref text) = input {
            if !text.is_empty() {
                if let Some(reason) = guard::check_command_guard(text, confirm) {
                    let (preview, _) = fold_output(text, 1024);
                    guard::log_audit(
                        "pty_io_blocked",
                        json!({
                            "session_id": session_id,
                            "input": preview,
                            "reason": reason
                        }),
                    );
                    return Ok(json!({
                        "blocked": true,
                        "reason": reason,
                        "session_id": session_id
                    }));
                }
            }
        }

        let sess = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            match map.get(session_id).cloned() {
                Some(s) => s,
                None => return Err(unknown_pty_session_err(session_id, &map)),
            }
        };

        if let Some(ref sig) = signal {
            io_ops::dispatch_pty_signal(&sess, session_id, sig).await?;
        }

        if let Some(blocked) =
            io_ops::write_pty_input_or_enter(&sess, session_id, input, send_enter, confirm).await?
        {
            return Ok(blocked);
        }

        if let (Some(cols), Some(rows)) = (resize_cols, resize_rows) {
            io_ops::resize_pty(&sess, cols, rows);
        }

        let wait_state = io_ops::wait_for_pty_output(
            &sess,
            wait_for_re.as_ref(),
            wait_idle_ms,
            wait_ms_explicit,
            wait_ms,
        )
        .await;

        Ok(io_ops::read_and_format_pty_output(
            &sess, session_id, read_mode, max_chars, wait_state,
        ))
    }
}
