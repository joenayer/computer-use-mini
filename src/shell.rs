use crate::guard;
use anyhow::{anyhow, Result};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::process::Command;

const MAX_PTY_BUFFER: usize = 512 * 1024;

pub fn strip_ansi_str(s: &str) -> String {
    let bytes = strip_ansi_escapes::strip(s.as_bytes());
    String::from_utf8_lossy(&bytes).to_string()
}

pub fn fold_output(s: &str, max_chars: usize) -> (String, bool) {
    if s.len() <= max_chars {
        return (s.to_string(), false);
    }
    let head = max_chars * 2 / 3;
    let tail = max_chars - head;
    let mut h_end = head;
    while h_end > 0 && !s.is_char_boundary(h_end) {
        h_end -= 1;
    }
    let mut t_start = s.len().saturating_sub(tail);
    while t_start < s.len() && !s.is_char_boundary(t_start) {
        t_start += 1;
    }
    let omitted = t_start.saturating_sub(h_end);
    (
        format!(
            "{}\n\n... [{} bytes omitted] ...\n\n{}",
            &s[..h_end],
            omitted,
            &s[t_start..]
        ),
        true,
    )
}

pub async fn shell_exec(args: &Value) -> Result<Value> {
    let command = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'command'"))?;
    let use_sudo = args.get("sudo").and_then(|v| v.as_bool()).unwrap_or(false);
    let confirm = args
        .get("confirm_destructive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let cwd = args.get("cwd").and_then(|v| v.as_str());
    let timeout_ms = args
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(30_000)
        .clamp(100, 600_000);
    let max_chars = args
        .get("max_output_chars")
        .and_then(|v| v.as_u64())
        .unwrap_or(24_000) as usize;

    if let Some(reason) = guard::check_command_guard(command, confirm) {
        return Ok(json!({
            "blocked": true,
            "reason": reason,
            "command": command
        }));
    }

    if use_sudo || confirm {
        guard::log_audit(
            "shell_exec",
            json!({"command": command, "sudo": use_sudo, "confirm_destructive": confirm, "cwd": cwd}),
        );
    }

    let start = Instant::now();
    let mut cmd = if use_sudo {
        let mut c = Command::new("sudo");
        c.arg("-n").arg("/bin/bash").arg("-lc").arg(command);
        c
    } else {
        let mut c = Command::new("/bin/bash");
        c.arg("-lc").arg(command);
        c
    };

    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if let Some(env_map) = args.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_map {
            if let Some(val) = v.as_str() {
                cmd.env(k, val);
            }
        }
    }
    if std::env::var("DISPLAY").is_err() {
        cmd.env("DISPLAY", ":0");
    }

    let output = tokio::time::timeout(Duration::from_millis(timeout_ms), cmd.output()).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match output {
        Ok(Ok(out)) => {
            let stdout_clean = strip_ansi_str(&String::from_utf8_lossy(&out.stdout));
            let stderr_clean = strip_ansi_str(&String::from_utf8_lossy(&out.stderr));
            let (stdout, out_trunc) = fold_output(&stdout_clean, max_chars);
            let (stderr, err_trunc) = fold_output(&stderr_clean, max_chars / 2);
            Ok(json!({
                "exit_code": out.status.code().unwrap_or(-1),
                "duration_ms": duration_ms,
                "stdout": stdout,
                "stderr": stderr,
                "truncated": out_trunc || err_trunc
            }))
        }
        Ok(Err(e)) => Err(anyhow!("failed to execute command: {e}")),
        Err(_) => Ok(json!({
            "timed_out": true,
            "timeout_ms": timeout_ms,
            "duration_ms": duration_ms,
            "hint": "Command exceeded timeout_ms. For long-running or interactive processes, use pty_start."
        })),
    }
}

struct PtySession {
    id: String,
    command: String,
    pid: Option<u32>,
    started_at: Instant,
    writer: Mutex<Box<dyn Write + Send>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    child: Mutex<Box<dyn Child + Send + Sync>>,
    buffer: Arc<Mutex<Vec<u8>>>,
    read_cursor: Mutex<usize>,
}

#[derive(Clone, Default)]
pub struct PtyManager {
    sessions: Arc<Mutex<HashMap<String, Arc<PtySession>>>>,
}

impl PtyManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    pub fn shutdown_all(&self) {
        let mut map = self.sessions.lock().unwrap();
        for (_, sess) in map.drain() {
            if let Ok(mut ch) = sess.child.lock() {
                let _ = ch.kill();
            }
        }
    }

    pub async fn start(&self, args: &Value) -> Result<Value> {
        let command = args
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("/bin/bash")
            .to_string();
        let cwd = args.get("cwd").and_then(|v| v.as_str()).map(|s| s.to_string());
        let cols = args.get("cols").and_then(|v| v.as_u64()).unwrap_or(120) as u16;
        let rows = args.get("rows").and_then(|v| v.as_u64()).unwrap_or(40) as u16;
        let wait_ms = args.get("wait_ms").and_then(|v| v.as_u64()).unwrap_or(400).min(10_000);
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if let Some(reason) = guard::check_command_guard(&command, confirm) {
            return Ok(json!({"blocked": true, "reason": reason}));
        }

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

            let mut cb = CommandBuilder::new("/bin/bash");
            cb.args(["-lc", &cmd_clone]);
            if let Some(dir) = &cwd {
                cb.cwd(dir);
            }
            cb.env("TERM", "xterm-256color");

            let child = pair.slave.spawn_command(cb)?;
            let pid = child.process_id();
            let mut reader = pair.master.try_clone_reader()?;
            let writer = pair.master.take_writer()?;

            let buffer = Arc::new(Mutex::new(Vec::<u8>::with_capacity(8192)));
            let buf_bg = buffer.clone();
            std::thread::spawn(move || {
                let mut tmp = [0u8; 4096];
                loop {
                    match reader.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Ok(mut b) = buf_bg.lock() {
                                b.extend_from_slice(&tmp[..n]);
                                if b.len() > MAX_PTY_BUFFER {
                                    let excess = b.len() - MAX_PTY_BUFFER;
                                    b.drain(0..excess);
                                }
                            }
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
                writer: Mutex::new(writer),
                master: Mutex::new(pair.master),
                child: Mutex::new(child),
                buffer,
                read_cursor: Mutex::new(0),
            });

            sessions.lock().unwrap().insert(id.clone(), sess);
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
        let session_id = args
            .get("session_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'session_id'"))?;
        let input = args.get("input").and_then(|v| v.as_str()).map(|s| s.to_string());
        let send_enter = args
            .get("send_enter")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let read_mode = args
            .get("read_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("new");
        let wait_ms = args
            .get("wait_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(if input.is_some() { 400 } else { 0 })
            .min(15_000);
        let max_chars = args
            .get("max_output_chars")
            .and_then(|v| v.as_u64())
            .unwrap_or(16_000) as usize;

        let sess = self
            .sessions
            .lock()
            .unwrap()
            .get(session_id)
            .cloned()
            .ok_or_else(|| anyhow!("unknown PTY session '{session_id}'"))?;

        if let Some(text) = input {
            let sess_w = sess.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut w = sess_w.writer.lock().unwrap();
                w.write_all(text.as_bytes())?;
                if send_enter {
                    w.write_all(b"\n")?;
                }
                w.flush()?;
                Ok(())
            })
            .await??;
        }

        if let (Some(cols), Some(rows)) = (
            args.get("cols").and_then(|v| v.as_u64()),
            args.get("rows").and_then(|v| v.as_u64()),
        ) {
            let _ = sess.master.lock().unwrap().resize(PtySize {
                rows: rows as u16,
                cols: cols as u16,
                pixel_width: 0,
                pixel_height: 0,
            });
        }

        let wait_for_re = match args.get("wait_for").and_then(|v| v.as_str()) {
            Some(pat) if !pat.is_empty() => Some(
                regex::RegexBuilder::new(pat)
                    .size_limit(2 * 1024 * 1024)
                    .build()
                    .map_err(|e| anyhow!("invalid wait_for regex: {e}"))?,
            ),
            _ => None,
        };

        let mut matched_pattern = false;
        if let Some(ref re) = wait_for_re {
            let max_wait = wait_ms.clamp(2000, 15_000);
            let deadline = Instant::now() + Duration::from_millis(max_wait);
            loop {
                let current_clean = {
                    let buf = sess.buffer.lock().unwrap();
                    let cursor = (*sess.read_cursor.lock().unwrap()).min(buf.len());
                    strip_ansi_str(&String::from_utf8_lossy(&buf[cursor..]))
                };
                if re.is_match(&current_clean) {
                    matched_pattern = true;
                    break;
                }
                let still_alive = sess
                    .child
                    .lock()
                    .unwrap()
                    .try_wait()
                    .map(|status| status.is_none())
                    .unwrap_or(false);
                if !still_alive || Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        } else if wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        }

        let alive = sess
            .child
            .lock()
            .unwrap()
            .try_wait()
            .map(|status| status.is_none())
            .unwrap_or(false);

        let (slice, total_bytes) = {
            let buf = sess.buffer.lock().unwrap();
            let total = buf.len();
            let mut cursor = sess.read_cursor.lock().unwrap();
            if *cursor > total {
                *cursor = total;
            }
            let bytes = match read_mode {
                "all" => buf.clone(),
                "tail" => {
                    let start = total.saturating_sub(max_chars);
                    buf[start..].to_vec()
                }
                _ => {
                    let out = buf[*cursor..].to_vec();
                    *cursor = total;
                    out
                }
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
        if wait_for_re.is_some() {
            resp["matched_wait_for"] = json!(matched_pattern);
        }
        Ok(resp)
    }

    pub async fn manage(&self, args: &Value) -> Result<Value> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("list");
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        match action {
            "list" => {
                let sessions = self.sessions.lock().unwrap();
                let list: Vec<Value> = sessions
                    .values()
                    .map(|s| {
                        let alive = s
                            .child
                            .lock()
                            .unwrap()
                            .try_wait()
                            .map(|st| st.is_none())
                            .unwrap_or(false);
                        json!({
                            "session_id": s.id,
                            "pid": s.pid,
                            "command": s.command,
                            "alive": alive,
                            "uptime_secs": s.started_at.elapsed().as_secs(),
                            "buffer_bytes": s.buffer.lock().unwrap().len()
                        })
                    })
                    .collect();
                Ok(json!({"sessions": list}))
            }
            "kill" => {
                if let Some(sid) = args.get("session_id").and_then(|v| v.as_str()) {
                    let removed = self.sessions.lock().unwrap().remove(sid);
                    if let Some(sess) = removed {
                        let _ = sess.child.lock().unwrap().kill();
                        guard::log_audit("pty_kill", json!({"session_id": sid, "pid": sess.pid}));
                        return Ok(json!({"killed": true, "session_id": sid, "pid": sess.pid}));
                    }
                    return Err(anyhow!("unknown PTY session '{sid}'"));
                }
                if let Some(pid_u32) = args.get("pid").and_then(|v| v.as_u64()).map(|p| p as u32) {
                    return tokio::task::spawn_blocking(move || -> Result<Value> {
                        let mut sys = System::new();
                        let pid = Pid::from_u32(pid_u32);
                        sys.refresh_processes_specifics(
                            ProcessesToUpdate::Some(&[pid]),
                            true,
                            ProcessRefreshKind::nothing(),
                        );
                        if let Some(proc) = sys.process(pid) {
                            let name = proc.name().to_string_lossy().to_lowercase();
                            if !confirm
                                && guard::PROTECTED_SERVICES
                                    .iter()
                                    .any(|s| name.contains(s))
                            {
                                return Ok(json!({
                                    "blocked": true,
                                    "reason": format!("Process {pid_u32} ('{name}') matches protected infrastructure. Pass confirm_destructive=true to kill.")
                                }));
                            }
                            let ok = proc.kill();
                            guard::log_audit("pid_kill", json!({"pid": pid_u32, "name": name}));
                            return Ok(json!({"killed": ok, "pid": pid_u32, "name": name}));
                        }
                        Err(anyhow!("process {pid_u32} not found"))
                    })
                    .await?;
                }
                Err(anyhow!("provide 'session_id' or 'pid' for action='kill'"))
            }
            "processes" => {
                let filter = args.get("filter").and_then(|v| v.as_str()).map(|s| s.to_lowercase());
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(30) as usize;
                tokio::task::spawn_blocking(move || -> Result<Value> {
                    let mut sys = System::new();
                    sys.refresh_processes_specifics(
                        ProcessesToUpdate::All,
                        true,
                        ProcessRefreshKind::nothing().with_memory().with_cpu(),
                    );
                    let mut procs: Vec<(f32, u64, u32, String)> = sys
                        .processes()
                        .values()
                        .filter(|p| {
                            if let Some(f) = &filter {
                                p.name().to_string_lossy().to_lowercase().contains(f)
                            } else {
                                true
                            }
                        })
                        .map(|p| {
                            (
                                p.cpu_usage(),
                                p.memory(),
                                p.pid().as_u32(),
                                p.name().to_string_lossy().to_string(),
                            )
                        })
                        .collect();
                    procs.sort_by_key(|a| std::cmp::Reverse(a.1));
                    let out: Vec<Value> = procs
                        .into_iter()
                        .take(limit)
                        .map(|(cpu, mem, pid, name)| {
                            json!({
                                "pid": pid,
                                "name": name,
                                "cpu_pct": format!("{:.1}", cpu),
                                "mem_mb": format!("{:.1}", mem as f64 / 1_048_576.0)
                            })
                        })
                        .collect();
                    Ok(json!({"processes": out}))
                })
                .await?
            }
            other => Err(anyhow!(
                "unknown action '{other}'; use list, kill, or processes"
            )),
        }
    }
}
