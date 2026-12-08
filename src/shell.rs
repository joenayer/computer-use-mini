use crate::guard;
use anyhow::{anyhow, Result};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const MAX_PTY_BUFFER: usize = 512 * 1024;
const MAX_STREAM_CAPTURE: u64 = 2 * 1024 * 1024;
const MAX_PTY_SESSIONS: usize = 32;
const MAX_PENDING_LINE_BYTES: usize = 4096;

const SENSITIVE_ENV_VARS: &[&str] = &[
    "MINI_MCP_SECRET_PATH",
    "OAUTH_UPSTREAM",
    "MINI_MCP_EXT_TOKEN",
];

#[cfg_attr(not(windows), allow(dead_code))]
const PS_UTF8_PREFIX: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ";

#[cfg_attr(not(windows), allow(dead_code))]
fn wrap_powershell_utf8_command(shell_exe: &str, command: &str) -> String {
    if shell_exe.eq_ignore_ascii_case("powershell.exe")
        || shell_exe.eq_ignore_ascii_case("powershell")
    {
        format!("{PS_UTF8_PREFIX}{command}")
    } else {
        command.to_string()
    }
}

#[cfg(windows)]
fn resolve_windows_shell() -> &'static str {
    static WIN_SHELL: OnceLock<&'static str> = OnceLock::new();
    WIN_SHELL.get_or_init(|| {
        let on_path = std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| dir.join("pwsh.exe").is_file())
        });
        if on_path {
            "pwsh.exe"
        } else {
            "powershell.exe"
        }
    })
}

fn pty_enter_bytes() -> &'static [u8] {
    #[cfg(windows)]
    {
        b"\r"
    }
    #[cfg(not(windows))]
    {
        b"\n"
    }
}

pub fn strip_ansi_str(s: &str) -> String {
    let bytes = strip_ansi_escapes::strip(s.as_bytes());
    String::from_utf8_lossy(&bytes).to_string()
}

pub fn fold_output(s: &str, max_chars: usize) -> (String, bool) {
    if s.len() <= max_chars {
        return (s.to_string(), false);
    }
    let head = max_chars.saturating_mul(2) / 3;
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

fn contains_sudo_word(s: &str) -> bool {
    static SUDO_RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = SUDO_RE.get_or_init(|| regex::Regex::new(r"(?i)\bsudo\b").unwrap());
    re.is_match(s)
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(unix)]
fn kill_process_group_args(pid: u32) -> [String; 4] {
    // `--` is mandatory for procps-ng 4.x `/bin/kill`: without it, `-<pid>` is
    // parsed as an option/PID `-1`, which would SIGKILL every process of the UID.
    [
        "-s".to_string(),
        "KILL".to_string(),
        "--".to_string(),
        format!("-{pid}"),
    ]
}

fn kill_process_group(pid: u32) {
    if pid <= 1 || pid == std::process::id() {
        return;
    }
    #[cfg(unix)]
    {
        let args = kill_process_group_args(pid);
        let _ = std::process::Command::new("/bin/kill")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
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
    let max_chars = (args
        .get("max_output_chars")
        .and_then(|v| v.as_u64())
        .unwrap_or(24_000) as usize)
        .min(MAX_STREAM_CAPTURE as usize);

    if let Some(reason) = guard::check_command_guard(command, confirm) {
        guard::log_audit(
            "shell_exec_blocked",
            json!({
                "command": command,
                "reason": reason,
                "cwd": cwd
            }),
        );
        return Ok(json!({
            "blocked": true,
            "reason": reason,
            "command": command
        }));
    }

    let inline_sudo = contains_sudo_word(command);
    if use_sudo || inline_sudo || confirm {
        guard::log_audit(
            "shell_exec",
            json!({
                "command": command,
                "sudo": use_sudo || inline_sudo,
                "confirm_destructive": confirm,
                "cwd": cwd
            }),
        );
    }

    let env_pairs: Vec<(String, String)> = args
        .get("env")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|val| (k.clone(), val.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let start = Instant::now();
    #[cfg(unix)]
    let mut cmd = if use_sudo {
        let mut c = Command::new("sudo");
        c.arg("-n");
        if !env_pairs.is_empty() {
            let keys: Vec<&str> = env_pairs.iter().map(|(k, _)| k.as_str()).collect();
            c.arg(format!("--preserve-env={}", keys.join(",")));
        }
        c.arg("/bin/bash").arg("-lc").arg(command);
        c
    } else {
        let mut c = Command::new("/bin/bash");
        c.arg("-lc").arg(command);
        c
    };

    #[cfg(windows)]
    let mut cmd = {
        let shell_exe = resolve_windows_shell();
        let ps_command = wrap_powershell_utf8_command(shell_exe, command);
        let mut c = Command::new(shell_exe);
        c.args(["-NoProfile", "-NonInteractive", "-Command", &ps_command]);
        c.creation_flags(CREATE_NO_WINDOW);
        c
    };

    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, val) in &env_pairs {
        cmd.env(k, val);
    }
    for &var in SENSITIVE_ENV_VARS {
        cmd.env_remove(var);
    }
    #[cfg(unix)]
    if std::env::var("DISPLAY").is_err() {
        cmd.env("DISPLAY", ":0");
    }

    cmd.kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow!("failed to execute command: {e}"))?;
    let child_pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let read_stdout = async move {
        let mut buf = Vec::new();
        if let Some(out) = stdout_pipe {
            let mut limited = out.take(MAX_STREAM_CAPTURE);
            let _ = limited.read_to_end(&mut buf).await;
        }
        buf
    };
    let read_stderr = async move {
        let mut buf = Vec::new();
        if let Some(err) = stderr_pipe {
            let mut limited = err.take(MAX_STREAM_CAPTURE);
            let _ = limited.read_to_end(&mut buf).await;
        }
        buf
    };

    let output = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        let (stdout_bytes, stderr_bytes, status) =
            tokio::join!(read_stdout, read_stderr, child.wait());
        status.map(|st| (stdout_bytes, stderr_bytes, st))
    })
    .await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match output {
        Ok(Ok((stdout_bytes, stderr_bytes, status))) => {
            let out_capped = stdout_bytes.len() as u64 >= MAX_STREAM_CAPTURE;
            let err_capped = stderr_bytes.len() as u64 >= MAX_STREAM_CAPTURE;
            let stdout_clean = strip_ansi_str(&String::from_utf8_lossy(&stdout_bytes));
            let stderr_clean = strip_ansi_str(&String::from_utf8_lossy(&stderr_bytes));
            let (stdout, out_trunc) = fold_output(&stdout_clean, max_chars);
            let (stderr, err_trunc) = fold_output(&stderr_clean, max_chars / 2);
            Ok(json!({
                "exit_code": status.code().unwrap_or(-1),
                "duration_ms": duration_ms,
                "stdout": stdout,
                "stderr": stderr,
                "truncated": out_trunc || err_trunc || out_capped || err_capped
            }))
        }
        Ok(Err(e)) => Err(anyhow!("failed to execute command: {e}")),
        Err(_) => {
            if let Some(pid) = child_pid {
                let _ = tokio::task::spawn_blocking(move || kill_process_group(pid)).await;
            }
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
            Ok(json!({
                "timed_out": true,
                "timeout_ms": timeout_ms,
                "duration_ms": duration_ms,
                "hint": "Command exceeded timeout_ms. For long-running or interactive processes, use pty_start."
            }))
        }
    }
}

fn skip_utf8_cont_bytes(slice: &[u8]) -> usize {
    let mut i = 0;
    while i < slice.len() && i < 3 && (slice[i] & 0xC0) == 0x80 {
        i += 1;
    }
    i
}

struct PtyRing {
    buf: Vec<u8>,
    max_bytes: usize,
    total_written: usize,
    read_cursor: usize,
    last_output_at: Option<Instant>,
}

impl PtyRing {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(8192.min(max_bytes)),
            max_bytes,
            total_written: 0,
            read_cursor: 0,
            last_output_at: None,
        }
    }

    fn base_offset(&self) -> usize {
        self.total_written.saturating_sub(self.buf.len())
    }

    fn last_output_at(&self) -> Option<Instant> {
        self.last_output_at
    }

    fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.last_output_at = Some(Instant::now());
        self.total_written = self.total_written.saturating_add(data.len());
        if data.len() >= self.max_bytes {
            self.buf.clear();
            let mut start = data.len() - self.max_bytes;
            if start > 0 {
                start += skip_utf8_cont_bytes(&data[start..]);
            }
            self.buf.extend_from_slice(&data[start..]);
        } else {
            self.buf.extend_from_slice(data);
            if self.buf.len() > self.max_bytes {
                let mut excess = self.buf.len() - self.max_bytes;
                excess += skip_utf8_cont_bytes(&self.buf[excess..]);
                self.buf.drain(0..excess);
            }
        }
    }

    fn peek_unread(&self) -> &[u8] {
        let base = self.base_offset();
        let effective_cursor = self.read_cursor.max(base).min(self.total_written);
        let rel = effective_cursor.saturating_sub(base);
        &self.buf[rel..]
    }

    fn read_new(&mut self) -> Vec<u8> {
        let out = self.peek_unread().to_vec();
        self.read_cursor = self.total_written;
        out
    }

    fn read_all(&self) -> Vec<u8> {
        self.buf.clone()
    }

    fn read_tail(&self, max_bytes: usize) -> Vec<u8> {
        let mut start = self.buf.len().saturating_sub(max_bytes);
        if start > 0 {
            start += skip_utf8_cont_bytes(&self.buf[start..]);
        }
        self.buf[start..].to_vec()
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn total_written(&self) -> usize {
        self.total_written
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
    ring: Arc<Mutex<PtyRing>>,
    pending_line: Mutex<String>,
}

fn check_split_line_guard(pending: &str, input: &str, confirm: bool) -> Option<String> {
    if let Some(reason) = guard::check_command_guard(input, confirm) {
        return Some(reason);
    }
    if pending.is_empty() {
        return None;
    }
    let combined = format!("{pending}{input}");
    if let Some(reason) = guard::check_command_guard(&combined, confirm) {
        return Some(reason);
    }
    for line in combined.split(['\n', '\r']) {
        if !line.is_empty() {
            if let Some(reason) = guard::check_command_guard(line, confirm) {
                return Some(reason);
            }
        }
    }
    None
}

fn update_pending_line(pending: &mut String, input: &str, send_enter: bool) {
    if send_enter {
        pending.clear();
        return;
    }
    if let Some(pos) = input.rfind(['\n', '\r']) {
        pending.clear();
        pending.push_str(&input[pos + 1..]);
    } else {
        pending.push_str(input);
    }
    if pending.len() > MAX_PENDING_LINE_BYTES {
        let mut start = pending.len() - MAX_PENDING_LINE_BYTES;
        while start < pending.len() && !pending.is_char_boundary(start) {
            start += 1;
        }
        pending.drain(0..start);
    }
}

fn terminate_and_reap_session(sess: Arc<PtySession>) {
    let mut ch = sess.child.lock().unwrap_or_else(|e| e.into_inner());
    let still_running = matches!(ch.try_wait(), Ok(None));
    if still_running {
        if let Some(pid) = sess.pid {
            kill_process_group(pid);
        }
        let _ = ch.kill();
        let _ = ch.wait();
    }
}

fn prune_exited_sessions_locked(map: &mut HashMap<String, Arc<PtySession>>) {
    map.retain(|_, sess| {
        sess.child
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_wait()
            .map(|st| st.is_none())
            .unwrap_or(false)
    });
}

fn prune_exited_sessions(sessions: &Mutex<HashMap<String, Arc<PtySession>>>) {
    let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() < MAX_PTY_SESSIONS {
        return;
    }
    prune_exited_sessions_locked(&mut map);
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
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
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
                    terminate_and_reap_session(sess);
                }
                let _ = tx.send(());
            });
        } else {
            std::thread::spawn(move || {
                for sess in drained {
                    terminate_and_reap_session(sess);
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

        let command = args
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or(default_shell)
            .to_string();
        let cwd = args
            .get("cwd")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let cols = args
            .get("cols")
            .and_then(|v| v.as_u64())
            .unwrap_or(120)
            .clamp(10, 500) as u16;
        let rows = args
            .get("rows")
            .and_then(|v| v.as_u64())
            .unwrap_or(40)
            .clamp(2, 200) as u16;
        let wait_ms = args
            .get("wait_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(400)
            .min(10_000);
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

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

        let sessions = self.sessions.clone();
        let cmd_clone = command.clone();

        let (id, pid) = tokio::task::spawn_blocking(move || -> Result<(String, Option<u32>)> {
            {
                let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                if map.len() >= MAX_PTY_SESSIONS {
                    prune_exited_sessions_locked(&mut map);
                    if map.len() >= MAX_PTY_SESSIONS {
                        return Err(anyhow!(
                            "maximum active PTY sessions ({MAX_PTY_SESSIONS}) reached; terminate an existing session via pty_manage(action='kill')"
                        ));
                    }
                }
            }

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
            if let Some(dir) = &cwd {
                cb.cwd(dir);
            }
            cb.env("TERM", "xterm-256color");
            for &var in SENSITIVE_ENV_VARS {
                cb.env_remove(var);
            }

            let child = pair.slave.spawn_command(cb)?;
            let pid = child.process_id();
            let mut reader = pair.master.try_clone_reader()?;
            let writer = pair.master.take_writer()?;

            let ring = Arc::new(Mutex::new(PtyRing::new(MAX_PTY_BUFFER)));
            let ring_bg = ring.clone();
            std::thread::spawn(move || {
                let mut tmp = [0u8; 4096];
                loop {
                    match reader.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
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
                writer: Mutex::new(writer),
                master: Mutex::new(pair.master),
                child: Mutex::new(child),
                ring,
                pending_line: Mutex::new(String::new()),
            });

            {
                let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                if map.len() >= MAX_PTY_SESSIONS {
                    prune_exited_sessions_locked(&mut map);
                    if map.len() >= MAX_PTY_SESSIONS {
                        drop(map);
                        terminate_and_reap_session(sess);
                        return Err(anyhow!(
                            "maximum active PTY sessions ({MAX_PTY_SESSIONS}) reached; terminate an existing session via pty_manage(action='kill')"
                        ));
                    }
                }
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
        let session_id = args
            .get("session_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'session_id'"))?;
        let input = args
            .get("input")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let send_enter = args
            .get("send_enter")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let confirm = args
            .get("confirm_destructive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let signal = args
            .get("signal")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase());
        let read_mode = args
            .get("read_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("new");
        let wait_ms_explicit = args.get("wait_ms").and_then(|v| v.as_u64());
        let wait_idle_ms = args
            .get("wait_idle_ms")
            .and_then(|v| v.as_u64())
            .map(|v| v.clamp(50, 15_000));
        let wait_ms = wait_ms_explicit
            .unwrap_or(if input.is_some() || signal.is_some() {
                400
            } else {
                0
            })
            .min(30_000);
        let max_chars = (args
            .get("max_output_chars")
            .and_then(|v| v.as_u64())
            .unwrap_or(16_000) as usize)
            .min(MAX_PTY_BUFFER);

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

        let sess = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .cloned()
            .ok_or_else(|| anyhow!("unknown PTY session '{session_id}'"))?;

        if let Some(ref text) = input {
            if !text.is_empty() {
                let pending_snapshot = sess
                    .pending_line
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(reason) = check_split_line_guard(&pending_snapshot, text, confirm) {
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
                    return Ok(json!({
                        "blocked": true,
                        "reason": reason,
                        "session_id": session_id
                    }));
                }
                let (preview, _) = fold_output(text, 1024);
                guard::log_audit(
                    "pty_io",
                    json!({
                        "session_id": session_id,
                        "input": preview,
                        "input_len": text.len(),
                        "confirm_destructive": confirm,
                        "sudo": contains_sudo_word(text)
                    }),
                );
            }
        }

        if let Some(ref sig) = signal {
            guard::log_audit(
                "pty_signal",
                json!({"session_id": session_id, "signal": sig, "pid": sess.pid}),
            );
            match sig.as_str() {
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
        }

        if let Some(text) = input {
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
                if let Some(reason) = guard::check_command_guard(&pending_snapshot, confirm) {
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
                    return Ok(json!({
                        "blocked": true,
                        "reason": reason,
                        "session_id": session_id
                    }));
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

        if let (Some(cols), Some(rows)) = (
            args.get("cols").and_then(|v| v.as_u64()),
            args.get("rows").and_then(|v| v.as_u64()),
        ) {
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
        let mut idle_reached = false;
        if let Some(ref re) = wait_for_re {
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
        if wait_for_re.is_some() {
            resp["matched_wait_for"] = json!(matched_pattern);
        }
        if wait_idle_ms.is_some() {
            resp["idle_reached"] = json!(idle_reached);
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
                prune_exited_sessions(&self.sessions);
                let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                let list: Vec<Value> = sessions
                    .values()
                    .map(|s| {
                        let alive = s
                            .child
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .try_wait()
                            .map(|st| st.is_none())
                            .unwrap_or(false);
                        json!({
                            "session_id": s.id,
                            "pid": s.pid,
                            "command": s.command,
                            "alive": alive,
                            "uptime_secs": s.started_at.elapsed().as_secs(),
                            "buffer_bytes": s.ring.lock().unwrap_or_else(|e| e.into_inner()).len()
                        })
                    })
                    .collect();
                Ok(json!({"sessions": list}))
            }
            "kill" | "close" => {
                if let Some(sid) = args.get("session_id").and_then(|v| v.as_str()) {
                    let removed = self
                        .sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(sid);
                    if let Some(sess) = removed {
                        let pid = sess.pid;
                        let reap_sess = sess.clone();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(3),
                            tokio::task::spawn_blocking(move || {
                                terminate_and_reap_session(reap_sess)
                            }),
                        )
                        .await;
                        guard::log_audit("pty_kill", json!({"session_id": sid, "pid": pid}));
                        return Ok(json!({"killed": true, "session_id": sid, "pid": pid}));
                    }
                    return Err(anyhow!("unknown PTY session '{sid}'"));
                }
                if let Some(pid_raw) = args.get("pid").and_then(|v| v.as_u64()) {
                    let pid_u32 = u32::try_from(pid_raw)
                        .map_err(|_| anyhow!("invalid pid {pid_raw}: exceeds u32::MAX"))?;
                    if pid_u32 <= 1 {
                        guard::log_audit(
                            "pid_kill_blocked",
                            json!({"pid": pid_u32, "reason": "refusing to kill PID <= 1"}),
                        );
                        return Ok(json!({
                            "blocked": true,
                            "reason": format!("Refusing to kill system PID {pid_u32}.")
                        }));
                    }
                    if !confirm && pid_u32 == std::process::id() {
                        guard::log_audit(
                            "pid_kill_blocked",
                            json!({"pid": pid_u32, "reason": "self-protection"}),
                        );
                        return Ok(json!({
                            "blocked": true,
                            "reason": format!("Process {pid_u32} is the active MCP daemon. Pass confirm_destructive=true to kill.")
                        }));
                    }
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
                                let reason = format!("Process {pid_u32} ('{name}') matches protected infrastructure. Pass confirm_destructive=true to kill.");
                                guard::log_audit(
                                    "pid_kill_blocked",
                                    json!({"pid": pid_u32, "name": name, "reason": reason}),
                                );
                                return Ok(json!({
                                    "blocked": true,
                                    "reason": reason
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
                let filter = args
                    .get("filter")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_lowercase());
                let limit =
                    (args.get("limit").and_then(|v| v.as_u64()).unwrap_or(30) as usize).min(500);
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
