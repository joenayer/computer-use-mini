use super::SENSITIVE_ENV_VARS;
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const MAX_STREAM_CAPTURE: u64 = 2 * 1024 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) const PS_UTF8_PREFIX: &str =
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ";

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) const WINDOWS_PS_STDIN_THRESHOLD: usize = 8_192;

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn should_pipe_windows_ps_via_stdin(ps_command: &str) -> bool {
    ps_command.len() > WINDOWS_PS_STDIN_THRESHOLD
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn wrap_powershell_utf8_command(shell_exe: &str, command: &str) -> String {
    if shell_exe.eq_ignore_ascii_case("powershell.exe")
        || shell_exe.eq_ignore_ascii_case("powershell")
    {
        format!("{PS_UTF8_PREFIX}{command}")
    } else {
        command.to_string()
    }
}

#[cfg(windows)]
pub(super) fn resolve_windows_shell() -> &'static str {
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

pub(super) fn strip_ansi_str(s: &str) -> String {
    let bytes = strip_ansi_escapes::strip(s.as_bytes());
    String::from_utf8_lossy(&bytes).to_string()
}

pub(super) fn fold_output(s: &str, max_chars: usize) -> (String, bool) {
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

pub(crate) fn contains_sudo_word(s: &str) -> bool {
    static SUDO_RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = SUDO_RE.get_or_init(|| regex::Regex::new(r"(?i)\bsudo\b").unwrap());
    re.is_match(s)
}

#[cfg(unix)]
pub(super) fn kill_process_group_args(pid: u32) -> [String; 4] {
    // `--` is mandatory for procps-ng 4.x `/bin/kill`: without it, `-<pid>` is
    // parsed as an option/PID `-1`, which would SIGKILL every process of the UID.
    [
        "-s".to_string(),
        "KILL".to_string(),
        "--".to_string(),
        format!("-{pid}"),
    ]
}

pub(super) fn kill_process_group(pid: u32) {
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

fn validate_cwd(cwd: &str) -> Result<std::path::PathBuf> {
    let expanded = crate::fs_ops::expand_path(cwd);
    match std::fs::metadata(&expanded) {
        Ok(meta) if meta.is_dir() => Ok(expanded),
        Ok(_) => Err(anyhow!(
            "invalid cwd '{}': path exists but is not a directory",
            expanded.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(anyhow!(
            "invalid cwd '{}': directory does not exist",
            expanded.display()
        )),
        Err(e) => Err(anyhow!(
            "invalid cwd '{}': cannot access directory ({e})",
            expanded.display()
        )),
    }
}

async fn drain_pipe<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    buf: &mut Vec<u8>,
    capped: &mut bool,
) {
    let Some(mut reader) = pipe else {
        return;
    };
    let mut chunk = [0u8; 8192];
    let max_bytes = MAX_STREAM_CAPTURE as usize;
    while let Ok(n) = reader.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        if buf.len() < max_bytes {
            let take = n.min(max_bytes - buf.len());
            buf.extend_from_slice(&chunk[..take]);
            if take < n {
                *capped = true;
            }
        } else {
            *capped = true;
        }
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

    let resolved_cwd = match cwd {
        Some(dir) => Some(validate_cwd(dir)?),
        None => None,
    };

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
    let (mut cmd, stdin_script) = {
        let shell_exe = resolve_windows_shell();
        let ps_command = wrap_powershell_utf8_command(shell_exe, command);
        let mut c = Command::new(shell_exe);
        c.creation_flags(CREATE_NO_WINDOW);
        c.kill_on_drop(true);
        if should_pipe_windows_ps_via_stdin(&ps_command) {
            c.args(["-NoProfile", "-NonInteractive", "-Command", "-"]);
            c.stdin(Stdio::piped());
            (c, Some(ps_command))
        } else {
            c.args(["-NoProfile", "-NonInteractive", "-Command", &ps_command]);
            (c, None)
        }
    };

    if let Some(dir) = resolved_cwd {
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

    #[cfg(windows)]
    let stdin_pipe = if stdin_script.is_some() {
        child.stdin.take()
    } else {
        None
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    #[cfg(windows)]
    let write_stdin = async move {
        use tokio::io::AsyncWriteExt;
        if let (Some(mut stdin), Some(script)) = (stdin_pipe, stdin_script) {
            stdin
                .write_all(script.as_bytes())
                .await
                .map_err(|e| anyhow!("failed to write PowerShell command to stdin: {e}"))?;
            if !script.ends_with('\n') {
                stdin
                    .write_all(b"\n")
                    .await
                    .map_err(|e| anyhow!("failed to write trailing newline to stdin: {e}"))?;
            }
            stdin
                .shutdown()
                .await
                .map_err(|e| anyhow!("failed to close PowerShell stdin: {e}"))?;
            drop(stdin);
        }
        Ok::<(), anyhow::Error>(())
    };

    let mut stdout_buf = Vec::new();
    let mut stdout_capped = false;
    let mut stderr_buf = Vec::new();
    let mut stderr_capped = false;

    let output = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        let read_stdout = drain_pipe(stdout_pipe, &mut stdout_buf, &mut stdout_capped);
        let read_stderr = drain_pipe(stderr_pipe, &mut stderr_buf, &mut stderr_capped);
        #[cfg(windows)]
        {
            let (stdin_res, (), (), status) =
                tokio::join!(write_stdin, read_stdout, read_stderr, child.wait());
            stdin_res?;
            status.map_err(|e| anyhow!("failed to execute command: {e}"))
        }
        #[cfg(not(windows))]
        {
            let ((), (), status) = tokio::join!(read_stdout, read_stderr, child.wait());
            status.map_err(|e| anyhow!("failed to execute command: {e}"))
        }
    })
    .await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match output {
        Ok(Ok(status)) => {
            let stdout_clean = strip_ansi_str(&String::from_utf8_lossy(&stdout_buf));
            let stderr_clean = strip_ansi_str(&String::from_utf8_lossy(&stderr_buf));
            let (stdout, out_trunc) = fold_output(&stdout_clean, max_chars);
            let (stderr, err_trunc) = fold_output(&stderr_clean, max_chars / 2);
            let stdout_truncated = out_trunc || stdout_capped;
            let stderr_truncated = err_trunc || stderr_capped;
            let truncated = stdout_truncated || stderr_truncated;
            let mut resp = json!({
                "exit_code": status.code().unwrap_or(-1),
                "duration_ms": duration_ms,
                "stdout": stdout,
                "stderr": stderr,
                "truncated": truncated
            });
            if truncated {
                resp["stdout_truncated"] = json!(stdout_truncated);
                resp["stderr_truncated"] = json!(stderr_truncated);
                resp["hint"] = json!(
                    "Output was truncated to fit max_output_chars. Increase max_output_chars, filter output (e.g. head/tail/grep), or redirect to a file and inspect with fs_read."
                );
            }
            Ok(resp)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => {
            if let Some(pid) = child_pid {
                let _ = tokio::task::spawn_blocking(move || {
                    kill_process_group(pid);
                    #[cfg(unix)]
                    if use_sudo && pid > 1 && pid != std::process::id() {
                        let args = kill_process_group_args(pid);
                        let _ = std::process::Command::new("sudo")
                            .arg("-n")
                            .arg("/bin/kill")
                            .args(&args)
                            .output();
                    }
                })
                .await;
            }
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;

            let stdout_clean = strip_ansi_str(&String::from_utf8_lossy(&stdout_buf));
            let stderr_clean = strip_ansi_str(&String::from_utf8_lossy(&stderr_buf));
            let (stdout, out_trunc) = fold_output(&stdout_clean, max_chars);
            let (stderr, err_trunc) = fold_output(&stderr_clean, max_chars / 2);
            let stdout_truncated = out_trunc || stdout_capped;
            let stderr_truncated = err_trunc || stderr_capped;
            let truncated = stdout_truncated || stderr_truncated;

            let mut resp = json!({
                "timed_out": true,
                "timeout_ms": timeout_ms,
                "elapsed_ms": duration_ms,
                "duration_ms": duration_ms,
                "stdout": stdout,
                "stderr": stderr,
                "truncated": truncated,
                "hint": "Command exceeded timeout_ms. Increase timeout_ms for slower one-shot commands, or use pty_start for long-running or interactive processes."
            });
            if truncated {
                resp["stdout_truncated"] = json!(stdout_truncated);
                resp["stderr_truncated"] = json!(stderr_truncated);
            }
            Ok(resp)
        }
    }
}
