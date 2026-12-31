//! Unix self-update rollback watchdog, detached restart, and local health probes.

#[cfg(unix)]
use anyhow::{anyhow, Context, Result};
#[cfg(unix)]
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::process::Stdio;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
pub(super) fn is_managed_by_systemd_user_service() -> bool {
    if std::env::var_os("INVOCATION_ID").is_none() {
        return false;
    }
    let Ok(out) = std::process::Command::new("systemctl")
        .args([
            "--user",
            "show",
            "-p",
            "MainPID",
            "--value",
            "mini-mcpd.service",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let main_pid = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .unwrap_or(0);
    main_pid != 0 && main_pid == std::process::id()
}

#[cfg(any(unix, test))]
pub(crate) fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build a POSIX `sh` detached watchdog script for Unix daemon self-updates (`from_cli == false`).
/// Waits for `old_pid` to exit, starts the new binary if not managed by systemd, polls
/// `http://127.0.0.1:<port>/health` (fail-safe: exits 0 without rollback if no HTTP probe tool
/// is installed), and restores `backup_path -> current_exe` + restarts if `/health` stays unreachable.
#[cfg(any(unix, test))]
pub(crate) fn build_unix_rollback_watchdog_script(
    old_pid: u32,
    current_exe: &Path,
    backup_path: &Path,
    port: u16,
    systemd_active: bool,
    extra_args: &[String],
) -> String {
    let exe_q = sh_single_quote(&current_exe.to_string_lossy());
    let backup_q = sh_single_quote(&backup_path.to_string_lossy());
    let args_q: String = extra_args
        .iter()
        .map(|a| format!(" {}", sh_single_quote(a)))
        .collect();
    let max_polls: u32 = if systemd_active { 24 } else { 20 };
    let start_block = if systemd_active {
        String::new()
    } else {
        format!("{exe_q}{args_q} </dev/null >/dev/null 2>&1 &\nNEW_PID=$!\n")
    };
    let restart_block = if systemd_active {
        "systemctl --user restart mini-mcpd.service >/dev/null 2>&1 || true".to_string()
    } else {
        format!(
            "[ -n \"$NEW_PID\" ] && kill \"$NEW_PID\" 2>/dev/null || true\nsleep 0.3\nexec {exe_q}{args_q} </dev/null >/dev/null 2>&1"
        )
    };
    format!(
        r#"i=0
while [ "$i" -lt 50 ] && kill -0 {old_pid} 2>/dev/null; do
  sleep 0.2
  i=$((i+1))
done
NEW_PID=""
{start_block}PROBE=""
if command -v curl >/dev/null 2>&1; then
  PROBE="curl"
elif command -v python3 >/dev/null 2>&1; then
  PROBE="python3"
elif command -v wget >/dev/null 2>&1; then
  PROBE="wget"
fi
[ -z "$PROBE" ] && exit 0
probe_health() {{
  case "$PROBE" in
    curl) curl -fsS --max-time 2 "http://127.0.0.1:{port}/health" >/dev/null 2>&1 ;;
    python3) python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).status == 200 else 1)" >/dev/null 2>&1 ;;
    wget) wget -q -T 2 -O /dev/null "http://127.0.0.1:{port}/health" >/dev/null 2>&1 ;;
    *) return 0 ;;
  esac
}}
HEALTHY=0
i=0
while [ "$i" -lt {max_polls} ]; do
  sleep 0.5
  if probe_health; then
    HEALTHY=1
    break
  fi
  i=$((i+1))
done
[ "$HEALTHY" -eq 1 ] && exit 0
[ -f {backup_q} ] || exit 1
mv -f {backup_q} {exe_q} 2>/dev/null || cp -f {backup_q} {exe_q} || exit 1
{restart_block}
"#
    )
}

#[cfg(unix)]
fn spawn_sh_script(script: &str) -> Result<()> {
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn()
        .context("failed to spawn detached Unix rollback watchdog")?;
    Ok(())
}

#[cfg(unix)]
pub(super) fn spawn_unix_rollback_watchdog(
    current_exe: &Path,
    backup_path: &Path,
    port: u16,
    systemd_active: bool,
    extra_args: &[String],
) -> Result<()> {
    let script = build_unix_rollback_watchdog_script(
        std::process::id(),
        current_exe,
        backup_path,
        port,
        systemd_active,
        extra_args,
    );
    spawn_sh_script(&script)
}

#[cfg(unix)]
pub(super) fn spawn_detached_unix_restart(current_exe: &Path, extra_args: &[String]) -> Result<()> {
    let old_pid = std::process::id().to_string();
    let mut cmd = std::process::Command::new("sh");
    cmd.arg("-c")
        .arg("OLD_PID=\"$1\"; shift; i=0; while [ \"$i\" -lt 50 ] && kill -0 \"$OLD_PID\" 2>/dev/null; do sleep 0.2; i=$((i+1)); done; exec \"$@\"")
        .arg("_")
        .arg(&old_pid)
        .arg(current_exe)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn()
        .context("failed to spawn detached restart helper")?;
    Ok(())
}

#[cfg(unix)]
pub(super) async fn wait_for_local_health(port: u16, attempts: usize, interval: Duration) -> bool {
    for _ in 0..attempts {
        tokio::time::sleep(interval).await;
        if super::probe_local_health(port).await {
            return true;
        }
    }
    false
}

#[cfg(unix)]
pub(super) fn rollback_unix_backup(
    backup_path: &Path,
    current_exe: &Path,
    context_msg: &str,
) -> Result<()> {
    if !backup_path.exists() {
        return Ok(());
    }
    if let Err(rb_err) = fs::rename(backup_path, current_exe) {
        tracing::error!(
            error = %rb_err,
            backup = %backup_path.display(),
            target = %current_exe.display(),
            "{context_msg}"
        );
        return Err(anyhow!(
            "rollback rename {} -> {} also failed: {rb_err}",
            backup_path.display(),
            current_exe.display()
        ));
    }
    Ok(())
}
