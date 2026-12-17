use super::extract::ensure_within_root;
pub use super::extract::{
    extract_archive, find_extracted_binary, pending_ext_reload_marker_path, resolve_extension_dir,
    update_extension_if_enabled,
};
#[cfg(test)]
pub use super::extract::{
    find_extracted_entry, swap_extension_dir_atomic, validate_archive_entry_path,
    validate_tar_listing, validate_zip_listing,
};
use crate::updater::github::{ReleaseAsset, ReleaseInfo};
use anyhow::{anyhow, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

pub const CHECKSUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
const WATCHDOG_DISABLED_FLAG: &str = "disabled.flag";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Resolve `<install_root>` from an executable path (if placed under `bin/`, return its parent;
/// otherwise return the executable's directory).
pub(crate) fn resolve_install_root(exe: &Path) -> Option<PathBuf> {
    let parent = exe.parent()?;
    let root = if parent
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
    {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    Some(root.to_path_buf())
}

/// Resolve `<install_root>/disabled.flag` alongside `launch-headless.vbs`.
/// When present, the Windows 1-minute watchdog skips restarting `mini-mcpd.exe`
/// until the user re-enables auto-restart or manually starts the app again.
pub fn watchdog_disabled_flag_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(resolve_install_root(&exe)?.join(WATCHDOG_DISABLED_FLAG))
}

pub fn is_auto_restart_enabled() -> bool {
    !watchdog_disabled_flag_path().is_some_and(|p| p.exists())
}

pub fn set_auto_restart_enabled(enabled: bool) -> Result<bool> {
    let path = watchdog_disabled_flag_path()
        .ok_or_else(|| anyhow!("could not determine install directory for auto-restart flag"))?;
    if enabled {
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("failed to remove {}", path.display()))?;
        }
    } else {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&path, b"paused\n")
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    Ok(enabled)
}

pub(crate) fn binary_asset_name_for(os: &str, arch: &str) -> Result<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("computer-use-mini-linux-x86_64.tar.gz"),
        ("windows", "x86_64") => Ok("computer-use-mini-windows-x86_64.zip"),
        ("macos", "aarch64") => Ok("computer-use-mini-macos-aarch64.tar.gz"),
        ("macos", "x86_64") => Ok("computer-use-mini-macos-x86_64.tar.gz"),
        _ => Err(anyhow!("unsupported platform for self-update: {os}-{arch}")),
    }
}

pub fn platform_binary_asset_name() -> Result<&'static str> {
    binary_asset_name_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn create_staging_dir(exe_path: &Path) -> Result<PathBuf> {
    let suffix = format!(
        ".mini-mcpd-update-{}-{}",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    if let Some(parent) = exe_path.parent() {
        let candidate = parent.join(&suffix);
        if fs::create_dir_all(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    let fallback = std::env::temp_dir().join(suffix);
    fs::create_dir_all(&fallback)
        .with_context(|| format!("failed to create staging dir {}", fallback.display()))?;
    Ok(fallback)
}

/// Exact whitespace-delimited version token match (stripping a single leading `v`/`V`).
pub fn version_output_matches(stdout: &str, target_tag: &str) -> bool {
    let trimmed_tag = target_tag.trim();
    let expected = trimmed_tag.strip_prefix(['v', 'V']).unwrap_or(trimmed_tag);
    if expected.is_empty() {
        return false;
    }
    stdout.split_whitespace().any(|tok| {
        let norm = tok.strip_prefix(['v', 'V']).unwrap_or(tok);
        norm == expected
    })
}

pub async fn verify_staged_binary(staged_bin: &Path, target_tag: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staged_bin, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("chmod 0755 failed for {}", staged_bin.display()))?;
    }

    let mut cmd = tokio::process::Command::new(staged_bin);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .context("staged binary --version timed out")?
        .context("failed to execute staged binary --version")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!(
            "staged binary --version exited with {}: {}",
            out.status,
            err.trim()
        ));
    }
    let expected_ver = target_tag
        .trim()
        .strip_prefix(['v', 'V'])
        .unwrap_or(target_tag.trim());
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !expected_ver.is_empty() && !version_output_matches(&stdout, target_tag) {
        return Err(anyhow!(
            "staged binary --version output '{}' does not match expected version '{}'",
            stdout.trim(),
            expected_ver
        ));
    }
    Ok(())
}

pub fn find_asset<'a>(release: &'a ReleaseInfo, name: &str) -> Result<&'a ReleaseAsset> {
    release
        .assets
        .iter()
        .find(|a| a.name == name)
        .ok_or_else(|| {
            anyhow!(
                "release {} missing required asset '{}'",
                release.tag_name,
                name
            )
        })
}

#[cfg(any(windows, test))]
pub(crate) fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

#[cfg(any(windows, test))]
pub(crate) struct WindowsSwapSpec<'a> {
    pub old_pid: u32,
    pub current_exe: &'a Path,
    pub verified_staged_bin: &'a Path,
    pub backup_path: &'a Path,
    pub staging_dir: &'a Path,
    pub install_root: &'a Path,
    pub port: u16,
    pub restart_after_swap: bool,
}

/// Build the detached PowerShell swap + rollback script for Windows self-updates.
/// - Guards against the 1-minute `ComputerUseMiniMcp` watchdog by writing `<install_root>\disabled.flag`
///   before stopping the running daemon and removing it right before `Start-Daemon`.
/// - Waits for stopped `mini-mcpd.exe` processes to release file handles and retries file moves/copies.
/// - Launches headlessly via `wscript.exe //B //NoLogo` (never `Start-Process $exePath -WindowStyle Hidden`)
///   so Windows 11 never flashes a console window.
/// - When `restart_after_swap == false` (e.g. CLI `--update` while daemon was stopped), swaps cleanly
///   without launching the daemon or rolling back on `/health`.
#[cfg(any(windows, test))]
pub(crate) fn build_windows_swap_script(spec: &WindowsSwapSpec<'_>) -> String {
    let old_pid = spec.old_pid;
    let current_exe = spec.current_exe;
    let verified_staged_bin = spec.verified_staged_bin;
    let backup_path = spec.backup_path;
    let staging_dir = spec.staging_dir;
    let install_root = spec.install_root;
    let port = spec.port;
    let restart_after_swap = spec.restart_after_swap;
    let vbs_path = install_root.join("launch-headless.vbs");
    let disabled_flag = install_root.join("disabled.flag");
    let log_path = install_root.join("last_update.log");
    let restart_bool = if restart_after_swap {
        "$true"
    } else {
        "$false"
    };

    format!(
        r#"$ErrorActionPreference = 'Stop'
$oldPid = {old_pid}
$exePath = '{exe}'
$stagedPath = '{staged}'
$backupPath = '{backup}'
$stagingDir = '{staging}'
$installRoot = '{root}'
$vbsPath = '{vbs}'
$disabledFlag = '{flag}'
$logPath = '{log}'
$port = {port}
$restartAfterSwap = {restart_bool}
$hadDisabledFlag = Test-Path -LiteralPath $disabledFlag

function Write-UpdateLog([string]$msg) {{
    try {{
        $ts = (Get-Date).ToString('o')
        Add-Content -LiteralPath $logPath -Value "[$ts] $msg" -Encoding UTF8 -ErrorAction SilentlyContinue
    }} catch {{}}
}}

function Stop-RunningDaemon {{
    $procs = Get-Process -Name 'mini-mcpd' -ErrorAction SilentlyContinue | Where-Object {{
        $_.Path -and ($_.Path -ieq $exePath)
    }}
    foreach ($p in $procs) {{
        try {{ Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }} catch {{}}
        try {{ $null = $p.WaitForExit(5000) }} catch {{}}
    }}
}}

function Invoke-WithRetry([scriptblock]$action, [int]$attempts = 5, [int]$delayMs = 250) {{
    for ($i = 1; $i -le $attempts; $i++) {{
        try {{
            & $action
            return
        }} catch {{
            if ($i -eq $attempts) {{ throw }}
            Start-Sleep -Milliseconds $delayMs
        }}
    }}
}}

function Start-Daemon {{
    if (Test-Path -LiteralPath $disabledFlag) {{
        Remove-Item -LiteralPath $disabledFlag -Force -ErrorAction SilentlyContinue
    }}
    if (Test-Path -LiteralPath $vbsPath) {{
        Start-Process -FilePath 'wscript.exe' -ArgumentList '//B', '//NoLogo', ('"' + $vbsPath + '"') -WindowStyle Hidden
        return
    }}
    $tmpVbs = Join-Path $stagingDir 'launch-once.vbs'
    $vbsEscExe = $exePath.Replace('"', '""')
    $vbsEscRoot = $installRoot.Replace('"', '""')
    $vbsBody = "Set sh = CreateObject(""WScript.Shell"")`r`nsh.CurrentDirectory = ""$vbsEscRoot""`r`nsh.Run """"""$vbsEscExe"""""", 0, False`r`n"
    [System.IO.File]::WriteAllText($tmpVbs, $vbsBody, [System.Text.Encoding]::ASCII)
    Start-Process -FilePath 'wscript.exe' -ArgumentList '//B', '//NoLogo', ('"' + $tmpVbs + '"') -WindowStyle Hidden
}}

try {{
    # Pause the 1-minute ComputerUseMiniMcp watchdog for the duration of the swap
    if (-not $hadDisabledFlag) {{
        New-Item -ItemType File -Path $disabledFlag -Force | Out-Null
    }}

    for ($i = 0; $i -lt 40; $i++) {{
        if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) {{ break }}
        Start-Sleep -Milliseconds 250
    }}
    if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) {{
        try {{
            $oldP = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
            Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
            if ($oldP) {{ $null = $oldP.WaitForExit(3000) }}
        }} catch {{}}
    }}
    Stop-RunningDaemon
    Start-Sleep -Milliseconds 300

    try {{
        Invoke-WithRetry {{
            if (Test-Path -LiteralPath $backupPath) {{ Remove-Item -LiteralPath $backupPath -Force }}
            Copy-Item -LiteralPath $exePath -Destination $backupPath -Force
            Move-Item -LiteralPath $stagedPath -Destination $exePath -Force
        }}
    }} catch {{
        Write-UpdateLog "Swap failed: $_"
        if ((-not (Test-Path -LiteralPath $exePath)) -and (Test-Path -LiteralPath $backupPath)) {{
            try {{
                Invoke-WithRetry {{ Copy-Item -LiteralPath $backupPath -Destination $exePath -Force }}
            }} catch {{
                Write-UpdateLog "Emergency restore failed: $_"
            }}
        }}
        if ($restartAfterSwap) {{ Start-Daemon }}
        exit 1
    }}

    if (-not $restartAfterSwap) {{
        if (-not $hadDisabledFlag -and (Test-Path -LiteralPath $disabledFlag)) {{
            Remove-Item -LiteralPath $disabledFlag -Force -ErrorAction SilentlyContinue
        }}
        Write-UpdateLog "Swap completed without restart (daemon was stopped)"
        exit 0
    }}

    Start-Daemon

    $healthy = $false
    for ($i = 0; $i -lt 20; $i++) {{
        Start-Sleep -Milliseconds 500
        try {{
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$port/health" -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {{ $healthy = $true; break }}
        }} catch {{}}
    }}

    if (-not $healthy -and (Test-Path -LiteralPath $backupPath)) {{
        Write-UpdateLog "Post-update /health check failed; rolling back to backup"
        if (-not (Test-Path -LiteralPath $disabledFlag)) {{
            New-Item -ItemType File -Path $disabledFlag -Force | Out-Null
        }}
        Stop-RunningDaemon
        Start-Sleep -Milliseconds 300
        try {{
            Invoke-WithRetry {{ Copy-Item -LiteralPath $backupPath -Destination $exePath -Force }}
        }} catch {{
            Write-UpdateLog "Rollback copy failed: $_"
        }}
        Start-Daemon
    }}
}} finally {{
    if (-not $hadDisabledFlag -and $restartAfterSwap -and (Test-Path -LiteralPath $disabledFlag)) {{
        Remove-Item -LiteralPath $disabledFlag -Force -ErrorAction SilentlyContinue
    }}
    Start-Sleep -Seconds 1
    Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
}}
"#,
        exe = ps_single_quote(&current_exe.to_string_lossy()),
        staged = ps_single_quote(&verified_staged_bin.to_string_lossy()),
        backup = ps_single_quote(&backup_path.to_string_lossy()),
        staging = ps_single_quote(&staging_dir.to_string_lossy()),
        root = ps_single_quote(&install_root.to_string_lossy()),
        vbs = ps_single_quote(&vbs_path.to_string_lossy()),
        flag = ps_single_quote(&disabled_flag.to_string_lossy()),
        log = ps_single_quote(&log_path.to_string_lossy()),
    )
}

/// Write a `.ps1` file with a leading UTF-8 BOM (`0xEF, 0xBB, 0xBF`) so Windows PowerShell 5.1
/// decodes non-ASCII paths accurately instead of falling back to the legacy ANSI code page.
#[cfg(any(windows, test))]
pub(crate) fn write_ps1_with_utf8_bom(path: &Path, script: &str) -> Result<()> {
    let mut bytes = Vec::with_capacity(3 + script.len());
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    bytes.extend_from_slice(script.as_bytes());
    fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(unix)]
fn is_managed_by_systemd_user_service() -> bool {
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
fn spawn_unix_rollback_watchdog(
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
fn spawn_detached_unix_restart(current_exe: &Path, extra_args: &[String]) -> Result<()> {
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

async fn probe_local_health(port: u16) -> bool {
    let (origin, _, _) = crate::cli::local_bind_url_for_port(Some(port));
    let url = format!("{origin}/health");
    let Ok(http) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return false;
    };
    http.get(&url)
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

#[cfg(unix)]
async fn wait_for_local_health(port: u16, attempts: usize, interval: Duration) -> bool {
    for _ in 0..attempts {
        tokio::time::sleep(interval).await;
        if probe_local_health(port).await {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn rollback_unix_backup(backup_path: &Path, current_exe: &Path, context_msg: &str) -> Result<()> {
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

/// Atomically swap the running binary with `staged_bin` and schedule a detached restart
/// unless `no_restart` is true. Returns `Ok(true)` if a restart was triggered.
pub async fn apply_staged_binary_and_restart(
    staged_bin: &Path,
    staging_dir: &Path,
    port: u16,
    no_restart: bool,
    from_cli: bool,
    shutdown_notify: Option<&Arc<tokio::sync::Notify>>,
) -> Result<bool> {
    let staging_canon = fs::canonicalize(staging_dir).with_context(|| {
        format!(
            "failed to canonicalize staging dir {}",
            staging_dir.display()
        )
    })?;
    let verified_staged_bin = ensure_within_root(&staging_canon, staged_bin)?;
    let current_exe = std::env::current_exe().context("failed to resolve current_exe")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&verified_staged_bin, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("chmod 0755 failed for {}", verified_staged_bin.display()))?;

        let backup_path = PathBuf::from(format!("{}.bak", current_exe.display()));
        if let Err(e) = fs::copy(&current_exe, &backup_path) {
            tracing::warn!(error = %e, "Failed to write .bak backup before atomic swap");
        }
        fs::rename(&verified_staged_bin, &current_exe).with_context(|| {
            format!(
                "atomic rename {} -> {} failed",
                verified_staged_bin.display(),
                current_exe.display()
            )
        })?;
        let _ = fs::remove_dir_all(staging_dir);

        if no_restart {
            return Ok(false);
        }

        if from_cli {
            let systemd_active = std::process::Command::new("systemctl")
                .args(["--user", "is-active", "--quiet", "mini-mcpd.service"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if systemd_active {
                let restart_res = std::process::Command::new("systemctl")
                    .args(["--user", "restart", "mini-mcpd.service"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let failure_reason = match restart_res {
                    Err(e) => Some(format!(
                        "failed to run systemctl --user restart mini-mcpd.service: {e}"
                    )),
                    Ok(status) if !status.success() => Some(format!(
                        "systemctl --user restart mini-mcpd.service exited with {status}"
                    )),
                    Ok(_) => {
                        if wait_for_local_health(port, 20, Duration::from_millis(250)).await {
                            None
                        } else {
                            Some("daemon failed /health check after systemd CLI update".to_string())
                        }
                    }
                };
                if let Some(reason) = failure_reason {
                    if let Err(rb_err) = rollback_unix_backup(
                        &backup_path,
                        &current_exe,
                        "Rollback rename failed after systemd CLI update failure",
                    ) {
                        return Err(anyhow!("{reason}; {rb_err}"));
                    }
                    let _ = std::process::Command::new("systemctl")
                        .args(["--user", "restart", "mini-mcpd.service"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    return Err(anyhow!("{reason}; rolled back to previous binary"));
                }
                return Ok(true);
            }

            // Non-systemd Unix CLI update: only restart if a daemon is actually running on this port.
            if !probe_local_health(port).await {
                return Ok(false);
            }
            if let Err(e) = spawn_detached_unix_restart(&current_exe, &[]) {
                tracing::warn!(error = %e, "Failed to spawn detached daemon after CLI update");
                if let Err(rb_err) = rollback_unix_backup(
                    &backup_path,
                    &current_exe,
                    "Rollback rename failed after detached restart failure",
                ) {
                    return Err(anyhow!("{e}; {rb_err}"));
                }
                return Err(e);
            }
            if !wait_for_local_health(port, 20, Duration::from_millis(250)).await {
                if let Err(rb_err) = rollback_unix_backup(
                    &backup_path,
                    &current_exe,
                    "Rollback rename failed after post-update /health failure",
                ) {
                    return Err(anyhow!(
                        "daemon failed /health check after CLI update; {rb_err}"
                    ));
                }
                return Err(anyhow!(
                    "daemon failed /health check after CLI update; rolled back to previous binary"
                ));
            }
            return Ok(true);
        }

        let systemd_active = is_managed_by_systemd_user_service();
        let args: Vec<String> = if systemd_active {
            Vec::new()
        } else {
            std::env::args().skip(1).collect()
        };
        if let Err(e) =
            spawn_unix_rollback_watchdog(&current_exe, &backup_path, port, systemd_active, &args)
        {
            tracing::warn!(error = %e, "Failed to spawn detached Unix rollback watchdog");
            if !systemd_active {
                if let Err(re) = spawn_detached_unix_restart(&current_exe, &args) {
                    tracing::warn!(error = %re, "Failed to spawn detached restart helper");
                }
            }
        }
        if let Some(notify) = shutdown_notify {
            notify.notify_waiters();
        }
        Ok(true)
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if no_restart {
            let backup_path = PathBuf::from(format!("{}.bak", current_exe.display()));
            let _ = fs::remove_file(&backup_path);
            fs::rename(&current_exe, &backup_path).with_context(|| {
                format!(
                    "failed to move running exe {} to backup {}",
                    current_exe.display(),
                    backup_path.display()
                )
            })?;
            if let Err(e) = fs::rename(&verified_staged_bin, &current_exe) {
                let _ = fs::rename(&backup_path, &current_exe);
                return Err(e).context("failed to move staged exe into place");
            }
            let _ = fs::remove_dir_all(staging_dir);
            return Ok(false);
        }

        let install_root = resolve_install_root(&current_exe).unwrap_or_else(|| PathBuf::from("."));
        let backup_path = PathBuf::from(format!("{}.bak", current_exe.display()));
        let old_pid = std::process::id();
        let restart_after_swap = if from_cli {
            probe_local_health(port).await
        } else {
            true
        };

        let script = build_windows_swap_script(&WindowsSwapSpec {
            old_pid,
            current_exe: &current_exe,
            verified_staged_bin: &verified_staged_bin,
            backup_path: &backup_path,
            staging_dir,
            install_root: &install_root,
            port,
            restart_after_swap,
        });

        let swapper_path = staging_dir.join("swap-mini-mcpd.ps1");
        write_ps1_with_utf8_bom(&swapper_path, &script)?;

        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&swapper_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()
            .context("failed to launch detached Windows swapper script")?;

        if let Some(notify) = shutdown_notify {
            notify.notify_waiters();
        }
        Ok(restart_after_swap)
    }
}
