//! Windows self-update atomic swap and PowerShell watchdog script builders.

use anyhow::{Context, Result};
use std::path::Path;

#[cfg(any(windows, test))]
fn ps_single_quote(s: &str) -> String {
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
    crate::fs_ops::atomic_write(path, &bytes)
        .with_context(|| format!("failed to write {}", path.display()))
}
