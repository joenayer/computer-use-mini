use crate::guard;
use crate::updater::github::{download_asset, verify_sha256, ReleaseAsset, ReleaseInfo};
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

pub const EXTENSION_ASSET_NAME: &str = "computer-use-mini-chrome-extension.zip";
pub const CHECKSUMS_ASSET_NAME: &str = "SHA256SUMS.txt";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn platform_binary_asset_name() -> Result<&'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Ok("computer-use-mini-linux-x86_64.tar.gz")
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        Ok("computer-use-mini-windows-x86_64.zip")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64")
    )))]
    {
        Err(anyhow!(
            "unsupported platform for self-update: {}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    }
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

pub async fn extract_archive(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed to create extract dir {}", dest_dir.display()))?;

    #[cfg(unix)]
    {
        let name = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            let status = tokio::process::Command::new("tar")
                .arg("-xzf")
                .arg(archive_path)
                .arg("-C")
                .arg(dest_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .await
                .context("failed to run tar")?;
            if !status.status.success() {
                let err = String::from_utf8_lossy(&status.stderr);
                return Err(anyhow!("tar extraction failed: {}", err.trim()));
            }
            return Ok(());
        }
        // Zip extraction on Unix: try `unzip`, fallback to `python3 -m zipfile`
        let unzip = tokio::process::Command::new("unzip")
            .arg("-oq")
            .arg(archive_path)
            .arg("-d")
            .arg(dest_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .await;
        match unzip {
            Ok(out) if out.status.success() => Ok(()),
            _ => {
                let py = tokio::process::Command::new("python3")
                    .args(["-m", "zipfile", "-e"])
                    .arg(archive_path)
                    .arg(dest_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                    .await
                    .context("failed to extract zip with unzip or python3")?;
                if !py.status.success() {
                    let err = String::from_utf8_lossy(&py.stderr);
                    return Err(anyhow!("zip extraction failed: {}", err.trim()));
                }
                Ok(())
            }
        }
    }

    #[cfg(windows)]
    {
        let ps_escape = |p: &Path| p.to_string_lossy().replace('\'', "''");
        let cmd_str = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            ps_escape(archive_path),
            ps_escape(dest_dir)
        );
        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &cmd_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);
        let out = cmd.output().await.context("failed to run Expand-Archive")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!("Expand-Archive failed: {}", err.trim()));
        }
        Ok(())
    }
}

fn ensure_within_root(root_canon: &Path, candidate: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(candidate)
        .with_context(|| format!("failed to stat {}", candidate.display()))?;
    if meta.file_type().is_symlink() {
        return Err(anyhow!(
            "refusing to use symlink inside extracted archive: {}",
            candidate.display()
        ));
    }
    let canon = fs::canonicalize(candidate)
        .with_context(|| format!("failed to canonicalize {}", candidate.display()))?;
    if !canon.starts_with(root_canon) {
        return Err(anyhow!(
            "extracted path {} escapes extraction root {}",
            canon.display(),
            root_canon.display()
        ));
    }
    Ok(canon)
}

pub fn find_extracted_binary(dir: &Path) -> Option<PathBuf> {
    let root_canon = fs::canonicalize(dir).ok()?;
    let target_name = if cfg!(windows) {
        "mini-mcpd.exe"
    } else {
        "mini-mcpd"
    };
    let direct = dir.join(target_name);
    if direct.is_file() {
        if let Ok(canon) = ensure_within_root(&root_canon, &direct) {
            return Some(canon);
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            if p.is_dir() {
                let nested = p.join(target_name);
                if nested.is_file() {
                    if let Ok(canon) = ensure_within_root(&root_canon, &nested) {
                        return Some(canon);
                    }
                }
            }
        }
    }
    None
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
    let expected_ver = target_tag.trim().trim_start_matches('v');
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !expected_ver.is_empty() && !stdout.contains(expected_ver) {
        return Err(anyhow!(
            "staged binary --version output '{}' does not contain expected version '{}'",
            stdout.trim(),
            expected_ver
        ));
    }
    Ok(())
}

pub fn resolve_extension_dir(configured: Option<&str>) -> Option<PathBuf> {
    if let Some(dir) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(dir);
        if p.join("manifest.json").is_file() || p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(env_dir) = std::env::var("MINI_MCP_EXT_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.join("manifest.json").is_file() || p.is_dir() {
                return Some(p);
            }
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("extension"));
            }
            candidates.push(dir.join("extension"));
        }
    }
    candidates.push(
        guard::user_home_dir()
            .join(".local")
            .join("share")
            .join("computer-use-mini")
            .join("extension"),
    );
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("extension"));
    }
    candidates
        .into_iter()
        .find(|dir| dir.join("manifest.json").is_file())
}

pub fn pending_ext_reload_marker_path(policy_path: Option<&Path>) -> PathBuf {
    let base = policy_path
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            guard::user_home_dir()
                .join(".config")
                .join("computer-use-mini")
        });
    base.join(".pending-ext-reload")
}

fn find_manifest_root(dir: &Path) -> Option<PathBuf> {
    let root_canon = fs::canonicalize(dir).ok()?;
    let direct_manifest = dir.join("manifest.json");
    if direct_manifest.is_file() && ensure_within_root(&root_canon, &direct_manifest).is_ok() {
        return Some(root_canon);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            if p.is_dir() {
                let nested_manifest = p.join("manifest.json");
                if nested_manifest.is_file()
                    && ensure_within_root(&root_canon, &nested_manifest).is_ok()
                {
                    if let Ok(p_canon) = fs::canonicalize(&p) {
                        if p_canon.starts_with(&root_canon) {
                            return Some(p_canon);
                        }
                    }
                }
            }
        }
    }
    None
}

fn copy_dir_recursive_checked(root_canon: &Path, src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let from = entry.path();
        let meta = fs::symlink_metadata(&from)
            .with_context(|| format!("failed to stat {}", from.display()))?;
        if meta.file_type().is_symlink() {
            tracing::warn!(path = %from.display(), "Skipping symlink in extracted archive");
            continue;
        }
        let canon = fs::canonicalize(&from)
            .with_context(|| format!("failed to canonicalize {}", from.display()))?;
        if !canon.starts_with(root_canon) {
            return Err(anyhow!(
                "extracted path {} escapes extraction root {}",
                canon.display(),
                root_canon.display()
            ));
        }
        let to = dst.join(&name);
        if meta.is_dir() {
            copy_dir_recursive_checked(root_canon, &canon, &to)?;
        } else if meta.is_file() {
            fs::copy(&canon, &to).with_context(|| {
                format!("failed to copy {} to {}", canon.display(), to.display())
            })?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    let root_canon = fs::canonicalize(src)
        .with_context(|| format!("failed to canonicalize {}", src.display()))?;
    copy_dir_recursive_checked(&root_canon, &root_canon, dst)
}

pub async fn update_extension_if_enabled(
    client: &reqwest::Client,
    release: &ReleaseInfo,
    checksums: &HashMap<String, String>,
    token: Option<&str>,
    staging_dir: &Path,
    configured_ext_dir: Option<&str>,
    policy_path: Option<&Path>,
) -> Result<bool> {
    let Some(ext_dir) = resolve_extension_dir(configured_ext_dir) else {
        return Ok(false);
    };
    let Some(asset) = release
        .assets
        .iter()
        .find(|a| a.name == EXTENSION_ASSET_NAME)
    else {
        return Ok(false);
    };
    let expected_hash = checksums
        .get(EXTENSION_ASSET_NAME)
        .ok_or_else(|| anyhow!("missing SHA256SUMS entry for {EXTENSION_ASSET_NAME}"))?;

    let bytes = download_asset(client, asset, token).await?;
    if !verify_sha256(&bytes, expected_hash) {
        return Err(anyhow!(
            "SHA-256 verification failed for {EXTENSION_ASSET_NAME}"
        ));
    }

    let zip_path = staging_dir.join(EXTENSION_ASSET_NAME);
    fs::write(&zip_path, &bytes)?;
    let ext_stage = staging_dir.join("ext_extract");
    extract_archive(&zip_path, &ext_stage).await?;
    let src_root = find_manifest_root(&ext_stage)
        .ok_or_else(|| anyhow!("extracted extension archive missing manifest.json"))?;

    copy_dir_recursive(&src_root, &ext_dir)?;

    let marker = pending_ext_reload_marker_path(policy_path);
    if let Some(parent) = marker.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&marker, format!("{}\n", release.tag_name));
    Ok(true)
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

/// Atomically swap the running binary with `staged_bin` and schedule a detached restart
/// unless `no_restart` is true. Returns `Ok(true)` if a restart was triggered.
pub fn apply_staged_binary_and_restart(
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
        let _ = port;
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
                let status = std::process::Command::new("systemctl")
                    .args(["--user", "restart", "mini-mcpd.service"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .context("failed to run systemctl --user restart mini-mcpd.service")?;
                if !status.success() {
                    return Err(anyhow!(
                        "systemctl --user restart mini-mcpd.service exited with {status}"
                    ));
                }
                return Ok(true);
            }
            let old_pid = std::process::id().to_string();
            let mut cmd = std::process::Command::new("sh");
            cmd.arg("-c")
                .arg("OLD_PID=\"$1\"; shift; i=0; while [ \"$i\" -lt 50 ] && kill -0 \"$OLD_PID\" 2>/dev/null; do sleep 0.2; i=$((i+1)); done; exec \"$@\"")
                .arg("_")
                .arg(&old_pid)
                .arg(&current_exe)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Err(e) = cmd.spawn() {
                tracing::warn!(error = %e, "Failed to spawn detached daemon after CLI update");
            }
            return Ok(true);
        }

        if std::env::var_os("INVOCATION_ID").is_none() {
            let old_pid = std::process::id().to_string();
            let args: Vec<String> = std::env::args().skip(1).collect();
            let mut cmd = std::process::Command::new("sh");
            cmd.arg("-c")
                .arg("OLD_PID=\"$1\"; shift; i=0; while [ \"$i\" -lt 50 ] && kill -0 \"$OLD_PID\" 2>/dev/null; do sleep 0.2; i=$((i+1)); done; exec \"$@\"")
                .arg("_")
                .arg(&old_pid)
                .arg(&current_exe)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Err(e) = cmd.spawn() {
                tracing::warn!(error = %e, "Failed to spawn detached restart helper");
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
        let _ = from_cli;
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

        let ps_escape = |p: &Path| p.to_string_lossy().replace('\'', "''");
        let install_root = current_exe
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| current_exe.parent().unwrap_or_else(|| Path::new(".")));
        let vbs_path = install_root.join("launch-headless.vbs");
        let backup_path = PathBuf::from(format!("{}.bak", current_exe.display()));
        let old_pid = std::process::id();

        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
$oldPid = {old_pid}
$exePath = '{exe}'
$stagedPath = '{staged}'
$backupPath = '{backup}'
$stagingDir = '{staging}'
$vbsPath = '{vbs}'
$port = {port}

function Stop-RunningDaemon {{
    Get-Process -Name 'mini-mcpd' -ErrorAction SilentlyContinue | Where-Object {{
        $_.Path -and ($_.Path -ieq $exePath)
    }} | ForEach-Object {{
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }}
}}

for ($i = 0; $i -lt 40; $i++) {{
    if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 250
}}
if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) {{
    Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
}}
Stop-RunningDaemon
Start-Sleep -Milliseconds 300

try {{
    if (Test-Path -LiteralPath $backupPath) {{ Remove-Item -LiteralPath $backupPath -Force }}
    Copy-Item -LiteralPath $exePath -Destination $backupPath -Force
    Move-Item -LiteralPath $stagedPath -Destination $exePath -Force
}} catch {{
    exit 1
}}

function Start-Daemon {{
    if (Test-Path -LiteralPath $vbsPath) {{
        Start-Process -FilePath 'wscript.exe' -ArgumentList '//B', '//NoLogo', ('"' + $vbsPath + '"') -WindowStyle Hidden
    }} else {{
        try {{
            Start-ScheduledTask -TaskName 'ComputerUseMiniMcp' -ErrorAction Stop
        }} catch {{
            Start-Process -FilePath $exePath -WindowStyle Hidden
        }}
    }}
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
    Stop-RunningDaemon
    Start-Sleep -Milliseconds 500
    try {{
        Copy-Item -LiteralPath $backupPath -Destination $exePath -Force
    }} catch {{}}
    Start-Daemon
}}

Start-Sleep -Seconds 1
Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
"#,
            exe = ps_escape(&current_exe),
            staged = ps_escape(&verified_staged_bin),
            backup = ps_escape(&backup_path),
            staging = ps_escape(staging_dir),
            vbs = ps_escape(&vbs_path),
        );

        let swapper_path = staging_dir.join("swap-mini-mcpd.ps1");
        fs::write(&swapper_path, script.as_bytes())
            .with_context(|| format!("failed to write {}", swapper_path.display()))?;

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
        Ok(true)
    }
}
