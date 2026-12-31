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

pub(crate) fn write_watchdog_disabled_flag(path: &Path, enabled: bool) -> Result<bool> {
    if enabled {
        if path.exists() {
            fs::remove_file(path)
                .with_context(|| format!("failed to remove {}", path.display()))?;
        }
    } else {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        crate::fs_ops::atomic_write(path, b"paused\n")
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    Ok(enabled)
}

pub fn set_auto_restart_enabled(enabled: bool) -> Result<bool> {
    let path = watchdog_disabled_flag_path()
        .ok_or_else(|| anyhow!("could not determine install directory for auto-restart flag"))?;
    write_watchdog_disabled_flag(&path, enabled)
}

#[cfg(unix)]
pub(crate) fn chmod_regular_file_0755(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::fs_ops::UNIX_NOFOLLOW_FLAGS)
        .open(path)
        .with_context(|| format!("chmod 0755 open failed for {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("chmod 0755 metadata failed for {}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!(
            "refusing to chmod non-regular file {}",
            path.display()
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(0o755))
        .with_context(|| format!("chmod 0755 failed for {}", path.display()))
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
    chmod_regular_file_0755(staged_bin)?;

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
#[path = "apply_windows.rs"]
mod apply_windows;
#[cfg(any(windows, test))]
pub(crate) use apply_windows::{
    build_windows_swap_script, write_ps1_with_utf8_bom, WindowsSwapSpec,
};

#[cfg(any(unix, test))]
#[path = "apply_unix.rs"]
mod apply_unix;
#[cfg(test)]
pub(crate) use apply_unix::{build_unix_rollback_watchdog_script, sh_single_quote};
#[cfg(unix)]
use apply_unix::{
    is_managed_by_systemd_user_service, rollback_unix_backup, spawn_detached_unix_restart,
    spawn_unix_rollback_watchdog, wait_for_local_health,
};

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
        chmod_regular_file_0755(&verified_staged_bin)?;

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
