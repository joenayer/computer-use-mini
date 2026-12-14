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

const EXTRACT_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

/// Reject archive entry paths that could escape the extraction root (TarSlip / ZipSlip):
/// absolute Unix/Windows paths, drive-letter prefixes, null bytes, or `..` components.
pub fn validate_archive_entry_path(raw: &str) -> Result<()> {
    let entry = raw.trim_end_matches(['\r', '\n']);
    if entry.is_empty() {
        return Ok(());
    }
    let bytes = entry.as_bytes();
    if entry.contains('\0') {
        return Err(anyhow!("archive entry contains NUL byte"));
    }
    if entry.starts_with('/') || entry.starts_with('\\') {
        return Err(anyhow!(
            "refusing archive entry with absolute path: '{entry}'"
        ));
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(anyhow!(
            "refusing archive entry with drive-letter path: '{entry}'"
        ));
    }
    if entry.split(['/', '\\']).any(|comp| comp == "..") {
        return Err(anyhow!(
            "refusing archive entry with parent traversal: '{entry}'"
        ));
    }
    Ok(())
}

/// Validate `tar -tvzf` (mode/type check) and `tar -tzf` (exact path check) before extraction.
#[cfg(any(unix, test))]
pub fn validate_tar_listing(tvzf_out: &str, tzf_out: &str) -> Result<()> {
    for line in tvzf_out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.as_bytes()[0] as char {
            '-' | 'd' => {}
            'l' | 'h' => {
                return Err(anyhow!(
                    "refusing tar archive containing link entry: '{line}'"
                ))
            }
            other => {
                return Err(anyhow!(
                    "refusing tar archive containing unsupported entry type '{other}': '{line}'"
                ));
            }
        }
    }
    for line in tzf_out.lines() {
        validate_archive_entry_path(line)?;
    }
    Ok(())
}

/// Validate zip entry paths and optional `unzip -Z` (zipinfo) output for symlinks before extraction.
pub fn validate_zip_listing(entries_out: &str, zipinfo_out: Option<&str>) -> Result<()> {
    if let Some(info) = zipinfo_out {
        for line in info.lines().map(str::trim) {
            if let Some(mode) = line.split_whitespace().next() {
                if mode.len() >= 10 && mode.starts_with('l') {
                    return Err(anyhow!(
                        "refusing zip archive containing symlink entry: '{line}'"
                    ));
                }
            }
        }
    }
    for line in entries_out.lines() {
        validate_archive_entry_path(line)?;
    }
    Ok(())
}

pub async fn extract_archive(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed to create extract dir {}", dest_dir.display()))?;
    tokio::time::timeout(
        EXTRACT_TIMEOUT,
        extract_archive_inner(archive_path, dest_dir),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "archive extraction timed out after {}s",
            EXTRACT_TIMEOUT.as_secs()
        )
    })?
}

#[cfg(unix)]
async fn run_unix_cmd_ok(bin: &str, args: &[&std::ffi::OsStr], label: &str) -> Result<String> {
    let out = tokio::process::Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("failed to run {label}"))?;
    if !out.status.success() {
        return Err(anyhow!(
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
async fn run_ps_cmd_ok(script: &str, label: &str) -> Result<String> {
    let mut cmd = tokio::process::Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .output()
        .await
        .with_context(|| format!("failed to run {label}"))?;
    if !out.status.success() {
        return Err(anyhow!(
            "{label} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn extract_archive_inner(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        let name = archive_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            let tv = run_unix_cmd_ok(
                "tar",
                &[OsStr::new("-tvzf"), archive_path.as_os_str()],
                "tar pre-listing",
            )
            .await?;
            let tz = run_unix_cmd_ok(
                "tar",
                &[OsStr::new("-tzf"), archive_path.as_os_str()],
                "tar path listing",
            )
            .await?;
            validate_tar_listing(&tv, &tz)?;
            run_unix_cmd_ok(
                "tar",
                &[
                    OsStr::new("-xzf"),
                    archive_path.as_os_str(),
                    OsStr::new("-C"),
                    dest_dir.as_os_str(),
                    OsStr::new("--no-same-owner"),
                    OsStr::new("--no-same-permissions"),
                ],
                "tar extraction",
            )
            .await?;
            return Ok(());
        }

        // Zip extraction on Unix: pre-list with `unzip -Z1`/`unzip -Z`, fallback to `python3` zipfile.
        if let Ok(entries) = run_unix_cmd_ok(
            "unzip",
            &[OsStr::new("-Z1"), archive_path.as_os_str()],
            "unzip -Z1",
        )
        .await
        {
            let info = run_unix_cmd_ok(
                "unzip",
                &[OsStr::new("-Z"), archive_path.as_os_str()],
                "unzip -Z",
            )
            .await
            .ok();
            validate_zip_listing(&entries, info.as_deref())?;
            run_unix_cmd_ok(
                "unzip",
                &[
                    OsStr::new("-oq"),
                    archive_path.as_os_str(),
                    OsStr::new("-d"),
                    dest_dir.as_os_str(),
                ],
                "zip extraction",
            )
            .await?;
            return Ok(());
        }

        let py_script = "import sys, zipfile, stat\nwith zipfile.ZipFile(sys.argv[1]) as z:\n for i in z.infolist():\n  if stat.S_ISLNK(i.external_attr >> 16):\n   sys.stderr.write('symlink: ' + i.filename + '\\n')\n   sys.exit(2)\n  print(i.filename)\n";
        let entries = run_unix_cmd_ok(
            "python3",
            &[
                OsStr::new("-c"),
                OsStr::new(py_script),
                archive_path.as_os_str(),
            ],
            "zip pre-listing",
        )
        .await?;
        validate_zip_listing(&entries, None)?;
        run_unix_cmd_ok(
            "python3",
            &[
                OsStr::new("-m"),
                OsStr::new("zipfile"),
                OsStr::new("-e"),
                archive_path.as_os_str(),
                dest_dir.as_os_str(),
            ],
            "zip extraction",
        )
        .await?;
        Ok(())
    }

    #[cfg(windows)]
    {
        let ps_escape = |p: &Path| p.to_string_lossy().replace('\'', "''");
        let list_str = format!(
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
             $z = [System.IO.Compression.ZipFile]::OpenRead('{}'); \
             try {{ foreach ($e in $z.Entries) {{ \
               if ((($e.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) {{ \
                 Write-Error ('symlink: ' + $e.FullName); exit 2 \
               }} \
               Write-Output $e.FullName \
             }} }} finally {{ $z.Dispose() }}",
            ps_escape(archive_path)
        );
        let entries = run_ps_cmd_ok(&list_str, "zip pre-listing").await?;
        validate_zip_listing(&entries, None)?;
        let cmd_str = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            ps_escape(archive_path),
            ps_escape(dest_dir)
        );
        run_ps_cmd_ok(&cmd_str, "Expand-Archive").await?;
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

/// Locate a regular file named `filename` directly under `dir` or one directory level deep,
/// verifying no symlinks or root escapes.
pub fn find_extracted_entry(dir: &Path, filename: &str) -> Option<PathBuf> {
    let root_canon = fs::canonicalize(dir).ok()?;
    let direct = dir.join(filename);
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
                let nested = p.join(filename);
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

pub fn find_extracted_binary(dir: &Path) -> Option<PathBuf> {
    let target_name = if cfg!(windows) {
        "mini-mcpd.exe"
    } else {
        "mini-mcpd"
    };
    find_extracted_entry(dir, target_name)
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

/// Only accept a configured extension directory if it already holds `manifest.json` or is an
/// empty directory — preventing misconfigured paths like `$HOME` or `/tmp` from being overwritten.
fn is_safe_extension_dir(p: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    if p.join("manifest.json").is_file() {
        return true;
    }
    fs::read_dir(p)
        .map(|mut it| it.next().is_none())
        .unwrap_or(false)
}

pub fn resolve_extension_dir(configured: Option<&str>) -> Option<PathBuf> {
    if let Some(dir) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(dir);
        if is_safe_extension_dir(&p) {
            return Some(p);
        }
        tracing::warn!(
            path = %p.display(),
            "Ignoring configured extension_dir (must contain manifest.json or be an empty directory)"
        );
        return None;
    }
    if let Ok(env_dir) = std::env::var("MINI_MCP_EXT_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_safe_extension_dir(&p) {
                return Some(p);
            }
            tracing::warn!(
                path = %p.display(),
                "Ignoring MINI_MCP_EXT_DIR (must contain manifest.json or be an empty directory)"
            );
            return None;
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

/// Stage the extracted extension into a sibling directory and swap atomically with `.bak` rollback,
/// removing any stale files left behind by older releases.
pub fn swap_extension_dir_atomic(src_root: &Path, ext_dir: &Path) -> Result<()> {
    let parent = ext_dir.parent().ok_or_else(|| {
        anyhow!(
            "extension directory {} has no parent directory",
            ext_dir.display()
        )
    })?;
    let dir_name = ext_dir
        .file_name()
        .ok_or_else(|| anyhow!("extension directory {} has no file name", ext_dir.display()))?;
    let name_str = dir_name.to_string_lossy();
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let sibling_stage = parent.join(format!(".{name_str}.new-{suffix}"));
    let backup_dir = parent.join(format!("{name_str}.bak"));

    if let Err(e) = copy_dir_recursive(src_root, &sibling_stage) {
        let _ = fs::remove_dir_all(&sibling_stage);
        return Err(e);
    }

    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }

    let had_existing = ext_dir.exists();
    if had_existing {
        if let Err(e) = fs::rename(ext_dir, &backup_dir) {
            let _ = fs::remove_dir_all(&sibling_stage);
            return Err(e).with_context(|| {
                format!(
                    "failed to move existing extension dir {} to backup {}",
                    ext_dir.display(),
                    backup_dir.display()
                )
            });
        }
    }

    if let Err(e) = fs::rename(&sibling_stage, ext_dir) {
        if had_existing && backup_dir.exists() {
            let _ = fs::rename(&backup_dir, ext_dir);
        }
        let _ = fs::remove_dir_all(&sibling_stage);
        return Err(e).with_context(|| {
            format!(
                "failed to swap staged extension dir {} into {}",
                sibling_stage.display(),
                ext_dir.display()
            )
        });
    }

    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    Ok(())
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
    let src_root = find_extracted_entry(&ext_stage, "manifest.json")
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .ok_or_else(|| anyhow!("extracted extension archive missing manifest.json"))?;

    swap_extension_dir_atomic(&src_root, &ext_dir)?;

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

#[cfg(unix)]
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

            // Non-systemd Unix CLI update: only restart if a daemon is actually running on this port.
            if !probe_local_health(port).await {
                return Ok(false);
            }
            if let Err(e) = spawn_detached_unix_restart(&current_exe, &[]) {
                tracing::warn!(error = %e, "Failed to spawn detached daemon after CLI update");
                if backup_path.exists() {
                    if let Err(rb_err) = fs::rename(&backup_path, &current_exe) {
                        tracing::error!(
                            error = %rb_err,
                            backup = %backup_path.display(),
                            target = %current_exe.display(),
                            "Rollback rename failed after detached restart failure"
                        );
                        return Err(anyhow!(
                            "{e}; rollback rename {} -> {} also failed: {rb_err}",
                            backup_path.display(),
                            current_exe.display()
                        ));
                    }
                }
                return Err(e);
            }
            let mut healthy = false;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if probe_local_health(port).await {
                    healthy = true;
                    break;
                }
            }
            if !healthy {
                if backup_path.exists() {
                    if let Err(rb_err) = fs::rename(&backup_path, &current_exe) {
                        tracing::error!(
                            error = %rb_err,
                            backup = %backup_path.display(),
                            target = %current_exe.display(),
                            "Rollback rename failed after post-update /health failure"
                        );
                        return Err(anyhow!(
                            "daemon failed /health check after CLI update; rollback rename {} -> {} also failed: {rb_err}",
                            backup_path.display(),
                            current_exe.display()
                        ));
                    }
                }
                return Err(anyhow!(
                    "daemon failed /health check after CLI update; rolled back to previous binary"
                ));
            }
            return Ok(true);
        }

        if std::env::var_os("INVOCATION_ID").is_none() {
            let args: Vec<String> = std::env::args().skip(1).collect();
            if let Err(e) = spawn_detached_unix_restart(&current_exe, &args) {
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
