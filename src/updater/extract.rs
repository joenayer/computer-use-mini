use crate::guard;
use crate::updater::github::{download_asset, verify_sha256, ReleaseInfo};
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

pub const EXTENSION_ASSET_NAME: &str = "computer-use-mini-chrome-extension.zip";

const EXTRACT_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

pub(super) fn ensure_within_root(root_canon: &Path, candidate: &Path) -> Result<PathBuf> {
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
    #[cfg(windows)]
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        candidates.push(
            PathBuf::from(local_app_data)
                .join("computer-use-mini")
                .join("extension"),
        );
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

    if let Err(e) = copy_dir_recursive(src_root, &sibling_stage) {
        let _ = fs::remove_dir_all(&sibling_stage);
        return Err(e);
    }

    let mut backup_dir = parent.join(format!("{name_str}.bak"));
    if backup_dir.exists() && fs::remove_dir_all(&backup_dir).is_err() {
        backup_dir = parent.join(format!("{name_str}.bak-{suffix}"));
    }

    let had_existing = ext_dir.exists();
    if had_existing {
        let mut last_err = None;
        let max_attempts = if cfg!(windows) { 5 } else { 1 };
        for attempt in 0..max_attempts {
            match fs::rename(ext_dir, &backup_dir) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt + 1 < max_attempts {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }
        if let Some(e) = last_err {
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
    crate::fs_ops::atomic_write(&zip_path, &bytes)?;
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
    let _ = crate::fs_ops::atomic_write(&marker, format!("{}\n", release.tag_name).as_bytes());
    Ok(true)
}
