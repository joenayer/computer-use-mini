//! Fail-closed, bounded, symlink-safe I/O for daemon secret-path, capability URL,
//! and custom portal icon files.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

/// Maximum permitted size for `mcp-url.txt` and `secret-path` (16 KiB).
pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 16 * 1024;
/// Maximum permitted size for custom `icon.png` (512 KiB).
pub(crate) const MAX_ICON_FILE_BYTES: u64 = 512 * 1024;

// Platform-specific O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK flags to prevent
// symlink following, descriptor leakage, and FIFO open hangs.
#[cfg(target_os = "macos")]
const UNIX_NOFOLLOW_FLAGS: i32 = 0x0100 | 0x0100_0000 | 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o400000 | 0o2000000 | 0o4000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o100000 | 0o2000000 | 0o4000;

// Platform-specific O_NOFOLLOW | O_CLOEXEC for atomic temp-file creation.
#[cfg(target_os = "macos")]
const UNIX_CREATE_FLAGS: i32 = 0x0100 | 0x0100_0000;
#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
const UNIX_CREATE_FLAGS: i32 = 0o400000 | 0o2000000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const UNIX_CREATE_FLAGS: i32 = 0o100000 | 0o2000000;

#[cfg(target_os = "macos")]
const UNIX_ELOOP: i32 = 62;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
const UNIX_ELOOP: i32 = 40;

fn validate_regular_meta(meta: &fs::Metadata, max_bytes: u64) -> io::Result<()> {
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing to follow symlink",
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} byte limit"),
        ));
    }
    Ok(())
}

/// Open `path` without following symlinks or blocking on FIFOs, verify post-open
/// regular-file metadata, and read at most `max_bytes` bytes.
pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    validate_regular_meta(&meta, max_bytes)?;

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_NOFOLLOW_FLAGS);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        #[cfg(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
            )
        ))]
        Err(e) if e.raw_os_error() == Some(UNIX_ELOOP) => {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "refusing to follow symlink",
            ));
        }
        Err(e) => return Err(e),
    };

    let fmeta = file.metadata()?;
    validate_regular_meta(&fmeta, max_bytes)?;

    let cap = usize::try_from(fmeta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} byte limit"),
        ));
    }
    Ok(buf)
}

/// Safe bounded UTF-8 file read (never leaks file bytes in error strings).
pub(crate) fn read_bounded_regular_utf8(path: &Path, max_bytes: u64) -> io::Result<String> {
    let bytes = read_bounded_regular_file(path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "file is not valid UTF-8"))
}

pub(crate) fn normalize_secret_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') {
        Some(trimmed.to_string())
    } else {
        Some(format!("/{trimmed}"))
    }
}

/// Split a full capability URL such as `https://host/prefix/mcp-abc` into
/// `(base_url, secret_path)` without ever splitting inside the `http(s)://` scheme.
pub(crate) fn split_capability_url(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let scheme_pos = trimmed.find("://")?;
    let scheme = &trimmed[..scheme_pos];
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let after_scheme = scheme_pos + 3;
    let rel_slash = trimmed[after_scheme..].rfind('/')?;
    let slash_idx = after_scheme + rel_slash;
    let base = &trimmed[..slash_idx];
    let seg = &trimmed[slash_idx + 1..];
    if base.len() <= after_scheme || seg.is_empty() {
        return None;
    }
    Some((base.to_string(), format!("/{seg}")))
}

fn ensure_target_safe_to_replace(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "refusing to overwrite symlink or non-regular file",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn persist_secret_path_atomic(path: &Path, secret: &str) -> io::Result<()> {
    ensure_target_safe_to_replace(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
            )
        ))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_CREATE_FLAGS);
        }
        let mut f = opts.open(&tmp)?;
        if let Err(e) = f
            .write_all(format!("{secret}\n").as_bytes())
            .and_then(|()| f.sync_all())
        {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = ensure_target_safe_to_replace(path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

pub(crate) fn read_secret_path_from(
    env_val: Option<&str>,
    url_file: &Path,
    persisted_secret_file: &Path,
) -> String {
    if let Some(raw) = env_val {
        if let Some(norm) = normalize_secret_path(raw) {
            return norm;
        }
    }
    match read_bounded_regular_utf8(url_file, MAX_SECRET_FILE_BYTES) {
        Ok(content) => {
            if let Some((_, seg)) = split_capability_url(&content) {
                return seg;
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(
                path = %url_file.display(),
                error_kind = ?e.kind(),
                "Ignoring unsafe or unreadable capability URL file"
            );
        }
    }
    match read_bounded_regular_utf8(persisted_secret_file, MAX_SECRET_FILE_BYTES) {
        Ok(content) => {
            if let Some(norm) = normalize_secret_path(&content) {
                return norm;
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(
                path = %persisted_secret_file.display(),
                error_kind = ?e.kind(),
                "Ignoring unsafe or unreadable persisted secret-path file"
            );
        }
    }
    let generated = crate::policy::generate_secret_path();
    if let Err(e) = persist_secret_path_atomic(persisted_secret_file, &generated) {
        if let Ok(content) = read_bounded_regular_utf8(persisted_secret_file, MAX_SECRET_FILE_BYTES)
        {
            if let Some(norm) = normalize_secret_path(&content) {
                return norm;
            }
        }
        tracing::warn!(
            path = %persisted_secret_file.display(),
            error_kind = ?e.kind(),
            "Failed to persist generated secret path; using ephemeral secret path for this run"
        );
    }
    generated
}

pub(crate) fn resolve_base_url_from(
    public_url_env: Option<&str>,
    url_file: &Path,
    host: &str,
    port: u16,
) -> String {
    if let Some(pub_url) = public_url_env {
        let trimmed = pub_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    match read_bounded_regular_utf8(url_file, MAX_SECRET_FILE_BYTES) {
        Ok(content) => {
            if let Some((base, _)) = split_capability_url(&content) {
                return base;
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(
                path = %url_file.display(),
                error_kind = ?e.kind(),
                "Ignoring unsafe or unreadable capability URL file when resolving base URL"
            );
        }
    }
    format!("http://{host}:{port}")
}

pub(crate) fn read_icon_file_safe(path: &Path) -> Option<Vec<u8>> {
    match read_bounded_regular_file(path, MAX_ICON_FILE_BYTES) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error_kind = ?e.kind(),
                "Ignoring unsafe or oversized custom icon.png; falling back to embedded icon"
            );
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecretFilesAudit {
    pub warnings: Vec<String>,
    pub summary: String,
}

fn inspect_secret_file(
    path: &Path,
    label: &str,
    expect_url: bool,
) -> Result<Option<(String, bool)>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "{label} ({}) metadata could not be read ({:?})",
                path.display(),
                e.kind()
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{label} ({}) is a symlink — mini-mcpd refuses symlinks and would silently rotate your MCP URL on restart; replace it with a 0600 regular file",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} ({}) is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "{label} ({}) exceeds {} byte limit",
            path.display(),
            MAX_SECRET_FILE_BYTES
        ));
    }
    let content = read_bounded_regular_utf8(path, MAX_SECRET_FILE_BYTES).map_err(|e| {
        format!(
            "{label} ({}) could not be read safely ({:?})",
            path.display(),
            e.kind()
        )
    })?;
    let seg = if expect_url {
        split_capability_url(&content)
            .map(|(_, seg)| seg)
            .ok_or_else(|| {
                format!(
                    "{label} ({}) does not contain a valid http(s)://.../secret-path URL",
                    path.display()
                )
            })?
    } else {
        normalize_secret_path(&content)
            .ok_or_else(|| format!("{label} ({}) is empty or invalid", path.display()))?
    };

    #[cfg(unix)]
    let permissive = {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o077) != 0
    };
    #[cfg(not(unix))]
    let permissive = false;

    Ok(Some((seg, permissive)))
}

/// Audit `mcp-url.txt` and `secret-path` without following symlinks or leaking secret bytes.
/// Returns `Err(errors)` if any existing file is unsafe/unreadable/invalid (which would cause
/// silent secret-path rotation on restart).
pub(crate) fn audit_secret_files(
    url_file: &Path,
    persisted_secret_file: &Path,
) -> Result<SecretFilesAudit, Vec<String>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let url_res = match inspect_secret_file(url_file, "mcp-url.txt", true) {
        Ok(v) => v,
        Err(e) => {
            errors.push(e);
            None
        }
    };
    let persisted_res = match inspect_secret_file(persisted_secret_file, "secret-path", false) {
        Ok(v) => v,
        Err(e) => {
            errors.push(e);
            None
        }
    };

    if !errors.is_empty() {
        return Err(errors);
    }

    if let Some((_, true)) = &url_res {
        warnings.push(format!(
            "mcp-url.txt ({}) is group/world-accessible (recommend chmod 0600)",
            url_file.display()
        ));
    }
    if let Some((_, true)) = &persisted_res {
        warnings.push(format!(
            "secret-path ({}) is group/world-accessible (recommend chmod 0600)",
            persisted_secret_file.display()
        ));
    }
    if let (Some((u_seg, _)), Some((p_seg, _))) = (&url_res, &persisted_res) {
        if u_seg != p_seg {
            warnings.push(
                "mcp-url.txt and secret-path contain different secret paths (mcp-url.txt takes precedence; remove stale secret-path to avoid drift)"
                    .to_string(),
            );
        }
    }

    let summary = match (&url_res, &persisted_res) {
        (Some(_), Some(_)) => "mcp-url.txt and secret-path valid (regular files)".to_string(),
        (Some(_), None) => "mcp-url.txt valid (regular file)".to_string(),
        (None, Some(_)) => "secret-path valid (regular file)".to_string(),
        (None, None) => {
            "no secret files yet (fresh install; 0600 secret-path will be generated on first start)"
                .to_string()
        }
    };

    Ok(SecretFilesAudit { warnings, summary })
}

/// Fail-closed pre-flight check invoked by the self-updater before swapping the binary
/// or restarting the daemon, preventing silent secret-path rotation and client 404 lockouts.
pub(crate) fn check_secret_files_preflight(
    url_file: &Path,
    persisted_secret_file: &Path,
) -> Result<SecretFilesAudit, String> {
    audit_secret_files(url_file, persisted_secret_file).map_err(|errs| {
        format!(
            "Aborting update before restart to prevent silent MCP URL rotation: {}",
            errs.join("; ")
        )
    })
}
