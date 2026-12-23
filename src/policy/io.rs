//! Fail-closed, bounded, symlink-safe I/O for reading `policy.json`.

use super::PolicyConfig;
use anyhow::{anyhow, bail, Result};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

/// Maximum permitted size for `policy.json` (512 KiB).
pub(crate) const MAX_POLICY_FILE_BYTES: u64 = 512 * 1024;
const MAX_POLICY_FILE_KIB: u64 = MAX_POLICY_FILE_BYTES / 1024;

// Platform-specific O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK flags to prevent
// symlink following, descriptor leakage, and FIFO open hangs.
#[cfg(target_os = "macos")]
const UNIX_NOFOLLOW_FLAGS: i32 = 0x0100 | 0x0100_0000 | 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o400000 | 0o2000000 | 0o4000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o100000 | 0o2000000 | 0o4000;

#[cfg(target_os = "macos")]
const UNIX_ELOOP: i32 = 62;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
const UNIX_ELOOP: i32 = 40;

#[derive(Debug, Clone)]
pub(crate) enum PolicyFileState {
    Missing,
    Loaded(Box<PolicyConfig>),
}

fn validate_regular_meta(meta: &fs::Metadata) -> Result<()> {
    if meta.file_type().is_symlink() {
        bail!("policy file must not be a symlink");
    }
    if !meta.file_type().is_file() {
        bail!("policy file must be a regular file");
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        bail!(
            "policy file exceeds {MAX_POLICY_FILE_KIB} KiB limit ({} bytes)",
            meta.len()
        );
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> Result<Option<(fs::File, u64)>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => bail!("failed to inspect policy file: {}", e.kind()),
    };
    validate_regular_meta(&meta)?;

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
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
            )
        ))]
        Err(e) if e.raw_os_error() == Some(UNIX_ELOOP) => {
            bail!("policy file must not be a symlink");
        }
        Err(e) => bail!("failed to open policy file: {}", e.kind()),
    };

    let fmeta = file
        .metadata()
        .map_err(|e| anyhow!("failed to inspect opened policy file: {}", e.kind()))?;
    validate_regular_meta(&fmeta)?;

    Ok(Some((file, fmeta.len())))
}

/// Strictly reads and validates `policy.json` without following symlinks,
/// hanging on FIFOs, reading past `MAX_POLICY_FILE_BYTES`, accepting non-object
/// JSON roots (such as `[]`), accepting duplicate struct keys, or leaking raw
/// file content in error messages.
pub(crate) fn read_policy_file_strict(path: &Path) -> Result<PolicyFileState> {
    let Some((file, expected_len)) = open_regular_nofollow(path)? else {
        return Ok(PolicyFileState::Missing);
    };

    let cap = usize::try_from(expected_len.min(MAX_POLICY_FILE_BYTES)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| anyhow!("failed to read policy file: {}", e.kind()))?;
    if (buf.len() as u64) > MAX_POLICY_FILE_BYTES {
        bail!("policy file exceeds {MAX_POLICY_FILE_KIB} KiB limit");
    }

    let raw_val: serde_json::Value = serde_json::from_slice(&buf).map_err(|e| {
        anyhow!(
            "policy file contains invalid JSON (line {}, col {})",
            e.line(),
            e.column()
        )
    })?;
    if !raw_val.is_object() {
        bail!("policy file root must be a JSON object");
    }

    // Deserialize directly from `&buf` (not `raw_val`) so serde's derived
    // struct deserializer rejects duplicate JSON keys and reports real line/col.
    let cfg: PolicyConfig = serde_json::from_slice(&buf).map_err(|e| {
        anyhow!(
            "policy file has invalid schema (line {}, col {}, category: {:?})",
            e.line(),
            e.column(),
            e.classify()
        )
    })?;
    Ok(PolicyFileState::Loaded(Box::new(cfg)))
}
