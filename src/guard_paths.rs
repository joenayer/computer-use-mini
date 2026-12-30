//! Protected filesystem path normalization, symlink-safe canonicalization, and
//! `check_path_guard` (Unix + Windows). Split out of `src/guard.rs` so each guard
//! module stays compact and focused.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const PROTECTED_PATHS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/sbin", "/sys",
    "/usr", "/var",
];

const MAX_SYMLINK_HOPS: usize = 40;

/// Normalize a Windows drive path (e.g. `C:\Temp\..\Windows`, `\\?\C:\Windows`, `C:/Windows`)
/// into a lowercase forward-slash lexical form (`c:/windows`), or `None` if not a Windows drive path.
/// Strips Win32-ignored trailing dots and spaces from each non-`.`/non-`..` path component so
/// `C:\Windows.\System32` and `C:\Windows \System32` cannot evade protected-prefix matching.
pub(crate) fn normalize_windows_path(raw: &str) -> Option<String> {
    let replaced = raw.replace('\\', "/");
    let stripped = replaced
        .strip_prefix("//?/")
        .or_else(|| replaced.strip_prefix("//./"))
        .unwrap_or(&replaced);

    let bytes = stripped.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }

    let drive = (bytes[0] as char).to_ascii_lowercase();
    let rest = &stripped[2..];
    let mut segs: Vec<String> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segs.pop();
            continue;
        }
        let cleaned = seg.trim_end_matches(['.', ' ']);
        if cleaned.is_empty() {
            continue;
        }
        segs.push(cleaned.to_ascii_lowercase());
    }

    if segs.is_empty() {
        Some(format!("{drive}:"))
    } else {
        Some(format!("{drive}:/{}", segs.join("/")))
    }
}

pub(crate) fn is_protected_windows_path(raw: &str) -> Option<&'static str> {
    let norm = normalize_windows_path(raw)?;
    const PROTECTED_WINDOWS_PATHS: &[&str] = &[
        "c:",
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
        "c:/programdata",
        "c:/system volume information",
    ];
    for &wprot in PROTECTED_WINDOWS_PATHS {
        let hit = if wprot == "c:" {
            norm == "c:" || norm == "c:/*"
        } else {
            norm == wprot || norm.starts_with(&format!("{wprot}/"))
        };
        if hit {
            return Some(wprot);
        }
    }
    // Mirror Unix /home and /home/* root protection for Windows user-home roots
    if norm == "c:/users" {
        return Some("c:/users");
    }
    if let Some(rest) = norm.strip_prefix("c:/users/") {
        let user_root = !rest.is_empty() && !rest.contains('/');
        let user_wildcard = rest
            .strip_suffix("/*")
            .is_some_and(|u| !u.is_empty() && !u.contains('/'));
        if user_root || user_wildcard {
            return Some("c:/users/*");
        }
    }
    None
}

// Commands can use Unix path syntax even when the server runs on Windows.
pub(super) fn normalize_unix_target(path: &str) -> String {
    let mut segments = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    format!("/{}", segments.join("/")).to_ascii_lowercase()
}

pub(super) fn is_protected_target_arg(arg: &str) -> bool {
    let unquoted = arg.trim_matches(|c| c == '\'' || c == '"');
    if !unquoted.starts_with('/') {
        return false;
    }
    let effective = normalize_unix_target(unquoted);

    if effective == "/var/tmp" || effective.starts_with("/var/tmp/") {
        return false;
    }
    if effective == "/" || effective == "/*" || effective == "/home" || effective == "/home/*" {
        return true;
    }
    PROTECTED_PATHS.iter().any(|&prot| {
        prot != "/" && (effective == prot || effective.starts_with(&format!("{prot}/")))
    })
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut norm = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => norm.push(p.as_os_str()),
            Component::RootDir => norm.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            Component::Normal(seg) => norm.push(seg),
        }
    }
    if norm.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        norm
    }
}

/// Canonicalize a path even if leaf components or symlink targets do not exist yet.
/// Resolves symlinks incrementally via `symlink_metadata` + `read_link` (up to `MAX_SYMLINK_HOPS`)
/// BEFORE collapsing subsequent `..` segments, matching POSIX kernel path resolution so
/// `/tmp/symlink_to_etc_subdir/../passwd` resolves to `/etc/passwd` instead of `/tmp/passwd`.
/// Fails closed if a symlink loop, excessive symlink depth, or unreadable symlink is detected.
pub(crate) fn resolve_canonical_path(raw: &str) -> Result<PathBuf, &'static str> {
    let raw_path = PathBuf::from(raw);
    let abs = if raw_path.is_absolute() {
        raw_path
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(raw_path)
    };

    let mut remaining: VecDeque<OsString> = VecDeque::new();
    let mut resolved = PathBuf::new();

    for comp in abs.components() {
        match comp {
            Component::RootDir => resolved.push(comp.as_os_str()),
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => remaining.push_back(OsString::from("..")),
            Component::Normal(seg) => remaining.push_back(seg.to_os_string()),
        }
    }

    let mut hops = 0usize;
    while let Some(seg) = remaining.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            resolved.pop();
            continue;
        }

        let candidate = resolved.join(&seg);
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            let link_target = if meta.file_type().is_symlink() {
                if hops >= MAX_SYMLINK_HOPS {
                    return Err("symlink loop or excessive symlink depth");
                }
                Some(fs::read_link(&candidate).map_err(|_| "unreadable symlink")?)
            } else {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        if hops >= MAX_SYMLINK_HOPS {
                            return Err("symlink loop or excessive symlink depth");
                        }
                        match fs::read_link(&candidate) {
                            Ok(target) => Some(target),
                            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => None,
                            Err(_) => return Err("unreadable reparse point"),
                        }
                    } else {
                        None
                    }
                }
                #[cfg(not(windows))]
                {
                    None
                }
            };
            if let Some(target) = link_target {
                if hops >= MAX_SYMLINK_HOPS {
                    return Err("symlink loop or excessive symlink depth");
                }
                hops += 1;
                if target.is_absolute() {
                    resolved = PathBuf::new();
                }
                let mut target_segs: Vec<OsString> = Vec::new();
                for c in target.components() {
                    match c {
                        Component::CurDir => {}
                        Component::Prefix(p) => {
                            if target.is_absolute() {
                                resolved.push(p.as_os_str());
                            } else {
                                target_segs.push(p.as_os_str().to_os_string());
                            }
                        }
                        Component::RootDir => {
                            if target.is_absolute() {
                                resolved.push(c.as_os_str());
                            }
                        }
                        Component::ParentDir => target_segs.push(OsString::from("..")),
                        Component::Normal(s) => target_segs.push(s.to_os_string()),
                    }
                }
                for s in target_segs.into_iter().rev() {
                    remaining.push_front(s);
                }
                continue;
            }
        }
        resolved = candidate;
    }

    Ok(lexical_normalize(&resolved))
}

/// Checks if a file delete/overwrite/edit targets a protected system path or subtree
/// (e.g., `/etc`, `/etc/fstab`, or a symlink resolving into `/etc`).
pub fn check_path_guard(path: &str, confirm_destructive: bool) -> Option<String> {
    if confirm_destructive {
        return None;
    }

    if path.contains('\0') {
        return Some(
            "Protected Path Guard: refusing destructive operation on path containing a NUL byte. Pass confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    // Windows protected system prefixes (case-insensitive, slash & `..` normalized, `\\?\` aware)
    if let Some(wprot) = is_protected_windows_path(path) {
        return Some(format!(
            "Protected Path Guard: refusing destructive operation on '{path}' (protected Windows prefix: '{wprot}'). Pass confirm_destructive=true if intentional."
        ));
    }

    let resolved = match resolve_canonical_path(path) {
        Ok(p) => p,
        Err(reason) => {
            return Some(format!(
                "Protected Path Guard: refusing destructive operation on '{path}' ({reason}). Pass confirm_destructive=true if intentional."
            ));
        }
    };
    let resolved_str = resolved.to_string_lossy();

    // Re-check Windows protected system prefixes AFTER symlink/junction canonicalization
    if let Some(wprot) = is_protected_windows_path(&resolved_str) {
        return Some(format!(
            "Protected Path Guard: refusing destructive operation on '{path}' (resolved: '{resolved_str}', protected Windows prefix: '{wprot}'). Pass confirm_destructive=true if intentional."
        ));
    }

    // A Windows root-relative path gains a drive during canonicalization.
    #[cfg(windows)]
    let resolved_str = if Path::new(path).has_root() && !Path::new(path).is_absolute() {
        normalize_windows_path(&resolved_str)
            .map_or_else(|| resolved_str.replace('\\', "/"), |p| p[2..].to_owned())
            .into()
    } else {
        resolved_str
    };
    let trimmed = resolved_str.trim_end_matches('/');
    let normalized = if trimmed.is_empty() { "/" } else { trimmed };
    let normalized_lower = normalized.to_ascii_lowercase();

    // Explicitly permit /var/tmp as a standard user scratch directory
    if normalized_lower == "/var/tmp" || normalized_lower.starts_with("/var/tmp/") {
        return None;
    }

    for &prot in PROTECTED_PATHS {
        let hit = if prot == "/" {
            normalized_lower == "/"
        } else {
            normalized_lower == prot || normalized_lower.starts_with(&format!("{prot}/"))
        };
        if hit {
            return Some(format!(
                "Protected Path Guard: refusing destructive operation on '{path}' (resolved: '{normalized}', protected prefix: '{prot}'). Pass confirm_destructive=true if intentional."
            ));
        }
    }
    None
}
