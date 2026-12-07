use chrono::Utc;
use regex::Regex;
use serde_json::{json, Value};
use std::fs::{self, create_dir_all, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::OnceLock;

pub const PROTECTED_SERVICES: &[&str] = &[
    "cloudflared",
    "cloudflared-mini-mcp",
    "cloudflared-tunnel",
    "tailscaled",
    "mcp-gateway",
    "mcp-cua",
    "mini-mcpd",
    "ydotoold",
    "ydotoold-mcp",
    "sshd",
    "ssh",
    "docker",
    "containerd",
];

pub const PROTECTED_PATHS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
];

fn audit_log_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".to_string());
    let dir = PathBuf::from(home).join("computer-use-mini").join("logs");
    let _ = create_dir_all(&dir);
    dir.join("audit.jsonl")
}

fn audit_sender() -> &'static Sender<String> {
    static TX: OnceLock<Sender<String>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<String>();
        let path = audit_log_path();
        std::thread::Builder::new()
            .name("audit-writer".into())
            .spawn(move || {
                while let Ok(line) = rx.recv() {
                    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
                        let _ = writeln!(f, "{line}");
                    }
                }
            })
            .ok();
        tx
    })
}

/// Non-blocking audit logger — pushes JSONL line to a dedicated background writer thread.
pub fn log_audit(action: &str, details: Value) {
    let entry = json!({
        "ts": Utc::now().to_rfc3339(),
        "action": action,
        "details": details,
    });
    let _ = audit_sender().send(entry.to_string());
}

/// Normalize a command string to defeat trivial wrapper evasions
/// (e.g. `/usr/bin/systemctl`, `env rm -rf /`, `command docker stop`).
fn normalize_command(cmd: &str) -> String {
    static BIN_PREFIX_RE: OnceLock<Regex> = OnceLock::new();
    let re = BIN_PREFIX_RE
        .get_or_init(|| Regex::new(r"(?i)(/(?:usr/)?(?:s?bin)/)").unwrap());
    let stripped = re.replace_all(cmd, "");
    stripped.into_owned()
}

/// Checks if a shell command hits protected infrastructure or catastrophic ops.
/// Returns `Some(reason)` if blocked unless `confirm_destructive: true`.
pub fn check_command_guard(cmd: &str, confirm_destructive: bool) -> Option<String> {
    if confirm_destructive {
        return None;
    }

    let normalized = normalize_command(cmd);

    static CATASTROPHIC_RE: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let rules = CATASTROPHIC_RE.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?i)\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\s+(/(\s|$)|/\*|/boot\b|/etc\b|/usr\b|/var\b|/home(\s|$))").unwrap(),
                "Destructive recursive delete targeting a critical system path",
            ),
            (
                Regex::new(r"(?i)\bfind\s+(/(\s|$)|/boot\b|/etc\b|/usr\b|/var\b|/home(\s|$))[^\n]*\s-delete\b").unwrap(),
                "Destructive find -delete targeting a critical system path",
            ),
            (
                Regex::new(r"(?i)\b(mkfs(\.[a-z0-9]+)?|wipefs|fdisk|parted|gdisk)\b").unwrap(),
                "Disk partitioning or filesystem formatting command",
            ),
            (
                Regex::new(r"(?i)\bdd\b[^\n]*\bof=/dev/(sd|nvme|vd|hd|loop)").unwrap(),
                "Raw block-device write via dd",
            ),
            (
                Regex::new(r"(?i)\b(shutdown|reboot|poweroff|halt|init\s+[06])\b").unwrap(),
                "System shutdown or reboot command",
            ),
            (
                Regex::new(r"(?i)\b(iptables|nft|ufw)\b[^\n]*\b(flush|reset|-F|disable)\b").unwrap(),
                "Firewall flush or reset command",
            ),
            (
                Regex::new(r"(?i)\bdocker\s+(stop|kill|rm|compose\s+down|system\s+prune)\b").unwrap(),
                "Docker container stop/removal on shared infrastructure",
            ),
            (
                Regex::new(r"(?i)\bsystemctl\b[^\n]*\b(stop|disable|mask|kill)\b").unwrap(),
                "Systemd service stop/disable/mask on shared infrastructure",
            ),
        ]
    });

    for (re, reason) in rules {
        if re.is_match(cmd) || re.is_match(&normalized) {
            return Some(format!(
                "Protected Infrastructure Guard blocked this command: {reason}. Review the command and re-run with confirm_destructive=true if intentional."
            ));
        }
    }

    let lower = normalized.to_lowercase();
    if lower.contains("kill ") || lower.contains("pkill ") || lower.contains("killall ") {
        for svc in PROTECTED_SERVICES {
            if lower.contains(svc) {
                return Some(format!(
                    "Protected Infrastructure Guard: command appears to target protected service '{svc}'. Re-run with confirm_destructive=true if intentional."
                ));
            }
        }
    }

    None
}

/// Canonicalize a path even if leaf components do not exist yet,
/// resolving symlinks on the deepest existing ancestor to defeat symlink escapes.
fn resolve_canonical_path(raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if let Ok(canon) = fs::canonicalize(&path) {
        return canon;
    }

    // Walk up until we find an existing ancestor, canonicalize it, then push remaining components.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor: &Path = path.as_path();
    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        match cursor.parent() {
            Some(p) if !p.as_os_str().is_empty() => cursor = p,
            _ => break,
        }
    }

    let mut base = fs::canonicalize(cursor).unwrap_or_else(|_| {
        // Lexically normalize if no ancestor could be canonicalized
        let mut norm = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::ParentDir => {
                    norm.pop();
                }
                Component::CurDir => {}
                other => norm.push(other.as_os_str()),
            }
        }
        norm
    });

    if cursor.exists() {
        for seg in tail.into_iter().rev() {
            base.push(seg);
        }
    }
    base
}

/// Checks if a file delete/overwrite/edit targets a protected system path or subtree
/// (e.g., `/etc`, `/etc/fstab`, or a symlink resolving into `/etc`).
pub fn check_path_guard(path: &str, confirm_destructive: bool) -> Option<String> {
    if confirm_destructive {
        return None;
    }

    let resolved = resolve_canonical_path(path);
    let resolved_str = resolved.to_string_lossy();
    let trimmed = resolved_str.trim_end_matches('/');
    let normalized = if trimmed.is_empty() { "/" } else { trimmed };

    // Explicitly permit /var/tmp as a standard user scratch directory
    if normalized == "/var/tmp" || normalized.starts_with("/var/tmp/") {
        return None;
    }

    for &prot in PROTECTED_PATHS {
        let hit = if prot == "/" {
            normalized == "/"
        } else {
            normalized == prot || normalized.starts_with(&format!("{prot}/"))
        };
        if hit {
            return Some(format!(
                "Protected Path Guard: refusing destructive operation on '{path}' (resolved: '{normalized}', protected prefix: '{prot}'). Pass confirm_destructive=true if intentional."
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_direct_and_evasion_commands() {
        assert!(check_command_guard("rm -rf /", false).is_some());
        assert!(check_command_guard("/usr/bin/systemctl stop cloudflared", false).is_some());
        assert!(check_command_guard("env /bin/rm -rf /etc", false).is_some());
        assert!(check_command_guard("find /etc -delete", false).is_some());
        assert!(check_command_guard("pkill tailscaled", false).is_some());
        assert!(check_command_guard("echo hello", false).is_none());
        assert!(check_command_guard("rm -rf /", true).is_none());
    }

    #[test]
    fn blocks_protected_prefixes_and_allows_tmp() {
        assert!(check_path_guard("/", false).is_some());
        assert!(check_path_guard("/etc", false).is_some());
        assert!(check_path_guard("/etc/fstab", false).is_some());
        assert!(check_path_guard("/etc/systemd/system/new.service", false).is_some());
        assert!(check_path_guard("/var/tmp/scratch.txt", false).is_none());
        assert!(check_path_guard("/tmp/scratch.txt", false).is_none());
        assert!(check_path_guard("/etc/fstab", true).is_none());
    }
}
