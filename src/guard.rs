use regex::Regex;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, create_dir_all, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;
use std::time::Duration;

pub const PROTECTED_SERVICES: &[&str] = &[
    "cloudflared",
    "cloudflared-tunnel",
    "tailscaled",
    "mcp-cua",
    "mini-mcpd",
    "ydotoold",
    "sshd",
    "ssh",
    "docker",
    "containerd",
    "systemd-journald",
    "networkmanager",
];

pub const PROTECTED_PATHS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/sbin", "/sys",
    "/usr", "/var",
];

const AUDIT_CHANNEL_CAPACITY: usize = 4096;
const AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 40;

enum AuditMsg {
    Line(String),
    Flush(SyncSender<()>),
}

static AUDIT_TX: OnceLock<SyncSender<AuditMsg>> = OnceLock::new();

pub fn user_home_dir() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

pub fn protected_lists() -> (Vec<String>, Vec<String>) {
    (
        PROTECTED_PATHS.iter().map(|s| (*s).to_string()).collect(),
        PROTECTED_SERVICES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    )
}

pub fn audit_log_path() -> PathBuf {
    let dir = std::env::var("MINI_MCP_LOG_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            user_home_dir()
                .join(".config")
                .join("computer-use-mini")
                .join("logs")
        });
    let _ = create_dir_all(&dir);
    dir.join("audit.jsonl")
}

fn open_audit_writer(path: &Path) -> Option<(BufWriter<File>, u64)> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).ok()?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Some((BufWriter::new(file), size))
}

fn audit_sender() -> &'static SyncSender<AuditMsg> {
    AUDIT_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_CHANNEL_CAPACITY);
        let path = audit_log_path();
        std::thread::Builder::new()
            .name("audit-writer".into())
            .spawn(move || {
                let mut writer_state = open_audit_writer(&path);
                while let Ok(msg) = rx.recv() {
                    match msg {
                        AuditMsg::Line(line) => {
                            if let Some((_, size)) = writer_state.as_ref() {
                                if *size > AUDIT_MAX_BYTES {
                                    if let Some((mut w, _)) = writer_state.take() {
                                        let _ = w.flush();
                                    }
                                    let rotated = path.with_extension("jsonl.1");
                                    let _ = fs::rename(&path, &rotated);
                                }
                            }
                            if writer_state.is_none() {
                                writer_state = open_audit_writer(&path);
                            }
                            if let Some((ref mut w, ref mut size)) = writer_state {
                                if writeln!(w, "{line}").is_ok() {
                                    *size = size.saturating_add(line.len() as u64 + 1);
                                    let _ = w.flush();
                                } else {
                                    writer_state = None;
                                }
                            }
                        }
                        AuditMsg::Flush(ack) => {
                            if let Some((ref mut w, _)) = writer_state {
                                let _ = w.flush();
                                let _ = w.get_ref().sync_data();
                            }
                            let _ = ack.send(());
                        }
                    }
                }
                if let Some((mut w, _)) = writer_state {
                    let _ = w.flush();
                    let _ = w.get_ref().sync_data();
                }
            })
            .ok();
        tx
    })
}

tokio::task_local! {
    static AUDIT_AGENT_ID: String;
}

/// Run an async MCP tool dispatch with `agent_id` attributed to all `log_audit` calls on this task.
pub async fn with_audit_agent<F: std::future::Future>(agent_id: String, fut: F) -> F::Output {
    AUDIT_AGENT_ID.scope(agent_id, fut).await
}

/// Non-blocking audit logger — pushes JSONL line to a dedicated background writer thread.
pub fn log_audit(action: &str, details: Value) {
    let agent_id = AUDIT_AGENT_ID.try_with(|id| id.clone()).ok();
    let mut entry = json!({
        "ts": crate::time_util::now_rfc3339(),
        "action": action,
        "details": details,
    });
    if let Some(aid) = agent_id {
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("agent_id".to_string(), Value::String(aid));
        }
    }
    let _ = audit_sender().try_send(AuditMsg::Line(entry.to_string()));
}

/// Flush and sync all queued audit log entries to disk (for graceful shutdown).
pub fn flush_audit() {
    if let Some(tx) = AUDIT_TX.get() {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        if tx.send(AuditMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        }
    }
}

/// Normalize a command string to defeat trivial wrapper and quoting evasions
/// (e.g. `\\\n` continuations, `'r'm`, `\rm`, `/usr/bin/systemctl`, `env /bin/rm -rf /`).
fn normalize_command(cmd: &str) -> String {
    static LINE_CONT_RE: OnceLock<Regex> = OnceLock::new();
    static QUOTE_BS_RE: OnceLock<Regex> = OnceLock::new();
    static BIN_PREFIX_RE: OnceLock<Regex> = OnceLock::new();

    let line_cont_re = LINE_CONT_RE.get_or_init(|| Regex::new(r"\\\r?\n").unwrap());
    let quote_bs_re = QUOTE_BS_RE.get_or_init(|| Regex::new(r#"['"\\]"#).unwrap());
    let bin_prefix_re = BIN_PREFIX_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(^|[;&|(`{\s])/(?:usr/)?(?:s?bin)/(rm|find|mkfs(?:\.[a-z0-9]+)?|wipefs|fdisk|parted|gdisk|dd|shutdown|reboot|poweroff|halt|init|iptables|nft|ufw|docker|systemctl|kill|pkill|killall|sh|bash|dash|zsh|python3?|perl|ruby|node|php|xargs|env|sudo|command)\b",
        )
        .unwrap()
    });

    let joined = line_cont_re.replace_all(cmd, "");
    let unquoted = quote_bs_re.replace_all(&joined, "");
    let stripped = bin_prefix_re.replace_all(&unquoted, "$1$2");
    stripped.into_owned()
}

/// Normalize PowerShell-specific obfuscation (backtick line continuations & character escapes)
/// while preserving backslashes used in Windows paths.
fn normalize_ps_command(cmd: &str) -> String {
    static PS_CONT_RE: OnceLock<Regex> = OnceLock::new();
    let ps_cont_re = PS_CONT_RE.get_or_init(|| Regex::new(r"`\r?\n").unwrap());
    let joined = ps_cont_re.replace_all(cmd, "");
    joined.replace('`', "")
}

/// Split a command argument slice into tokens while keeping single- or double-quoted
/// substrings (such as `"C:\Program Files"`) together as a single token.
fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Normalize a Windows drive path (e.g. `C:\Temp\..\Windows`, `\\?\C:\Windows`, `C:/Windows`)
/// into a lowercase forward-slash lexical form (`c:/windows`), or `None` if not a Windows drive path.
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
        segs.push(seg.to_ascii_lowercase());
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
fn normalize_unix_target(path: &str) -> String {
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

fn is_protected_target_arg(arg: &str) -> bool {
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

/// Checks if a command runs `rm` with recursive + force flags (combined or split in any order)
/// against any protected system path.
fn matches_destructive_rm(text: &str) -> bool {
    static RM_SEGMENT_RE: OnceLock<Regex> = OnceLock::new();
    let re = RM_SEGMENT_RE.get_or_init(|| Regex::new(r"(?i)\brm\b([^\n;&|)`}]+)").unwrap());

    for cap in re.captures_iter(text) {
        let args_str = match cap.get(1) {
            Some(m) => m.as_str(),
            None => continue,
        };
        let mut has_recursive = false;
        let mut has_force = false;
        let mut after_double_dash = false;
        let mut hits_protected = false;

        for tok in split_shell_tokens(args_str) {
            if !after_double_dash {
                if tok == "--" {
                    after_double_dash = true;
                    continue;
                }
                if tok.eq_ignore_ascii_case("--recursive") {
                    has_recursive = true;
                    continue;
                }
                if tok.eq_ignore_ascii_case("--force") {
                    has_force = true;
                    continue;
                }
                if tok.starts_with("--") {
                    continue;
                }
                if tok.starts_with('-') && tok.len() > 1 {
                    let flags = &tok[1..];
                    if flags.contains('r') || flags.contains('R') {
                        has_recursive = true;
                    }
                    if flags.contains('f') || flags.contains('F') {
                        has_force = true;
                    }
                    continue;
                }
            }
            if is_protected_target_arg(&tok) {
                hits_protected = true;
            }
        }

        if (has_recursive || has_force) && hits_protected {
            return true;
        }
    }
    false
}

/// Checks if a command runs `find <protected_path> ... -delete` (including `..` traversals
/// and mixed-case protected paths).
fn matches_destructive_find(text: &str) -> bool {
    static FIND_SEGMENT_RE: OnceLock<Regex> = OnceLock::new();
    let re = FIND_SEGMENT_RE.get_or_init(|| Regex::new(r"(?i)\bfind\b([^\n;&|)`}]+)").unwrap());

    for cap in re.captures_iter(text) {
        let args_str = match cap.get(1) {
            Some(m) => m.as_str(),
            None => continue,
        };
        let tokens = split_shell_tokens(args_str);
        let has_delete = tokens.iter().any(|t| t.eq_ignore_ascii_case("-delete"));
        if !has_delete {
            continue;
        }
        for tok in &tokens {
            if tok.starts_with('-') {
                // Flags before paths (e.g. -L, -H, -P) can precede search roots;
                // stop once we hit an expression predicate like -name or -delete.
                if tok.len() > 2 {
                    break;
                }
                continue;
            }
            if is_protected_target_arg(tok) {
                return true;
            }
        }
    }
    false
}

/// Checks if a command runs Windows/PowerShell recursive deletion (`Remove-Item`, `ri`, `del`,
/// `erase`, `rmdir`, `rd`, `rm`) in any argument order against a protected Windows path.
fn matches_windows_destructive_rm(text: &str) -> bool {
    static WIN_RM_RE: OnceLock<Regex> = OnceLock::new();
    let re = WIN_RM_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:Remove-Item|ri|del|erase|rmdir|rd|rm)\b([^\n;&|)]+)").unwrap()
    });

    for cap in re.captures_iter(text) {
        let args_str = match cap.get(1) {
            Some(m) => m.as_str(),
            None => continue,
        };
        let mut has_recursive = false;
        let mut has_force = false;
        let mut hits_protected = false;

        for tok in split_shell_tokens(args_str) {
            let lower = tok.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "/f" | "-f" | "-fo" | "-for" | "-forc" | "-force"
            ) {
                has_force = true;
                continue;
            }
            if matches!(
                lower.as_str(),
                "/s" | "-r" | "-fr" | "-re" | "-rec" | "-recu" | "-recur" | "-recurs" | "-recurse"
            ) || (lower.starts_with('-')
                && !lower.starts_with("--")
                && lower.len() > 1
                && !lower.starts_with("-p")
                && !lower.starts_with("-l")
                && !lower.starts_with("-f")
                && lower[1..].contains('r'))
            {
                has_recursive = true;
                continue;
            }
            // Handle PowerShell named parameters like `-Path:C:\Windows` or `-LiteralPath:C:\Windows`
            let candidate = if let Some((_, rhs)) = tok.split_once(':') {
                if tok.starts_with('-') {
                    rhs
                } else {
                    tok.as_str()
                }
            } else {
                tok.as_str()
            };
            if is_protected_windows_path(candidate).is_some() {
                hits_protected = true;
            }
        }

        if (has_recursive || has_force) && hits_protected {
            return true;
        }
    }
    false
}

fn mentions_protected_service_or_path(lower: &str) -> bool {
    if PROTECTED_SERVICES.iter().any(|svc| lower.contains(svc)) {
        return true;
    }
    static PROTECTED_PATH_MENTION_RE: OnceLock<Regex> = OnceLock::new();
    let re = PROTECTED_PATH_MENTION_RE.get_or_init(|| {
        Regex::new(
            r#"(?:^|[\s,=(:/'"`])(/(?:bin|boot|dev|etc|lib|lib64|proc|root|sbin|sys|usr|var)(?:/[^\s,;)'"`]*)?)"#,
        )
        .unwrap()
    });
    for cap in re.captures_iter(lower) {
        if let Some(m) = cap.get(1) {
            let eff = normalize_unix_target(m.as_str());
            if eff == "/var/tmp" || eff.starts_with("/var/tmp/") {
                continue;
            }
            return true;
        }
    }
    false
}

/// Checks if a shell command hits protected infrastructure or catastrophic ops.
/// Returns `Some(reason)` if blocked unless `confirm_destructive: true`.
pub fn check_command_guard(cmd: &str, confirm_destructive: bool) -> Option<String> {
    if confirm_destructive {
        return None;
    }

    if cmd.contains('\0') {
        return Some(
            "Protected Infrastructure Guard blocked this command: Command contains a NUL byte. Review the command and re-run with confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    let normalized = normalize_command(cmd);
    let ps_normalized = normalize_ps_command(cmd);

    if matches_destructive_rm(cmd) || matches_destructive_rm(&normalized) {
        return Some(
            "Protected Infrastructure Guard blocked this command: Destructive recursive delete targeting a critical system path. Review the command and re-run with confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    if matches_destructive_find(cmd) || matches_destructive_find(&normalized) {
        return Some(
            "Protected Infrastructure Guard blocked this command: Destructive find -delete targeting a critical system path. Review the command and re-run with confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    if matches_windows_destructive_rm(cmd) || matches_windows_destructive_rm(&ps_normalized) {
        return Some(
            "Protected Infrastructure Guard blocked this command: Windows destructive recursive delete targeting a system path. Review the command and re-run with confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    static CATASTROPHIC_RE: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let rules = CATASTROPHIC_RE.get_or_init(|| {
        vec![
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
                Regex::new(r"(?i)\bdocker\b[^\n;&|]*(?:\s+(?:stop|kill|rm)\b|\s+compose\b[^\n;&|]*\s+down\b|\s+system\b[^\n;&|]*\s+prune\b)").unwrap(),
                "Docker container stop/removal on shared infrastructure",
            ),
            (
                Regex::new(r"(?i)\bsystemctl\b[^\n;&|]*\s+(stop|disable|mask|kill)\b").unwrap(),
                "Systemd service stop/disable/mask on shared infrastructure",
            ),
            (
                Regex::new(r"(?i)\b(?:Stop-Computer|Restart-Computer|Format-Volume|Clear-Disk)\b")
                    .unwrap(),
                "Windows destructive power or disk command",
            ),
            (
                Regex::new(r"(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n;&|)]*\s+(?:-|/)e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?(?:\s|$)")
                    .unwrap(),
                "PowerShell encoded command evasion",
            ),
            (
                Regex::new(r"(?i)\bInvoke-Expression\b").unwrap(),
                "PowerShell Invoke-Expression dynamic execution",
            ),
            (
                Regex::new(r"(?i)(?:\|\s*iex\b|\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*\biex\b|\biex\b[^\n]*(?:FromBase64String|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Remove-Item|Stop-Computer|Restart-Computer|Format-Volume|Clear-Disk|c:[\\/]))")
                    .unwrap(),
                "PowerShell iex dynamic execution evasion",
            ),
        ]
    });

    for (re, reason) in rules {
        if re.is_match(cmd) || re.is_match(&normalized) || re.is_match(&ps_normalized) {
            return Some(format!(
                "Protected Infrastructure Guard blocked this command: {reason}. Review the command and re-run with confirm_destructive=true if intentional."
            ));
        }
    }

    let lower = normalized.to_lowercase();

    static KILL_CMD_RE: OnceLock<Regex> = OnceLock::new();
    let kill_re =
        KILL_CMD_RE.get_or_init(|| Regex::new(r"(?i)\b(?:kill|pkill|killall)\s+").unwrap());
    if kill_re.is_match(&normalized) {
        for svc in PROTECTED_SERVICES {
            if lower.contains(svc) {
                return Some(format!(
                    "Protected Infrastructure Guard: command appears to target protected service '{svc}'. Re-run with confirm_destructive=true if intentional."
                ));
            }
        }
    }

    static INTERPRETER_DESTRUCTIVE_RE: OnceLock<Regex> = OnceLock::new();
    let interp_re = INTERPRETER_DESTRUCTIVE_RE.get_or_init(|| {
        Regex::new(r"(?is)\b(?:python3?|perl|ruby|node|php)\b[\s\S]*?\b(?:rmtree|rmSync|rmdirSync|unlink|remove|system|popen|exec|spawn|kill|subprocess)\b").unwrap()
    });
    if interp_re.is_match(&normalized) && mentions_protected_service_or_path(&lower) {
        return Some(
            "Protected Infrastructure Guard blocked this command: Interpreter command targeting a protected service or system path. Review the command and re-run with confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    static PIPE_TO_SHELL_RE: OnceLock<Regex> = OnceLock::new();
    let pipe_sh_re =
        PIPE_TO_SHELL_RE.get_or_init(|| Regex::new(r"(?i)\|\s*(?:ba|da|z)?sh\b").unwrap());
    if pipe_sh_re.is_match(&normalized)
        && (mentions_protected_service_or_path(&lower)
            || (lower.contains("base64") && (lower.contains("-d") || lower.contains("--decode"))))
    {
        return Some(
            "Protected Infrastructure Guard blocked this command: Pipe-to-shell evasion targeting protected infrastructure or encoded payload. Review the command and re-run with confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    static XARGS_EVASION_RE: OnceLock<Regex> = OnceLock::new();
    let xargs_re = XARGS_EVASION_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bxargs\b[^\n]*\b(?:rm|kill|pkill|killall|systemctl|docker|sh|bash|unlink)\b",
        )
        .unwrap()
    });
    if xargs_re.is_match(&normalized) && mentions_protected_service_or_path(&lower) {
        return Some(
            "Protected Infrastructure Guard blocked this command: xargs pipeline targeting a protected service or system path. Review the command and re-run with confirm_destructive=true if intentional."
                .to_string(),
        );
    }

    None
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
                        fs::read_link(&candidate).ok()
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

/// Cross-platform PID guard: always blocks system PIDs (<= 1) and self-PID, and unless
/// `confirm_destructive`, inspects name, exe basename, and cmdline against `PROTECTED_SERVICES`
/// (including Linux 15-char comm truncation) and `check_command_guard`.
pub fn check_pid_guard(pid: u32, confirm_destructive: bool) -> Option<String> {
    if pid <= 1 {
        return Some(format!("Refusing to kill system PID {pid}."));
    }
    if pid == std::process::id() {
        return Some(format!(
            "Refusing to kill active MCP daemon process (PID {pid})."
        ));
    }
    if confirm_destructive {
        return None;
    }
    let mut sys = sysinfo::System::new();
    let spid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[spid]),
        true,
        sysinfo::ProcessRefreshKind::nothing()
            .with_exe(sysinfo::UpdateKind::OnlyIfNotSet)
            .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
    );
    let proc = sys.process(spid)?;
    let name = proc.name().to_string_lossy().to_lowercase();
    let exe_base = proc
        .exe()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let cmdline = proc
        .cmd()
        .iter()
        .map(|a| a.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let cmd_lower = cmdline.to_lowercase();
    let is_protected = PROTECTED_SERVICES.iter().any(|s| {
        name.contains(s)
            || exe_base.contains(s)
            || cmd_lower.contains(s)
            || (s.len() > 15 && name.contains(&s[..15]))
    });
    if is_protected {
        return Some(format!(
            "Process {pid} ('{name}') matches protected infrastructure. Pass confirm_destructive=true to kill."
        ));
    }
    if !cmdline.is_empty() {
        return check_command_guard(&format!("kill {cmdline}"), false);
    }
    None
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
