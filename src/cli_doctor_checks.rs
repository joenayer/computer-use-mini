use super::super::cli_mcp_write::{
    inspect_all_clients, ClientInspection, ClientStatus, DEFAULT_MCP_SERVER_NAME,
};
use super::{DoctorCheck, DoctorStatus};
use crate::policy;
use std::fs;
use std::io::Read;

pub(super) const MAX_POLICY_FILE_BYTES: u64 = 512 * 1024;

#[cfg(target_os = "macos")]
const UNIX_NOFOLLOW_FLAGS: i32 = 0x0100 | 0x0100_0000 | 0x0004; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o400000 | 0o2000000 | 0o4000; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o100000 | 0o2000000 | 0o4000; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK

#[cfg(target_os = "macos")]
const UNIX_ELOOP: i32 = 62;
#[cfg(target_os = "linux")]
const UNIX_ELOOP: i32 = 40;

fn open_regular_nofollow(path: &std::path::Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_NOFOLLOW_FLAGS);
    }
    opts.open(path)
}

fn redact_secret_paths_in_error(err: &str, cfg: &policy::PolicyConfig) -> String {
    let mut secrets: Vec<&str> = Vec::new();
    if let Some(raw) = cfg.primary_secret_path.as_deref() {
        if !raw.is_empty() {
            secrets.push(raw);
        }
        let trimmed = raw.trim().trim_end_matches('/');
        if !trimmed.is_empty() && trimmed != raw {
            secrets.push(trimmed);
        }
    }
    for agent in &cfg.agents {
        if !agent.secret_path.is_empty() {
            secrets.push(agent.secret_path.as_str());
        }
        let trimmed = agent.secret_path.trim().trim_end_matches('/');
        if !trimmed.is_empty() && trimmed != agent.secret_path.as_str() {
            secrets.push(trimmed);
        }
    }
    // Replace longest secret strings first so shorter prefixes cannot leave suffixes behind.
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets.dedup();
    let mut out = err.to_string();
    for secret in secrets {
        if out.contains(secret) {
            out = out.replace(secret, "<redacted>");
        }
    }
    out
}

pub(in crate::cli) fn check_policy_file(path: &std::path::Path) -> DoctorCheck {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Warn,
                format!("{} not found (using built-in defaults)", path.display()),
            );
        }
        Err(_) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} metadata could not be read", path.display()),
            );
        }
    };

    if meta.file_type().is_symlink() {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!(
                "{} is a symlink (refusing to load policy through symlink)",
                path.display()
            ),
        );
    }
    if !meta.file_type().is_file() {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} is not a regular file", path.display()),
        );
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} exceeds 512 KiB policy size limit", path.display()),
        );
    }

    let mut file = match open_regular_nofollow(path) {
        Ok(f) => f,
        Err(e) => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if e.raw_os_error() == Some(UNIX_ELOOP) {
                return DoctorCheck::new(
                    "policy",
                    DoctorStatus::Fail,
                    format!(
                        "{} is a symlink (refusing to load policy through symlink)",
                        path.display()
                    ),
                );
            }
            let _ = e;
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} could not be opened for reading", path.display()),
            );
        }
    };
    let fd_meta = match file.metadata() {
        Ok(m) if m.file_type().is_file() => m,
        Ok(_) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} is not a regular file", path.display()),
            );
        }
        Err(_) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!("{} metadata could not be read", path.display()),
            );
        }
    };
    let mut buf = Vec::new();
    if file
        .by_ref()
        .take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} could not be read", path.display()),
        );
    }
    if buf.len() as u64 > MAX_POLICY_FILE_BYTES {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} exceeds 512 KiB policy size limit", path.display()),
        );
    }

    let raw_val: serde_json::Value = match serde_json::from_slice(&buf) {
        Ok(v) => v,
        Err(e) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!(
                    "{} contains invalid policy JSON (line {}, col {}); fix or restore policy.json",
                    path.display(),
                    e.line(),
                    e.column()
                ),
            );
        }
    };
    if !raw_val.is_object() {
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!(
                "{} contains invalid policy JSON (expected top-level JSON object); fix or restore policy.json",
                path.display()
            ),
        );
    }
    let cfg: policy::PolicyConfig = match serde_json::from_value(raw_val) {
        Ok(c) => c,
        Err(e) => {
            return DoctorCheck::new(
                "policy",
                DoctorStatus::Fail,
                format!(
                    "{} contains invalid policy JSON (line {}, col {}); fix or restore policy.json",
                    path.display(),
                    e.line(),
                    e.column()
                ),
            );
        }
    };
    if let Err(err) = cfg.validate_for_save(None) {
        let safe_err = redact_secret_paths_in_error(&err, &cfg);
        return DoctorCheck::new(
            "policy",
            DoctorStatus::Fail,
            format!("{} failed policy validation: {safe_err}", path.display()),
        );
    }

    let summary = format!(
        "{} agent(s), primary {}",
        cfg.agents.len(),
        if cfg.primary_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fd_meta.permissions().mode() & 0o777;
        if mode == 0o600 {
            DoctorCheck::new(
                "policy",
                DoctorStatus::Pass,
                format!("{} (mode 0600, {summary})", path.display()),
            )
        } else {
            DoctorCheck::new(
                "policy",
                DoctorStatus::Warn,
                format!(
                    "{} (mode {:04o}, expected 0600, {summary}; fix: chmod 600 '{}')",
                    path.display(),
                    mode,
                    path.display()
                ),
            )
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fd_meta;
        DoctorCheck::new(
            "policy",
            DoctorStatus::Pass,
            format!("{} (valid, {summary})", path.display()),
        )
    }
}

pub(super) fn classify_mcp_clients(items: &[ClientInspection]) -> DoctorCheck {
    let total = items.len();
    let mut connected: Vec<&str> = Vec::new();
    let mut errors: Vec<&str> = Vec::new();
    let mut detected_count = 0usize;

    for item in items {
        match item.status {
            ClientStatus::Connected => connected.push(item.client.as_str()),
            ClientStatus::Error => errors.push(item.client.as_str()),
            ClientStatus::Configured | ClientStatus::Detected => detected_count += 1,
            ClientStatus::NotFound => {}
        }
    }

    if !errors.is_empty() {
        let err_list = errors.join(", ");
        let detail = if connected.is_empty() {
            format!(
                "0/{total} connected; {} config error(s) ({err_list}) — run: mini-mcpd connect --list",
                errors.len()
            )
        } else {
            format!(
                "{}/{total} connected ({}); {} config error(s) ({err_list}) — run: mini-mcpd connect --list",
                connected.len(),
                connected.join(", "),
                errors.len()
            )
        };
        return DoctorCheck::new("mcp clients", DoctorStatus::Warn, detail);
    }

    if !connected.is_empty() {
        return DoctorCheck::new(
            "mcp clients",
            DoctorStatus::Pass,
            format!(
                "{}/{total} connected ({})",
                connected.len(),
                connected.join(", ")
            ),
        );
    }

    let detail = if detected_count > 0 {
        format!("0/{total} connected ({detected_count} detected; run: mini-mcpd connect <client>)")
    } else {
        format!("0/{total} connected (run: mini-mcpd connect <client>)")
    };
    DoctorCheck::new("mcp clients", DoctorStatus::Warn, detail)
}

pub(super) fn check_mcp_clients() -> DoctorCheck {
    let items = inspect_all_clients(DEFAULT_MCP_SERVER_NAME);
    classify_mcp_clients(&items)
}

pub(in crate::cli) fn check_secret_files(
    url_file: &std::path::Path,
    persisted_secret_file: &std::path::Path,
) -> DoctorCheck {
    match crate::secret_io::audit_secret_files(url_file, persisted_secret_file) {
        Err(errors) => DoctorCheck::new("secret_files", DoctorStatus::Fail, errors.join("; ")),
        Ok(audit) if !audit.warnings.is_empty() => DoctorCheck::new(
            "secret_files",
            DoctorStatus::Warn,
            audit.warnings.join("; "),
        ),
        Ok(audit) => DoctorCheck::new("secret_files", DoctorStatus::Pass, audit.summary),
    }
}
