//! Safe, idempotent, zero-clobber `--mcp-config --write` / `connect` installer
//! and read-only status auditor for all 10 supported AI clients.

use super::cli_mcp_toml::{
    is_toml_target, merge_codex_toml, remove_codex_toml, validate_toml_basic,
};
use super::{build_mcp_config_entry, McpClient};
use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(crate) const DEFAULT_MCP_SERVER_NAME: &str = "computer-use-mini";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WriteReport {
    pub path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub changed: bool,
    pub created: bool,
    pub rendered: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RollbackReport {
    pub path: PathBuf,
    pub backup_path: PathBuf,
    pub restored: bool,
    pub rendered: String,
}

pub(crate) fn validate_server_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        bail!("--server-name must be 1..=64 characters");
    }
    if trimmed == "." || trimmed == ".." || trimmed.starts_with('-') {
        bail!("--server-name '{trimmed}' cannot be '.', '..', or start with '-'");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("--server-name '{trimmed}' may only contain ASCII letters, digits, '-', '_', or '.'");
    }
    Ok(trimmed.to_string())
}

/// Resolves the standard user-level MCP configuration file path for a given client.
pub(crate) fn default_client_config_path(client: McpClient) -> Result<PathBuf> {
    #[cfg(windows)]
    let home_env = std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()));
    #[cfg(not(windows))]
    let home_env = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()));

    let home = home_env.map(PathBuf::from).ok_or_else(|| {
        anyhow::anyhow!("could not determine home directory (HOME/USERPROFILE unset)")
    })?;
    Ok(default_client_config_path_with_env(
        client,
        &home,
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
    ))
}

fn default_client_config_path_with_env(
    client: McpClient,
    home: &Path,
    xdg_config_home: Option<PathBuf>,
    appdata: Option<PathBuf>,
) -> PathBuf {
    let xdg_base = xdg_config_home
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| home.join(".config"));

    #[cfg(target_os = "macos")]
    let app_support = {
        let _ = &appdata;
        home.join("Library").join("Application Support")
    };
    #[cfg(windows)]
    let app_support = appdata
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| home.join("AppData").join("Roaming"));
    #[cfg(all(unix, not(target_os = "macos")))]
    let app_support = {
        let _ = &appdata;
        xdg_base.clone()
    };

    match client {
        McpClient::Claude => app_support
            .join("Claude")
            .join("claude_desktop_config.json"),
        McpClient::ClaudeCode => home.join(".claude.json"),
        McpClient::Cursor => home.join(".cursor").join("mcp.json"),
        McpClient::Vscode => app_support.join("Code").join("User").join("mcp.json"),
        McpClient::Gemini => home.join(".gemini").join("settings.json"),
        McpClient::Codex => home.join(".codex").join("config.toml"),
        McpClient::Antigravity => home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json"),
        McpClient::Opencode => xdg_base.join("opencode").join("opencode.json"),
        McpClient::Windsurf => home
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
        #[cfg(windows)]
        McpClient::Zed => app_support.join("Zed").join("settings.json"),
        #[cfg(not(windows))]
        McpClient::Zed => xdg_base.join("zed").join("settings.json"),
        McpClient::Cline => app_support
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("saoudrizwan.claude-dev")
            .join("settings")
            .join("cline_mcp_settings.json"),
    }
}

/// Pure JSON merge: inserts or updates `root[section][server_name] = entry`,
/// preserving all unrelated top-level keys and sibling MCP servers.
/// Returns `(merged_root, changed)`.
pub(crate) fn merge_mcp_config_value(
    existing: Option<Value>,
    client: McpClient,
    server_name: &str,
    url: &str,
) -> Result<(Value, bool)> {
    let (section_key, entry) = build_mcp_config_entry(url, Some(client));
    let mut root_obj = match existing {
        None => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => bail!("existing config root must be a JSON object"),
    };

    let section_val = root_obj
        .entry(section_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(section_map) = section_val.as_object_mut() else {
        bail!("existing '{section_key}' field must be a JSON object");
    };

    let changed = section_map.get(server_name) != Some(&entry);
    section_map.insert(server_name.to_string(), entry);
    Ok((Value::Object(root_obj), changed))
}

/// Pure JSON removal: removes `root[section][server_name]` while preserving
/// all unrelated top-level keys, sibling MCP servers, and env vars.
/// Returns `(updated_root, changed)`.
pub(crate) fn remove_mcp_config_value(
    existing: Option<Value>,
    client: McpClient,
    server_name: &str,
) -> Result<(Value, bool)> {
    let section_key = client.config_section_key();
    let mut root_obj = match existing {
        None => return Ok((Value::Object(Map::new()), false)),
        Some(Value::Object(map)) => map,
        Some(_) => bail!("existing config root must be a JSON object"),
    };

    let Some(section_val) = root_obj.get_mut(section_key) else {
        return Ok((Value::Object(root_obj), false));
    };
    let Some(section_map) = section_val.as_object_mut() else {
        bail!("existing '{section_key}' field must be a JSON object");
    };
    let changed = section_map.remove(server_name).is_some();
    Ok((Value::Object(root_obj), changed))
}

fn check_parent_not_symlink(path: &Path, label: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => bail!(
                "refusing to use {label} {}: parent directory {} is a symlink",
                path.display(),
                parent.display()
            ),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to inspect parent directory {}", parent.display())
                });
            }
        }
    }
    Ok(())
}

fn inspect_regular_or_missing(path: &Path, label: &str) -> Result<bool> {
    check_parent_not_symlink(path, label)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to use {label} {}: path is a symlink",
                    path.display()
                );
            }
            if meta.is_dir() {
                bail!(
                    "refusing to overwrite {label} {}: target path is a directory",
                    path.display()
                );
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to use {label} {}: path is not a regular file",
                    path.display()
                );
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("failed to inspect {label} {}", path.display())),
    }
}

fn read_regular_file_if_exists(path: &Path, label: &str) -> Result<Option<String>> {
    check_parent_not_symlink(path, label)?;
    let meta_before = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("failed to inspect {label} {}", path.display()));
        }
    };
    if meta_before.file_type().is_symlink() {
        bail!(
            "refusing to use {label} {}: path is a symlink",
            path.display()
        );
    }
    if meta_before.is_dir() {
        bail!(
            "refusing to overwrite {label} {}: target path is a directory",
            path.display()
        );
    }
    if !meta_before.file_type().is_file() {
        bail!(
            "refusing to use {label} {}: path is not a regular file",
            path.display()
        );
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0100_0000); // O_NOFOLLOW | O_CLOEXEC
    }
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400000 | 0o2000000); // O_NOFOLLOW | O_CLOEXEC
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o100000 | 0o2000000); // O_NOFOLLOW | O_CLOEXEC
    }

    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(40) || e.raw_os_error() == Some(62) {
                bail!(
                    "refusing to use {label} {}: path is a symlink",
                    path.display()
                );
            }
            return Err(e).with_context(|| format!("failed to open {label} {}", path.display()));
        }
    };
    let meta_after = file
        .metadata()
        .with_context(|| format!("failed to stat open {label} {}", path.display()))?;
    if !meta_after.file_type().is_file() {
        bail!(
            "refusing to use {label} {}: path is not a regular file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta_before.dev() != meta_after.dev() || meta_before.ino() != meta_after.ino() {
            bail!(
                "refusing to use {label} {}: file changed concurrently during open",
                path.display()
            );
        }
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .with_context(|| format!("failed to read {label} {}", path.display()))?;
    Ok(Some(raw))
}

struct FileLockGuard {
    path: PathBuf,
}

impl FileLockGuard {
    fn acquire(target: &Path) -> Result<Self> {
        check_parent_not_symlink(target, "config path")?;
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
        let lock_name = format!(
            ".{}.lock",
            target
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("mcp.json")
        );
        let lock_path = parent.join(lock_name);
        let try_create = || {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&lock_path)
        };
        let mut file = match try_create() {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = std::fs::symlink_metadata(&lock_path)
                    .ok()
                    .filter(|m| m.file_type().is_file())
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > std::time::Duration::from_secs(30));
                if stale && std::fs::remove_file(&lock_path).is_ok() {
                    try_create().map_err(|err| {
                        anyhow::anyhow!(
                            "config lock {} is held by another process (remove manually if stale): {err}",
                            lock_path.display()
                        )
                    })?
                } else {
                    bail!(
                        "config lock {} is held by another process (remove manually if stale); retry shortly",
                        lock_path.display()
                    );
                }
            }
            Err(e) => bail!("failed to create lock {}: {e}", lock_path.display()),
        };
        let _ = file.write_all(format!("pid={}\n", std::process::id()).as_bytes());
        Ok(Self { path: lock_path })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn backup_path_with_suffix(target: &Path, suffix: &str) -> PathBuf {
    let mut name = target
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "mcp.json".into());
    name.push(suffix);
    target.with_file_name(name)
}

fn backup_path_for(target: &Path) -> PathBuf {
    backup_path_with_suffix(target, ".bak")
}

fn write_file_atomic_restricted(target: &Path, content: &[u8]) -> Result<()> {
    check_parent_not_symlink(target, "config path")?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("failed to create parent directory {}", parent.display()))?;

    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("mcp.json"),
        pid,
        nanos
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!(
                "failed to atomically replace {} with {}",
                target.display(),
                tmp_path.display()
            )
        });
    }
    Ok(())
}

/// Applies (or previews when `dry_run` is true) a safe JSON or TOML merge into `target`.
pub(crate) fn apply_mcp_config_write(
    target: &Path,
    client: McpClient,
    server_name: &str,
    url: &str,
    dry_run: bool,
) -> Result<WriteReport> {
    let _lock = if dry_run {
        None
    } else {
        Some(FileLockGuard::acquire(target)?)
    };
    let existing_raw = read_regular_file_if_exists(target, "config path")?;
    let existed = existing_raw.is_some();

    let (rendered, changed) = if is_toml_target(client, target) {
        merge_codex_toml(existing_raw.as_deref(), server_name, url).with_context(|| {
            format!(
                "refusing to overwrite {}: existing file is not valid TOML",
                target.display()
            )
        })?
    } else {
        let existing_val = match existing_raw.as_deref() {
            None => None,
            Some(raw) if raw.trim().is_empty() => None,
            Some(raw) => {
                let parsed: Value = serde_json::from_str(raw).with_context(|| {
                    format!(
                        "refusing to overwrite {}: existing file is not valid JSON",
                        target.display()
                    )
                })?;
                Some(parsed)
            }
        };

        let (merged, changed) = merge_mcp_config_value(existing_val, client, server_name, url)?;
        let mut rendered = serde_json::to_string_pretty(&merged)?;
        rendered.push('\n');
        (rendered, changed)
    };

    let bak = backup_path_for(target);
    let bak_exists = if existed && changed {
        inspect_regular_or_missing(&bak, "backup path")?
    } else {
        false
    };

    if dry_run || !changed {
        return Ok(WriteReport {
            path: target.to_path_buf(),
            backup_path: None,
            changed,
            created: !existed,
            rendered,
        });
    }

    let mut created_bak = false;
    let backup_path = if let Some(raw) = existing_raw.as_deref() {
        if !bak_exists {
            write_file_atomic_restricted(&bak, raw.as_bytes())
                .with_context(|| format!("backup phase failed for {}", bak.display()))?;
            created_bak = true;
        }
        Some(bak)
    } else {
        None
    };

    if let Err(e) = write_file_atomic_restricted(target, rendered.as_bytes()) {
        if created_bak {
            if let Some(ref bp) = backup_path {
                let _ = std::fs::remove_file(bp);
            }
        }
        return Err(e)
            .with_context(|| format!("target write phase failed for {}", target.display()));
    }

    Ok(WriteReport {
        path: target.to_path_buf(),
        backup_path,
        changed: true,
        created: !existed,
        rendered,
    })
}

/// Exports a standalone `mcpServers` JSON file for scoped CLI helpers (`--export-mcp-json <path>`).
pub(crate) fn export_mcp_json_write(
    target: &Path,
    client: Option<McpClient>,
    server_name: &str,
    url: &str,
    dry_run: bool,
) -> Result<WriteReport> {
    let effective_client = match client {
        Some(c) if !c.is_toml_config() => c,
        _ => McpClient::Antigravity,
    };
    apply_mcp_config_write(target, effective_client, server_name, url, dry_run)
}

/// Safely removes `server_name` from `target` without clobbering sibling servers or env vars.
pub(crate) fn remove_mcp_config_entry(
    target: &Path,
    client: McpClient,
    server_name: &str,
    dry_run: bool,
) -> Result<WriteReport> {
    let _lock = if dry_run {
        None
    } else {
        Some(FileLockGuard::acquire(target)?)
    };
    let Some(existing_raw) = read_regular_file_if_exists(target, "config path")? else {
        return Ok(WriteReport {
            path: target.to_path_buf(),
            backup_path: None,
            changed: false,
            created: false,
            rendered: String::new(),
        });
    };
    let (rendered, changed) = if is_toml_target(client, target) {
        remove_codex_toml(Some(&existing_raw), server_name).with_context(|| {
            format!(
                "refusing to modify {}: existing file is not valid TOML",
                target.display()
            )
        })?
    } else {
        let existing_val = if existing_raw.trim().is_empty() {
            None
        } else {
            let parsed: Value = serde_json::from_str(&existing_raw).with_context(|| {
                format!(
                    "refusing to modify {}: existing file is not valid JSON",
                    target.display()
                )
            })?;
            Some(parsed)
        };
        let (updated, changed) = remove_mcp_config_value(existing_val, client, server_name)?;
        let mut rendered = serde_json::to_string_pretty(&updated)?;
        rendered.push('\n');
        (rendered, changed)
    };

    let bak = backup_path_for(target);
    let bak_exists = if changed {
        inspect_regular_or_missing(&bak, "backup path")?
    } else {
        false
    };

    if dry_run || !changed {
        return Ok(WriteReport {
            path: target.to_path_buf(),
            backup_path: None,
            changed,
            created: false,
            rendered,
        });
    }

    let mut created_bak = false;
    if !bak_exists {
        write_file_atomic_restricted(&bak, existing_raw.as_bytes())
            .with_context(|| format!("backup phase failed for {}", bak.display()))?;
        created_bak = true;
    }
    if let Err(e) = write_file_atomic_restricted(target, rendered.as_bytes()) {
        if created_bak {
            let _ = std::fs::remove_file(&bak);
        }
        return Err(e)
            .with_context(|| format!("target write phase failed for {}", target.display()));
    }

    Ok(WriteReport {
        path: target.to_path_buf(),
        backup_path: Some(bak),
        changed: true,
        created: false,
        rendered,
    })
}

/// Atomically restores `target` from its `.bak` backup file created during connect/write.
pub(crate) fn rollback_mcp_config_write(target: &Path, dry_run: bool) -> Result<RollbackReport> {
    let _lock = if dry_run {
        None
    } else {
        Some(FileLockGuard::acquire(target)?)
    };
    let current_raw = read_regular_file_if_exists(target, "config path")?;
    let bak = backup_path_for(target);
    let Some(raw) = read_regular_file_if_exists(&bak, "backup path")? else {
        bail!(
            "no backup file found at {} (run 'mini-mcpd connect <client>' first)",
            bak.display()
        );
    };
    if !raw.trim().is_empty() {
        let is_toml = target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        if is_toml {
            validate_toml_basic(&raw).with_context(|| {
                format!(
                    "refusing to restore {}: backup file is not valid TOML",
                    bak.display()
                )
            })?;
        } else {
            let parsed: Value = serde_json::from_str(&raw).with_context(|| {
                format!(
                    "refusing to restore {}: backup file is not valid JSON",
                    bak.display()
                )
            })?;
            if !parsed.is_object() {
                bail!(
                    "refusing to restore {}: backup root must be a JSON object",
                    bak.display()
                );
            }
        }
    }
    if dry_run {
        return Ok(RollbackReport {
            path: target.to_path_buf(),
            backup_path: bak,
            restored: false,
            rendered: raw,
        });
    }
    if let Some(cur) = current_raw.as_deref() {
        if cur != raw {
            let pre_rb = backup_path_with_suffix(target, ".pre-rollback.bak");
            inspect_regular_or_missing(&pre_rb, "pre-rollback backup path")?;
            write_file_atomic_restricted(&pre_rb, cur.as_bytes())?;
        }
    }
    write_file_atomic_restricted(target, raw.as_bytes())?;
    Ok(RollbackReport {
        path: target.to_path_buf(),
        backup_path: bak,
        restored: true,
        rendered: raw,
    })
}

#[path = "cli_mcp_inspect.rs"]
mod inspect;
#[cfg(test)]
use super::cli_mcp_toml::inspect_toml_config;
#[cfg(test)]
use inspect::inspect_client_config;
pub(crate) use inspect::{
    format_connect_list_json, format_connect_list_table, inspect_all_clients, ClientInspection,
    ClientStatus,
};

#[cfg(test)]
#[path = "cli_mcp_write_tests.rs"]
mod tests;
