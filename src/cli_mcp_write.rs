//! Safe, idempotent, zero-clobber `--mcp-config --write` / `--dry-run` installer
//! for all 9 supported AI clients.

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
        McpClient::Codex => home.join(".codex").join("mcp.json"),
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
    let (section_key, _) = build_mcp_config_entry("", Some(client));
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
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&lock_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!(
                    "config lock {} is held by another process; retry shortly",
                    lock_path.display()
                )
            } else {
                anyhow::anyhow!("failed to create lock {}: {e}", lock_path.display())
            }
        })?;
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

/// Applies (or previews when `dry_run` is true) a safe JSON merge into `target`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validate_server_name_enforces_safe_charset() {
        assert_eq!(
            validate_server_name("mini-linux_01.prod").unwrap(),
            "mini-linux_01.prod"
        );
        assert!(validate_server_name("").is_err());
        assert!(validate_server_name("   ").is_err());
        assert!(validate_server_name("has space").is_err());
        assert!(validate_server_name("../escape").is_err());
        assert!(validate_server_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn merge_preserves_existing_keys_and_sibling_servers() {
        let existing = json!({
            "theme": "dark",
            "mcpServers": {
                "other-server": {"url": "http://localhost:9999"}
            }
        });
        let (merged, changed) = merge_mcp_config_value(
            Some(existing),
            McpClient::Cursor,
            DEFAULT_MCP_SERVER_NAME,
            "http://127.0.0.1:8787/mcp-secret",
        )
        .unwrap();
        assert!(changed);
        assert_eq!(merged["theme"], "dark");
        assert_eq!(
            merged["mcpServers"]["other-server"]["url"],
            "http://localhost:9999"
        );
        assert_eq!(
            merged["mcpServers"]["computer-use-mini"]["url"],
            "http://127.0.0.1:8787/mcp-secret"
        );

        // Second merge with identical URL is idempotent (changed == false)
        let (_merged2, changed2) = merge_mcp_config_value(
            Some(merged),
            McpClient::Cursor,
            DEFAULT_MCP_SERVER_NAME,
            "http://127.0.0.1:8787/mcp-secret",
        )
        .unwrap();
        assert!(!changed2);
    }

    #[test]
    fn merge_rejects_non_object_root_or_section() {
        assert!(merge_mcp_config_value(
            Some(json!([1, 2, 3])),
            McpClient::Claude,
            "mini",
            "http://127.0.0.1:8787/mcp-s"
        )
        .is_err());
        assert!(merge_mcp_config_value(
            Some(json!({"servers": "not-an-object"})),
            McpClient::Vscode,
            "mini",
            "http://127.0.0.1:8787/mcp-s"
        )
        .is_err());
    }

    #[test]
    fn apply_write_creates_merges_backs_up_and_is_idempotent() {
        let tmp = std::env::temp_dir().join(format!(
            "mini_mcp_write_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg_path = tmp.join("nested").join("settings.json");

        // 1. Dry-run does not touch disk
        let dry = apply_mcp_config_write(
            &cfg_path,
            McpClient::Zed,
            "mini-linux",
            "http://127.0.0.1:8787/mcp-1",
            true,
        )
        .unwrap();
        assert!(dry.created && dry.changed);
        assert!(!cfg_path.exists());

        // 2. Real create
        let created = apply_mcp_config_write(
            &cfg_path,
            McpClient::Zed,
            "mini-linux",
            "http://127.0.0.1:8787/mcp-1",
            false,
        )
        .unwrap();
        assert!(created.created && created.changed);
        assert!(created.backup_path.is_none());
        assert!(cfg_path.exists());

        // 3. Idempotent re-run makes no backup and reports unchanged
        let same = apply_mcp_config_write(
            &cfg_path,
            McpClient::Zed,
            "mini-linux",
            "http://127.0.0.1:8787/mcp-1",
            false,
        )
        .unwrap();
        assert!(!same.created && !same.changed);
        assert!(same.backup_path.is_none());

        // 4. Updating URL creates .bak and preserves sibling custom server
        let updated = apply_mcp_config_write(
            &cfg_path,
            McpClient::Zed,
            "mini-win",
            "http://127.0.0.1:8787/mcp-2",
            false,
        )
        .unwrap();
        assert!(!updated.created && updated.changed);
        let bak = updated.backup_path.expect("backup path expected");
        assert!(bak.exists());

        let final_json: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            final_json["context_servers"]["mini-linux"]["url"],
            "http://127.0.0.1:8787/mcp-1"
        );
        assert_eq!(
            final_json["context_servers"]["mini-win"]["url"],
            "http://127.0.0.1:8787/mcp-2"
        );

        // 5. Malformed JSON is refused without overwriting
        std::fs::write(&cfg_path, "{ invalid json").unwrap();
        assert!(apply_mcp_config_write(
            &cfg_path,
            McpClient::Zed,
            "mini-linux",
            "http://127.0.0.1:8787/mcp-1",
            false
        )
        .is_err());

        // 6. Directory target is refused cleanly
        let dir_target = tmp.join("a_directory");
        std::fs::create_dir_all(&dir_target).unwrap();
        let dir_err = apply_mcp_config_write(
            &dir_target,
            McpClient::Zed,
            "mini-linux",
            "http://127.0.0.1:8787/mcp-1",
            false,
        )
        .unwrap_err();
        assert!(dir_err.to_string().contains("directory"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn default_client_paths_cover_all_ten_clients() {
        let home = PathBuf::from("/tmp/fakehome");
        let xdg = Some(PathBuf::from("/tmp/fakexdg"));
        for client in [
            McpClient::Claude,
            McpClient::ClaudeCode,
            McpClient::Cursor,
            McpClient::Vscode,
            McpClient::Gemini,
            McpClient::Codex,
            McpClient::Opencode,
            McpClient::Windsurf,
            McpClient::Zed,
            McpClient::Cline,
        ] {
            let p = default_client_config_path_with_env(client, &home, xdg.clone(), None);
            assert!(
                p.extension().and_then(|e| e.to_str()) == Some("json"),
                "expected .json path for {:?}, got {}",
                client,
                p.display()
            );
        }
        assert_eq!(
            default_client_config_path_with_env(McpClient::ClaudeCode, &home, xdg, None),
            home.join(".claude.json")
        );
    }

    #[test]
    fn connect_roundtrip_rollback_and_disconnect_across_all_ten_clients() {
        let tmp = std::env::temp_dir().join(format!(
            "mini-mcpd-connect-roundtrip-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let url = "https://mini.example.com/mcp-connect-test";
        for client in [
            McpClient::Claude,
            McpClient::ClaudeCode,
            McpClient::Cursor,
            McpClient::Vscode,
            McpClient::Gemini,
            McpClient::Codex,
            McpClient::Opencode,
            McpClient::Windsurf,
            McpClient::Zed,
            McpClient::Cline,
        ] {
            let target = tmp.join(format!("{}.json", client.as_str()));
            let (section_key, expected_entry) = build_mcp_config_entry(url, Some(client));
            let initial = json!({
                "theme": "dark",
                section_key: {
                    "existing-provider": {
                        "command": "npx",
                        "args": ["-y", "@org/mcp-server"],
                        "env": { "API_KEY": "keep-me-intact" }
                    }
                }
            });
            let initial_raw = format!("{}\n", serde_json::to_string_pretty(&initial).unwrap());
            std::fs::write(&target, &initial_raw).unwrap();

            // 1. Dry-run makes zero filesystem changes
            let dry = apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, true)
                .unwrap();
            assert!(dry.changed);
            assert!(!dry.created);
            assert!(dry.backup_path.is_none());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), initial_raw);
            assert!(!backup_path_for(&target).exists());

            // 2. Connect atomically writes entry, preserves sibling + env vars, and creates .bak
            let connected =
                apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, false)
                    .unwrap();
            assert!(connected.changed);
            let bak = connected.backup_path.clone().unwrap();
            assert_eq!(std::fs::read_to_string(&bak).unwrap(), initial_raw);
            let after_connect: Value =
                serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
            assert_eq!(after_connect["theme"], "dark");
            assert_eq!(
                after_connect[section_key]["existing-provider"]["env"]["API_KEY"],
                "keep-me-intact"
            );
            assert_eq!(
                after_connect[section_key][DEFAULT_MCP_SERVER_NAME],
                expected_entry
            );

            // 3. Second connect is idempotent
            let idem = apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, false)
                .unwrap();
            assert!(!idem.changed);

            // 4. Rollback dry-run previews without modifying target
            let rb_dry = rollback_mcp_config_write(&target, true).unwrap();
            assert!(!rb_dry.restored);
            assert_eq!(rb_dry.rendered, initial_raw);

            // 5. Rollback restores exact pre-connect content
            let rb = rollback_mcp_config_write(&target, false).unwrap();
            assert!(rb.restored);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), initial_raw);

            // 6. Re-connect then disconnect removes only computer-use-mini and preserves sibling
            apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, false).unwrap();
            let disc_dry =
                remove_mcp_config_entry(&target, client, DEFAULT_MCP_SERVER_NAME, true).unwrap();
            assert!(disc_dry.changed);
            let disc =
                remove_mcp_config_entry(&target, client, DEFAULT_MCP_SERVER_NAME, false).unwrap();
            assert!(disc.changed);
            let after_disc: Value =
                serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
            assert!(after_disc[section_key]
                .get(DEFAULT_MCP_SERVER_NAME)
                .is_none());
            assert_eq!(
                after_disc[section_key]["existing-provider"]["env"]["API_KEY"],
                "keep-me-intact"
            );

            // 7. Second disconnect is idempotent
            let disc_idem =
                remove_mcp_config_entry(&target, client, DEFAULT_MCP_SERVER_NAME, false).unwrap();
            assert!(!disc_idem.changed);
        }

        // Rollback fails closed when no .bak exists
        let missing_target = tmp.join("no-backup.json");
        assert!(rollback_mcp_config_write(&missing_target, false).is_err());

        // Symlink guard on Unix: refuse symlinked target and symlinked .bak
        #[cfg(unix)]
        {
            let real_file = tmp.join("real.json");
            std::fs::write(&real_file, "{}\n").unwrap();
            let sym_target = tmp.join("symlink-target.json");
            std::os::unix::fs::symlink(&real_file, &sym_target).unwrap();
            let sym_err = apply_mcp_config_write(
                &sym_target,
                McpClient::ClaudeCode,
                DEFAULT_MCP_SERVER_NAME,
                url,
                false,
            )
            .unwrap_err();
            assert!(sym_err.to_string().contains("symlink"));

            let normal_target = tmp.join("normal.json");
            std::fs::write(&normal_target, "{}\n").unwrap();
            let sym_bak = backup_path_for(&normal_target);
            std::os::unix::fs::symlink(&real_file, &sym_bak).unwrap();
            let bak_err = apply_mcp_config_write(
                &normal_target,
                McpClient::ClaudeCode,
                DEFAULT_MCP_SERVER_NAME,
                url,
                false,
            )
            .unwrap_err();
            assert!(bak_err.to_string().contains("symlink"));
            let rb_sym_err = rollback_mcp_config_write(&normal_target, false).unwrap_err();
            assert!(rb_sym_err.to_string().contains("symlink"));
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
