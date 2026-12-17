//! Safe, idempotent, zero-clobber `--mcp-config --write` / `--dry-run` installer
//! for all 9 supported AI clients.

use super::{build_mcp_config_entry, McpClient};
use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use std::io::Write;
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

pub(crate) fn validate_server_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        bail!("--server-name must be 1..=64 characters");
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
        McpClient::Cursor => home.join(".cursor").join("mcp.json"),
        McpClient::Vscode => app_support.join("Code").join("User").join("mcp.json"),
        McpClient::Gemini => home.join(".gemini").join("settings.json"),
        McpClient::Codex => home.join(".codex").join("mcp.json"),
        McpClient::Opencode => xdg_base.join("opencode").join("opencode.json"),
        McpClient::Windsurf => home
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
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

fn backup_path_for(target: &Path) -> PathBuf {
    let mut name = target
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "mcp.json".into());
    name.push(".bak");
    target.with_file_name(name)
}

fn write_file_atomic_restricted(target: &Path, content: &[u8]) -> Result<()> {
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
    let existed = match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.is_dir() {
                bail!(
                    "refusing to overwrite {}: target path is a directory",
                    target.display()
                );
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(e)
                .with_context(|| format!("failed to inspect config path {}", target.display()));
        }
    };
    let existing_raw = if existed {
        Some(
            std::fs::read_to_string(target)
                .with_context(|| format!("failed to read existing config {}", target.display()))?,
        )
    } else {
        None
    };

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

    if dry_run || !changed {
        return Ok(WriteReport {
            path: target.to_path_buf(),
            backup_path: None,
            changed,
            created: !existed,
            rendered,
        });
    }

    let backup_path = if let Some(raw) = existing_raw.as_deref() {
        let bak = backup_path_for(target);
        write_file_atomic_restricted(&bak, raw.as_bytes())?;
        Some(bak)
    } else {
        None
    };

    write_file_atomic_restricted(target, rendered.as_bytes())?;

    Ok(WriteReport {
        path: target.to_path_buf(),
        backup_path,
        changed: true,
        created: !existed,
        rendered,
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
    fn default_client_paths_cover_all_nine_clients() {
        let home = PathBuf::from("/tmp/fakehome");
        let xdg = Some(PathBuf::from("/tmp/fakexdg"));
        for client in [
            McpClient::Claude,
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
    }
}
