//! Read-only AI client MCP configuration inspection and `connect --list` formatting.

use super::{
    backup_path_for, default_client_config_path, inspect_regular_or_missing,
    read_regular_file_if_exists, McpClient,
};
use crate::cli::cli_mcp_toml::{inspect_toml_config, is_toml_target};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientStatus {
    Connected,
    Configured,
    Detected,
    NotFound,
    Error,
}

impl ClientStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Configured => "configured",
            Self::Detected => "detected",
            Self::NotFound => "not_found",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientInspection {
    pub client: McpClient,
    pub path: PathBuf,
    pub status: ClientStatus,
    pub has_backup: bool,
    pub detail: Option<String>,
}

fn sanitize_inspect_io_error(err: &anyhow::Error) -> &'static str {
    let msg = err.to_string();
    if msg.contains("symlink") {
        "config path or parent is a symlink"
    } else if msg.contains("is a directory") {
        "config path is a directory"
    } else if msg.contains("not a regular file") {
        "config path is not a regular file"
    } else if msg.contains("exceeds") || msg.contains("too large") || msg.contains("size limit") {
        "config file exceeds size limit"
    } else {
        "unable to read config file"
    }
}

/// Read-only inspection of one AI client's MCP config file without following symlinks
/// or exposing stored capability URLs/tokens.
pub(crate) fn inspect_client_config(
    path: &Path,
    client: McpClient,
    server_name: &str,
) -> ClientInspection {
    let bak = backup_path_for(path);
    let has_backup = match inspect_regular_or_missing(&bak, "backup path") {
        Ok(exists) => exists,
        Err(_) => {
            return ClientInspection {
                client,
                path: path.to_path_buf(),
                status: ClientStatus::Error,
                has_backup: false,
                detail: Some("backup path is invalid or a symlink".to_string()),
            };
        }
    };

    let existing_raw = match read_regular_file_if_exists(path, "config path") {
        Ok(raw) => raw,
        Err(err) => {
            return ClientInspection {
                client,
                path: path.to_path_buf(),
                status: ClientStatus::Error,
                has_backup,
                detail: Some(sanitize_inspect_io_error(&err).to_string()),
            };
        }
    };

    let Some(raw) = existing_raw else {
        let marker_dir = match client {
            // ~/.claude.json lives directly in $HOME; probe ~/.claude/ so $HOME alone
            // does not report false-positive `detected` when Claude Code is absent.
            McpClient::ClaudeCode => path.parent().map(|p| p.join(".claude")),
            _ => path.parent().map(Path::to_path_buf),
        };
        let parent_exists = marker_dir
            .and_then(|p| std::fs::symlink_metadata(p).ok())
            .is_some_and(|m| m.is_dir());
        return ClientInspection {
            client,
            path: path.to_path_buf(),
            status: if parent_exists {
                ClientStatus::Detected
            } else {
                ClientStatus::NotFound
            },
            has_backup,
            detail: None,
        };
    };

    if raw.trim().is_empty() {
        return ClientInspection {
            client,
            path: path.to_path_buf(),
            status: ClientStatus::Configured,
            has_backup,
            detail: None,
        };
    }

    if is_toml_target(client, path) {
        return match inspect_toml_config(&raw, server_name) {
            Ok(connected) => ClientInspection {
                client,
                path: path.to_path_buf(),
                status: if connected {
                    ClientStatus::Connected
                } else {
                    ClientStatus::Configured
                },
                has_backup,
                detail: None,
            },
            Err(_) => ClientInspection {
                client,
                path: path.to_path_buf(),
                status: ClientStatus::Error,
                has_backup,
                detail: Some("invalid TOML config".to_string()),
            },
        };
    }

    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => {
            return ClientInspection {
                client,
                path: path.to_path_buf(),
                status: ClientStatus::Error,
                has_backup,
                detail: Some("invalid JSON config".to_string()),
            };
        }
    };

    let Some(root_obj) = parsed.as_object() else {
        return ClientInspection {
            client,
            path: path.to_path_buf(),
            status: ClientStatus::Error,
            has_backup,
            detail: Some("config root must be a JSON object".to_string()),
        };
    };

    let section_key = client.config_section_key();
    let status = match root_obj.get(section_key) {
        None => ClientStatus::Configured,
        Some(Value::Object(section_map)) => {
            if section_map.contains_key(server_name) {
                ClientStatus::Connected
            } else {
                ClientStatus::Configured
            }
        }
        Some(_) => {
            return ClientInspection {
                client,
                path: path.to_path_buf(),
                status: ClientStatus::Error,
                has_backup,
                detail: Some(format!("'{section_key}' field must be a JSON object")),
            };
        }
    };

    ClientInspection {
        client,
        path: path.to_path_buf(),
        status,
        has_backup,
        detail: None,
    }
}

/// Read-only inspection of all 10 supported AI clients on the current host.
/// Per-client path resolution failures degrade to an `error` entry instead of aborting the scan.
pub(crate) fn inspect_all_clients(server_name: &str) -> Vec<ClientInspection> {
    let mut out = Vec::with_capacity(McpClient::ALL.len());
    for client in McpClient::ALL {
        match default_client_config_path(client) {
            Ok(path) => out.push(inspect_client_config(&path, client, server_name)),
            Err(_) => out.push(ClientInspection {
                client,
                path: PathBuf::new(),
                status: ClientStatus::Error,
                has_backup: false,
                detail: Some("unable to resolve default config path".to_string()),
            }),
        }
    }
    out
}

fn summarize_inspections(items: &[ClientInspection]) -> (usize, usize, usize, usize, usize) {
    let (mut connected, mut configured, mut detected, mut not_found, mut error) = (0, 0, 0, 0, 0);
    for item in items {
        match item.status {
            ClientStatus::Connected => connected += 1,
            ClientStatus::Configured => configured += 1,
            ClientStatus::Detected => detected += 1,
            ClientStatus::NotFound => not_found += 1,
            ClientStatus::Error => error += 1,
        }
    }
    (connected, configured, detected, not_found, error)
}

pub(crate) fn format_connect_list_table(items: &[ClientInspection], server_name: &str) -> String {
    let (connected, configured, detected, not_found, error) = summarize_inspections(items);
    let mut out = format!(
        "mini-mcpd connect status (server '{server_name}'):\n{:<12} {:<11} {:<7} PATH\n",
        "CLIENT", "STATUS", "BACKUP"
    );
    for item in items {
        let backup = if item.has_backup { "yes" } else { "no" };
        out.push_str(&format!(
            "{:<12} {:<11} {:<7} {}",
            item.client.as_str(),
            item.status.as_str(),
            backup,
            item.path.display()
        ));
        if let Some(detail) = &item.detail {
            out.push_str(&format!(" ({detail})"));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "Summary: {connected} connected, {configured} configured, {detected} detected, {not_found} not_found, {error} error"
    ));
    out
}

pub(crate) fn format_connect_list_json(items: &[ClientInspection], server_name: &str) -> Value {
    let (connected, configured, detected, not_found, error) = summarize_inspections(items);
    let clients: Vec<Value> = items
        .iter()
        .map(|item| {
            serde_json::json!({
                "client": item.client.as_str(),
                "status": item.status.as_str(),
                "has_backup": item.has_backup,
                "path": item.path.display().to_string(),
                "detail": item.detail,
            })
        })
        .collect();
    serde_json::json!({
        "ok": error == 0,
        "action": "list",
        "server_name": server_name,
        "summary": {
            "connected": connected,
            "configured": configured,
            "detected": detected,
            "not_found": not_found,
            "error": error,
        },
        "clients": clients,
    })
}
