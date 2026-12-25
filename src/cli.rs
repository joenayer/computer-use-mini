#[path = "cli_doctor.rs"]
mod cli_doctor;
#[path = "cli_mcp_toml.rs"]
mod cli_mcp_toml;
#[path = "cli_mcp_write.rs"]
mod cli_mcp_write;

use crate::policy;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

pub(crate) use cli_doctor::{detect_browser_binary, parse_doctor_args, run_doctor};
pub(crate) use cli_mcp_write::{
    apply_mcp_config_write, default_client_config_path, export_mcp_json_write,
    format_connect_list_json, format_connect_list_table, inspect_all_clients,
    remove_mcp_config_entry, rollback_mcp_config_write, DEFAULT_MCP_SERVER_NAME,
};

#[cfg(test)]
use cli_doctor::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpClient {
    Claude,
    ClaudeCode,
    Cursor,
    Vscode,
    Gemini,
    Codex,
    Antigravity,
    Opencode,
    Windsurf,
    Zed,
    Cline,
}

impl McpClient {
    pub(crate) const ALL: [Self; 11] = [
        Self::Claude,
        Self::ClaudeCode,
        Self::Cursor,
        Self::Vscode,
        Self::Gemini,
        Self::Codex,
        Self::Antigravity,
        Self::Opencode,
        Self::Windsurf,
        Self::Zed,
        Self::Cline,
    ];

    pub(crate) const SUPPORTED_LIST: &'static str =
        "claude, claude-code, cursor, vscode, gemini, codex, antigravity, opencode, windsurf, zed, cline";

    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "claude-code" | "claude_code" | "claudecode" => Ok(Self::ClaudeCode),
            "cursor" => Ok(Self::Cursor),
            "vscode" | "vs-code" => Ok(Self::Vscode),
            "gemini" => Ok(Self::Gemini),
            "codex" | "codex-cli" => Ok(Self::Codex),
            "antigravity" | "anti-gravity" => Ok(Self::Antigravity),
            "opencode" | "open-code" => Ok(Self::Opencode),
            "windsurf" => Ok(Self::Windsurf),
            "zed" => Ok(Self::Zed),
            "cline" => Ok(Self::Cline),
            other => anyhow::bail!(
                "unknown --client '{other}'. Supported clients: {}",
                Self::SUPPORTED_LIST
            ),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
            Self::Gemini => "gemini",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Opencode => "opencode",
            Self::Windsurf => "windsurf",
            Self::Zed => "zed",
            Self::Cline => "cline",
        }
    }

    pub(crate) fn is_toml_config(self) -> bool {
        matches!(self, Self::Codex)
    }

    pub(crate) fn config_section_key(self) -> &'static str {
        match self {
            Self::Vscode => "servers",
            Self::Opencode => "mcp",
            Self::Zed => "context_servers",
            Self::Claude
            | Self::ClaudeCode
            | Self::Cursor
            | Self::Gemini
            | Self::Codex
            | Self::Antigravity
            | Self::Windsurf
            | Self::Cline => "mcpServers",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ConnectAction {
    #[default]
    Connect,
    Rollback,
    Disconnect,
    List,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ConnectArgs {
    pub client: Option<McpClient>,
    pub action: ConnectAction,
    pub agent: Option<String>,
    pub local: bool,
    pub port: Option<u16>,
    pub dry_run: bool,
    pub output: Option<PathBuf>,
    pub export_mcp_json: Option<PathBuf>,
    pub server_name: Option<String>,
    pub json: bool,
    pub help: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct McpConfigArgs {
    pub client: Option<McpClient>,
    pub agent: Option<String>,
    pub local: bool,
    pub port: Option<u16>,
    pub write: bool,
    pub dry_run: bool,
    pub output: Option<PathBuf>,
    pub server_name: Option<String>,
    pub help: bool,
}

pub(crate) fn ensure_no_extra_args(rest: &[String], flag: &str) -> anyhow::Result<()> {
    if let Some(extra) = rest.first() {
        anyhow::bail!(
            "unexpected argument '{extra}' for {flag}. Run 'mini-mcpd --help' for usage."
        );
    }
    Ok(())
}

fn validate_agent_id(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        anyhow::bail!("--agent requires a non-empty agent id without whitespace");
    }
    Ok(trimmed.to_string())
}

pub(crate) fn take_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    hint: &str,
) -> anyhow::Result<Option<&'a str>> {
    let arg = args[*idx].as_str();
    if arg == flag {
        let val = args
            .get(*idx + 1)
            .map(String::as_str)
            .ok_or_else(|| anyhow::anyhow!("{flag} requires a value: {hint}"))?;
        *idx += 2;
        return Ok(Some(val));
    }
    if let Some(rest) = arg.strip_prefix(flag).and_then(|s| s.strip_prefix('=')) {
        if rest.trim().is_empty() {
            anyhow::bail!("{flag} requires a value: {hint}");
        }
        *idx += 1;
        return Ok(Some(rest));
    }
    Ok(None)
}

pub(crate) fn local_bind_url_for_port(port_override: Option<u16>) -> (String, String, u16) {
    let (default_url, default_port) = crate::resolve_local_bind_url();
    let stripped = default_url
        .strip_prefix("http://")
        .or_else(|| default_url.strip_prefix("https://"))
        .unwrap_or(&default_url);
    let host = stripped
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or("127.0.0.1");
    let port = port_override.unwrap_or(default_port);
    let host_port = format!("{host}:{port}");
    (format!("http://{host_port}"), host_port, port)
}

pub(crate) fn parse_mcp_config_args(args: &[String]) -> anyhow::Result<McpConfigArgs> {
    let mut out = McpConfigArgs::default();
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            out.help = true;
            return Ok(out);
        } else if args[i] == "--local" {
            out.local = true;
            i += 1;
        } else if matches!(args[i].as_str(), "--write" | "--apply") {
            out.write = true;
            i += 1;
        } else if args[i] == "--dry-run" {
            out.dry_run = true;
            i += 1;
        } else if let Some(v) = take_flag_value(args, &mut i, "--output", "<path>")? {
            if out.output.is_some() {
                anyhow::bail!("duplicate --output flag");
            }
            let trimmed = v.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--output requires a non-empty file path");
            }
            out.output = Some(PathBuf::from(trimmed));
        } else if let Some(v) = take_flag_value(args, &mut i, "--server-name", "<name>")? {
            if out.server_name.is_some() {
                anyhow::bail!("duplicate --server-name flag");
            }
            out.server_name = Some(cli_mcp_write::validate_server_name(v)?);
        } else if let Some(v) =
            take_flag_value(args, &mut i, "--client", McpClient::SUPPORTED_LIST)?
        {
            if out.client.is_some() {
                anyhow::bail!("duplicate --client flag");
            }
            out.client = Some(McpClient::parse(v)?);
        } else if let Some(v) = take_flag_value(args, &mut i, "--agent", "<id>")? {
            if out.agent.is_some() {
                anyhow::bail!("duplicate --agent flag");
            }
            out.agent = Some(validate_agent_id(v)?);
        } else if let Some(v) = take_flag_value(args, &mut i, "--port", "1..=65535")? {
            if out.port.is_some() {
                anyhow::bail!("duplicate --port flag");
            }
            out.port = Some(parse_port_value(v)?);
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for --mcp-config. Expected optional --client <{}>, --agent <id>, --local, --port <port>, --write, --dry-run, --output <path>, and/or --server-name <name>",
                args[i],
                McpClient::SUPPORTED_LIST
            );
        }
    }
    if (out.write || out.dry_run) && out.client.is_none() {
        anyhow::bail!(
            "--write and --dry-run require --client <{}>",
            McpClient::SUPPORTED_LIST
        );
    }
    if out.output.is_some() && !out.write && !out.dry_run {
        anyhow::bail!("--output requires --write or --dry-run");
    }
    Ok(out)
}

pub(crate) fn parse_connect_args(
    args: &[String],
    default_action: ConnectAction,
) -> anyhow::Result<ConnectArgs> {
    let mut out = ConnectArgs {
        action: default_action,
        ..ConnectArgs::default()
    };
    let mut explicit_action: Option<ConnectAction> = match default_action {
        ConnectAction::Connect => None,
        other => Some(other),
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-h" | "--help") {
            out.help = true;
            return Ok(out);
        } else if arg == "--local" {
            out.local = true;
            i += 1;
        } else if arg == "--dry-run" {
            out.dry_run = true;
            i += 1;
        } else if arg == "--json" {
            out.json = true;
            i += 1;
        } else if matches!(arg, "--rollback" | "--undo") {
            if explicit_action.is_some_and(|a| a != ConnectAction::Rollback) {
                anyhow::bail!("--rollback cannot be combined with --disconnect or --list");
            }
            explicit_action = Some(ConnectAction::Rollback);
            out.action = ConnectAction::Rollback;
            i += 1;
        } else if matches!(arg, "--disconnect" | "--remove") {
            if explicit_action.is_some_and(|a| a != ConnectAction::Disconnect) {
                anyhow::bail!("--disconnect cannot be combined with --rollback or --list");
            }
            explicit_action = Some(ConnectAction::Disconnect);
            out.action = ConnectAction::Disconnect;
            i += 1;
        } else if matches!(arg, "--list" | "--status") {
            if explicit_action.is_some_and(|a| a != ConnectAction::List) {
                anyhow::bail!("--list/--status cannot be combined with --rollback or --disconnect");
            }
            explicit_action = Some(ConnectAction::List);
            out.action = ConnectAction::List;
            i += 1;
        } else if let Some(v) = match take_flag_value(args, &mut i, "--output", "<path>")? {
            Some(v) => Some(v),
            None => take_flag_value(args, &mut i, "--config-path", "<path>")?,
        } {
            if out.output.is_some() {
                anyhow::bail!("duplicate --output/--config-path flag");
            }
            let trimmed = v.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--output requires a non-empty file path");
            }
            out.output = Some(PathBuf::from(trimmed));
        } else if let Some(v) = take_flag_value(args, &mut i, "--export-mcp-json", "<path>")? {
            if out.export_mcp_json.is_some() {
                anyhow::bail!("duplicate --export-mcp-json flag");
            }
            let trimmed = v.trim();
            if trimmed.is_empty() {
                anyhow::bail!("--export-mcp-json requires a non-empty file path");
            }
            out.export_mcp_json = Some(PathBuf::from(trimmed));
        } else if let Some(v) = take_flag_value(args, &mut i, "--server-name", "<name>")? {
            if out.server_name.is_some() {
                anyhow::bail!("duplicate --server-name flag");
            }
            out.server_name = Some(cli_mcp_write::validate_server_name(v)?);
        } else if let Some(v) =
            take_flag_value(args, &mut i, "--client", McpClient::SUPPORTED_LIST)?
        {
            if out.client.is_some() {
                anyhow::bail!("duplicate client argument");
            }
            out.client = Some(McpClient::parse(v)?);
        } else if let Some(v) = take_flag_value(args, &mut i, "--agent", "<id>")? {
            if out.agent.is_some() {
                anyhow::bail!("duplicate --agent flag");
            }
            out.agent = Some(validate_agent_id(v)?);
        } else if let Some(v) = take_flag_value(args, &mut i, "--port", "1..=65535")? {
            if out.port.is_some() {
                anyhow::bail!("duplicate --port flag");
            }
            out.port = Some(parse_port_value(v)?);
        } else if !arg.starts_with('-') && out.client.is_none() {
            out.client = Some(McpClient::parse(arg)?);
            i += 1;
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for connect. Usage: mini-mcpd connect <{}> [--agent <id>] [--local] [--port <port>] [--dry-run] [--rollback|--disconnect] [--output <path>] [--server-name <name>] [--json]",
                arg,
                McpClient::SUPPORTED_LIST
            );
        }
    }
    if out.action == ConnectAction::List {
        if out.client.is_some()
            || out.output.is_some()
            || out.dry_run
            || out.agent.is_some()
            || out.local
            || out.port.is_some()
        {
            anyhow::bail!(
                "--list/--status inspects all supported clients read-only and cannot be combined with a client target, --output, --dry-run, --agent, --local, or --port"
            );
        }
        return Ok(out);
    }
    if out.client.is_none() && out.export_mcp_json.is_none() {
        anyhow::bail!(
            "connect requires a client target: <{}> (or pass --list or --export-mcp-json <path>). Example: mini-mcpd connect cursor",
            McpClient::SUPPORTED_LIST
        );
    }
    if out.action == ConnectAction::Rollback
        && (out.agent.is_some() || out.local || out.port.is_some() || out.server_name.is_some())
    {
        anyhow::bail!(
            "--rollback restores the saved .bak file and cannot be combined with --agent, --local, --port, or --server-name"
        );
    }
    if out.action == ConnectAction::Disconnect
        && (out.agent.is_some() || out.local || out.port.is_some())
    {
        anyhow::bail!("--disconnect cannot be combined with --agent, --local, or --port");
    }
    Ok(out)
}

pub(crate) fn resolve_mcp_config_url(
    base_url: &str,
    primary_secret_path: &str,
    cfg: &policy::PolicyConfig,
    agent: Option<&str>,
    force_local: bool,
) -> anyhow::Result<String> {
    let effective_base = if force_local {
        base_url
    } else {
        cfg.public_base_url.as_deref().unwrap_or(base_url)
    }
    .trim_end_matches('/');
    match agent {
        None | Some("primary") | Some("global") => {
            Ok(format!("{effective_base}{primary_secret_path}"))
        }
        Some(target_id) => match cfg.agents.iter().find(|a| a.id == target_id) {
            Some(a) => Ok(format!("{effective_base}{}", a.secret_path)),
            None => anyhow::bail!("unknown target agent '{target_id}'"),
        },
    }
}

fn parse_port_value(raw: &str) -> anyhow::Result<u16> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid --port '{raw}': expected 1..=65535"))?;
    if port == 0 {
        anyhow::bail!("invalid --port '0': expected 1..=65535");
    }
    Ok(port)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct StatusArgs {
    pub json: bool,
    pub port: Option<u16>,
    pub help: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ReloadExtensionArgs {
    pub port: Option<u16>,
    pub help: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct UpdateArgs {
    pub check_only: bool,
    pub version: Option<String>,
    pub no_restart: bool,
    pub json: bool,
    pub help: bool,
}

pub(crate) fn parse_update_args(args: &[String]) -> anyhow::Result<UpdateArgs> {
    let mut out = UpdateArgs::default();
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            out.help = true;
            return Ok(out);
        } else if args[i] == "--check" {
            out.check_only = true;
            i += 1;
        } else if args[i] == "--no-restart" {
            out.no_restart = true;
            i += 1;
        } else if args[i] == "--json" {
            out.json = true;
            i += 1;
        } else if let Some(v) = take_flag_value(args, &mut i, "--version", "<tag>")? {
            if out.version.is_some() {
                anyhow::bail!("duplicate --version flag");
            }
            let trimmed = v.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                anyhow::bail!("--version requires a non-empty tag without whitespace");
            }
            out.version = Some(trimmed.to_string());
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for --update. Expected optional --check, --json, --version <tag>, and/or --no-restart",
                args[i]
            );
        }
    }
    Ok(out)
}

pub(crate) fn parse_status_args(args: &[String]) -> anyhow::Result<StatusArgs> {
    let mut out = StatusArgs::default();
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            out.help = true;
            return Ok(out);
        } else if args[i] == "--json" {
            out.json = true;
            i += 1;
        } else if let Some(v) = take_flag_value(args, &mut i, "--port", "1..=65535")? {
            if out.port.is_some() {
                anyhow::bail!("duplicate --port flag");
            }
            out.port = Some(parse_port_value(v)?);
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for --status. Expected optional --json and/or --port <port>",
                args[i]
            );
        }
    }
    Ok(out)
}

pub(crate) fn parse_reload_extension_args(args: &[String]) -> anyhow::Result<ReloadExtensionArgs> {
    let mut out = ReloadExtensionArgs::default();
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            out.help = true;
            return Ok(out);
        } else if let Some(v) = take_flag_value(args, &mut i, "--port", "1..=65535")? {
            if out.port.is_some() {
                anyhow::bail!("duplicate --port flag");
            }
            out.port = Some(parse_port_value(v)?);
        } else {
            anyhow::bail!(
                "unexpected argument '{}' for --reload-extension. Expected optional --port <port>",
                args[i]
            );
        }
    }
    Ok(out)
}

pub(super) fn local_http_client(timeout: Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
}

fn format_status_line(body: &Value) -> String {
    let version = body["version"].as_str().unwrap_or("unknown");
    let tools = body["tools"].as_u64().unwrap_or(0);
    let ext = &body["extension"];
    let ext_connected = ext["connected"].as_bool().unwrap_or(false);
    let ext_ver = ext["version"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ext_part = match (ext_connected, ext_ver) {
        (true, Some(v)) => format!("extension v{v} (connected)"),
        (true, None) => "extension (connected)".to_string(),
        (false, _) => "extension (disconnected)".to_string(),
    };
    format!("mini-mcpd v{version} · online · {tools} tools · {ext_part}")
}

fn format_status_offline_line(host_port: &str) -> String {
    format!("mini-mcpd · offline ({host_port})")
}

fn format_status_offline_json(port: u16, error: &str) -> Value {
    json!({"status": "offline", "port": port, "error": error})
}

fn format_offline_error(err: &reqwest::Error, host_port: &str) -> String {
    if err.is_timeout() {
        format!("timed out connecting to {host_port}")
    } else if err.is_connect() {
        format!("connection refused at {host_port}")
    } else {
        format!("daemon unreachable at {host_port}")
    }
}

pub(crate) async fn run_status(args: StatusArgs) -> i32 {
    let (origin, host_port, port) = local_bind_url_for_port(args.port);
    let url = format!("{origin}/health");
    let emit_offline = |err: String| -> i32 {
        if args.json {
            println!("{}", format_status_offline_json(port, &err));
        } else {
            println!("{}", format_status_offline_line(&host_port));
        }
        1
    };
    let http = match local_http_client(Duration::from_secs(2)) {
        Ok(c) => c,
        Err(e) => return emit_offline(format!("HTTP client init failed: {e}")),
    };
    match http.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
            Ok(body) => {
                if args.json {
                    println!("{body}");
                } else {
                    println!("{}", format_status_line(&body));
                }
                0
            }
            Err(e) => emit_offline(format!("invalid JSON from {url}: {e}")),
        },
        Ok(resp) => emit_offline(format!("HTTP {}", resp.status().as_u16())),
        Err(e) => emit_offline(format_offline_error(&e, &host_port)),
    }
}

pub(crate) async fn run_reload_extension(port_override: Option<u16>) -> i32 {
    let (origin, host_port, _port) = local_bind_url_for_port(port_override);
    let url = format!("{origin}/api/admin/reload-extension");
    let http = match local_http_client(Duration::from_secs(5)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to reload extension: HTTP client init failed: {e}");
            return 1;
        }
    };
    match http.post(&url).header("Origin", &origin).send().await {
        Ok(resp) if resp.status().is_success() => {
            println!("Extension reload triggered");
            0
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            let detail = resp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| format!("HTTP {code}"));
            eprintln!("Failed to reload extension (HTTP {code}): {detail}");
            1
        }
        Err(e) => {
            eprintln!(
                "Failed to reload extension: {}",
                format_offline_error(&e, &host_port)
            );
            1
        }
    }
}

pub(crate) fn build_mcp_config_entry(
    url: &str,
    client: Option<McpClient>,
) -> (&'static str, Value) {
    match client {
        Some(McpClient::Vscode) => ("servers", json!({"type": "http", "url": url})),
        Some(McpClient::Cursor) | Some(McpClient::Antigravity) => {
            ("mcpServers", json!({"url": url}))
        }
        Some(McpClient::Gemini) => ("mcpServers", json!({"httpUrl": url})),
        Some(McpClient::Opencode) => (
            "mcp",
            json!({"type": "remote", "url": url, "enabled": true}),
        ),
        Some(McpClient::Windsurf) => ("mcpServers", json!({"serverUrl": url})),
        Some(McpClient::Zed) => ("context_servers", json!({"source": "custom", "url": url})),
        Some(McpClient::Cline) => ("mcpServers", json!({"type": "streamableHttp", "url": url})),
        Some(McpClient::Codex) | Some(McpClient::Claude) | Some(McpClient::ClaudeCode) | None => {
            ("mcpServers", json!({"type": "http", "url": url}))
        }
    }
}

pub(crate) fn build_mcp_config_json(url: &str, client: Option<McpClient>) -> Value {
    build_mcp_config_json_named(url, client, DEFAULT_MCP_SERVER_NAME)
}

pub(crate) fn build_mcp_config_json_named(
    url: &str,
    client: Option<McpClient>,
    server_name: &str,
) -> Value {
    let (section, entry) = build_mcp_config_entry(url, client);
    json!({ section: { server_name: entry } })
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
