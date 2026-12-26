//! Guided 30-second onboarding wizard (`mini-mcpd --init`).
//!
//! Provisions a least-privilege agent profile in `policy.json` (idempotent by
//! agent name), detects local browser & `cloudflared`, and prints the exact
//! ready-to-paste single-URL capability link + client config snippet.

use crate::admin_ui::{detect_tunnel_providers, normalize_public_base_url};
use crate::cli::{build_mcp_config_json, take_flag_value, McpClient};
use crate::policy::PolicyStore;
use anyhow::{bail, Result};
use std::io::{self, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOpts {
    pub name: String,
    pub preset: String,
    pub client: McpClient,
    pub public_url: Option<String>,
    pub port: Option<u16>,
    pub deny_paths: Vec<String>,
    pub non_interactive: bool,
    pub help: bool,
}

impl Default for InitOpts {
    fn default() -> Self {
        Self {
            name: "Gemini Workstation".to_string(),
            preset: "browser".to_string(),
            client: McpClient::Gemini,
            public_url: None,
            port: None,
            deny_paths: Vec::new(),
            non_interactive: false,
            help: false,
        }
    }
}

pub fn normalize_init_preset(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gemini-safe" | "browser" => Ok("browser".to_string()),
        "browser-desktop" | "browser_desktop" => Ok("browser-desktop".to_string()),
        "claude-dev" | "coder" => Ok("coder".to_string()),
        "readonly" | "read-only" | "ro" => Ok("readonly".to_string()),
        "screen" => Ok("screen".to_string()),
        "full" => Ok("full".to_string()),
        other => bail!(
            "unknown --preset '{other}'; expected one of: gemini-safe (browser), browser-desktop, claude-dev (coder), readonly, screen, full"
        ),
    }
}

pub fn normalize_agent_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--name cannot be empty");
    }
    if trimmed.chars().count() > 128 {
        bail!("--name cannot exceed 128 characters");
    }
    Ok(trimmed.to_string())
}

pub fn parse_init_args(args: &[String]) -> Result<InitOpts> {
    let mut opts = InitOpts::default();
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-h" | "--help") {
            opts.help = true;
            return Ok(opts);
        } else if matches!(args[i].as_str(), "--non-interactive" | "-y" | "--yes") {
            opts.non_interactive = true;
            i += 1;
        } else if let Some(val) = take_flag_value(args, &mut i, "--name", "<agent>")? {
            opts.name = normalize_agent_name(val)?;
        } else if let Some(val) = take_flag_value(
            args,
            &mut i,
            "--preset",
            "gemini-safe, browser-desktop, claude-dev, readonly, screen, or full",
        )? {
            opts.preset = normalize_init_preset(val)?;
        } else if let Some(val) =
            take_flag_value(args, &mut i, "--client", McpClient::SUPPORTED_LIST)?
        {
            opts.client = McpClient::parse(val)?;
        } else if let Some(val) = take_flag_value(args, &mut i, "--url", "<https://...>")? {
            opts.public_url = normalize_public_base_url(val).map_err(|e| anyhow::anyhow!(e))?;
        } else if let Some(val) = take_flag_value(args, &mut i, "--port", "1..=65535")? {
            let port: u16 = val
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid --port '{val}': expected 1..=65535"))?;
            if port == 0 {
                bail!("invalid --port '0': expected 1..=65535");
            }
            opts.port = Some(port);
        } else if let Some(val) = take_flag_value(args, &mut i, "--deny-path", "<dir>")? {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                bail!("--deny-path requires a non-empty directory path");
            }
            if !opts.deny_paths.iter().any(|p| p == trimmed) {
                opts.deny_paths.push(trimmed.to_string());
            }
        } else {
            bail!(
                "unknown flag '{}' for --init (supported: --name, --preset, --client, --url, --port, --deny-path, --non-interactive, --help)",
                args[i]
            );
        }
    }
    Ok(opts)
}

fn prompt_line(label: &str, default: &str) -> String {
    print!("{label} [{default}]: ");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    if io::stdin().read_line(&mut buf).is_ok() {
        let trimmed = buf.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    default.to_string()
}

pub fn run_init(mut opts: InitOpts, fallback_base_url: &str) -> Result<()> {
    println!(
        "computer-use-mini v{} — 30-Second Setup Wizard\n",
        env!("CARGO_PKG_VERSION")
    );

    if !opts.non_interactive && atty_is_interactive() {
        let raw_name = prompt_line("Agent display name", &opts.name);
        opts.name = normalize_agent_name(&raw_name)?;
        let raw_preset = prompt_line(
            "Permission preset (gemini-safe / browser-desktop / claude-dev / readonly / screen / full)",
            &opts.preset,
        );
        opts.preset = normalize_init_preset(&raw_preset)?;
        let raw_client = prompt_line(
            &format!("Primary AI client ({})", McpClient::SUPPORTED_LIST),
            opts.client.as_str(),
        );
        opts.client = McpClient::parse(&raw_client)?;
    }

    let store = PolicyStore::load_default();
    if opts.public_url.is_some() || opts.port.is_some() {
        let mut cfg = store.snapshot();
        if let Some(ref url) = opts.public_url {
            cfg.public_base_url = Some(url.clone());
            println!("Saved permanent public base URL: {url}");
        }
        if let Some(port) = opts.port {
            cfg.listen_port = Some(port);
            println!("Saved persistent listen port in policy.json: {port}");
        }
        store.save_config(cfg)?;
    }
    let existing = store
        .snapshot()
        .agents
        .into_iter()
        .find(|a| a.name.eq_ignore_ascii_case(&opts.name));

    let mut agent = if let Some(found) = existing {
        println!(
            "Reusing existing agent profile '{}' (id: {}).",
            found.name, found.id
        );
        if found.preset != opts.preset {
            println!(
                "Note: existing profile uses preset '{}' (requested '{}'); pass a different --name or edit permissions in `mini-mcpd --gui`.",
                found.preset, opts.preset
            );
        }
        found
    } else {
        let created = store.create_agent(crate::policy::CreateAgentParams::new(
            opts.name.clone(),
            opts.preset.clone(),
        ))?;
        println!(
            "Created agent profile '{}' (id: {}, preset: {}).",
            created.name, created.id, opts.preset
        );
        created
    };

    if !opts.deny_paths.is_empty() {
        let mut cfg = store.snapshot();
        if let Some(profile) = cfg.agents.iter_mut().find(|a| a.id == agent.id) {
            let mut added = 0usize;
            for dp in &opts.deny_paths {
                if !profile.permissions.denied_paths.iter().any(|p| p == dp) {
                    profile.permissions.denied_paths.push(dp.clone());
                    added += 1;
                }
            }
            agent = profile.clone();
            if added > 0 {
                store.save_config(cfg)?;
                println!(
                    "Applied {added} denied path(s) to '{}': {}",
                    agent.name,
                    opts.deny_paths.join(", ")
                );
            }
        }
    }

    let (bind_url, port) = crate::resolve_local_bind_url();
    if crate::tui::notify_daemon_reload(port).is_ok() {
        println!("Reloaded running mini-mcpd daemon at {bind_url}.");
    }

    let base_url = store.effective_base_url(fallback_base_url);
    let full_url = format!("{}{}", base_url.trim_end_matches('/'), agent.secret_path);

    println!("\n1. Your Zero-Step Capability MCP URL:");
    println!("   {full_url}");
    if !base_url.starts_with("https://") {
        let prov = detect_tunnel_providers();
        println!("\n   Local apps (Claude Desktop, Cursor, VS Code) can use this localhost URL directly.");
        if prov.cloudflared {
            println!(
                "   Cloud AI (Gemini Web, Claude.ai, ChatGPT): run `mini-mcpd --gui` (or `--tui`)"
            );
            println!(
                "   and start a Quick Tunnel (cloudflared detected), or pass `--url https://...`."
            );
        } else if prov.tailscale {
            println!("   Cloud AI (Gemini Web, Claude.ai, ChatGPT): Tailscale detected — run");
            println!("   `tailscale funnel {port}` and save that HTTPS URL in `mini-mcpd --gui` or `--tui`,");
            println!(
                "   or install cloudflared: {}",
                prov.cloudflared_install_cmd
            );
        } else {
            println!("   Cloud AI (Gemini Web, Claude.ai, ChatGPT): no tunnel binary detected.");
            println!(
                "   Install cloudflared first: {}",
                prov.cloudflared_install_cmd
            );
            println!(
                "   Then open `mini-mcpd --gui` (or `--tui`) to start a Quick Tunnel or set a URL."
            );
        }
    }

    println!("\n2. Client Config Snippet:");
    let snippet = build_mcp_config_json(&full_url, Some(opts.client));
    println!(
        "{}",
        serde_json::to_string_pretty(&snippet).unwrap_or_else(|_| snippet.to_string())
    );

    println!("\n3. Next Steps:");
    println!("   - Start daemon:        mini-mcpd");
    println!("   - Open Control Center: mini-mcpd --gui");
    println!("   - Verify health:       mini-mcpd --doctor");
    Ok(())
}

fn atty_is_interactive() -> bool {
    std::env::var("CI").is_err() && std::io::IsTerminal::is_terminal(&io::stdin())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_init_args_supports_presets_and_clients() {
        let args: Vec<String> = [
            "--name",
            "My Gemini",
            "--preset=gemini-safe",
            "--client",
            "cursor",
            "--url=mcp.example.com/",
            "--non-interactive",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let parsed = parse_init_args(&args).unwrap();
        assert_eq!(parsed.name, "My Gemini");
        assert_eq!(parsed.preset, "browser");
        assert_eq!(parsed.client, McpClient::Cursor);
        assert_eq!(
            parsed.public_url.as_deref(),
            Some("https://mcp.example.com")
        );
        assert!(parsed.non_interactive);
        assert!(!parsed.help);
    }

    #[test]
    fn parse_init_args_supports_help() {
        assert!(parse_init_args(&["--help".into()]).unwrap().help);
        assert!(parse_init_args(&["-h".into()]).unwrap().help);
    }

    #[test]
    fn normalize_init_preset_maps_friendly_aliases() {
        assert_eq!(normalize_init_preset("gemini-safe").unwrap(), "browser");
        assert_eq!(
            normalize_init_preset("browser-desktop").unwrap(),
            "browser-desktop"
        );
        assert_eq!(normalize_init_preset("claude-dev").unwrap(), "coder");
        assert_eq!(normalize_init_preset("read-only").unwrap(), "readonly");
        assert_eq!(normalize_init_preset("full").unwrap(), "full");
        assert!(normalize_init_preset("unknown").is_err());
    }

    #[test]
    fn parse_init_args_supports_browser_desktop_port_and_repeatable_deny_paths() {
        let args: Vec<String> = [
            "--name",
            "Scoped Win11",
            "--preset",
            "browser-desktop",
            "--client",
            "antigravity",
            "--port",
            "8795",
            "--deny-path",
            "C:\\Protected\\Secrets",
            "--deny-path=C:\\Finance",
            "--deny-path",
            "C:\\Protected\\Secrets",
            "--non-interactive",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let parsed = parse_init_args(&args).unwrap();
        assert_eq!(parsed.preset, "browser-desktop");
        assert_eq!(parsed.client, McpClient::Antigravity);
        assert_eq!(parsed.port, Some(8795));
        assert_eq!(
            parsed.deny_paths,
            vec!["C:\\Protected\\Secrets", "C:\\Finance"]
        );

        let perms = crate::policy::PermissionSet::from_preset("browser-desktop");
        assert_eq!(
            perms.level_for("browser_act"),
            crate::policy::ToolLevel::Full
        );
        assert_eq!(
            perms.level_for("desktop_act"),
            crate::policy::ToolLevel::Full
        );
        assert_eq!(
            perms.level_for("fs_read"),
            crate::policy::ToolLevel::ReadOnly
        );
        assert_eq!(
            perms.level_for("system_info"),
            crate::policy::ToolLevel::ReadOnly
        );
        assert_eq!(perms.level_for("batch"), crate::policy::ToolLevel::Full);
        assert_eq!(perms.level_for("shell_exec"), crate::policy::ToolLevel::Off);
        assert_eq!(perms.level_for("pty_start"), crate::policy::ToolLevel::Off);
        assert_eq!(perms.level_for("fs_write"), crate::policy::ToolLevel::Off);
        assert_eq!(perms.level_for("fs_edit"), crate::policy::ToolLevel::Off);
        assert!(!perms.allow_sudo);
        assert!(!perms.allow_destructive);
    }

    #[test]
    fn parse_init_args_supports_screen_preset_and_rejects_oversized_name() {
        // Every canonical KNOWN_PRESET must be accepted by normalize_init_preset
        for preset in crate::policy::KNOWN_PRESETS {
            assert_eq!(
                normalize_init_preset(preset).unwrap(),
                *preset,
                "normalize_init_preset must support canonical preset '{preset}'"
            );
        }
        let parsed = parse_init_args(&[
            "--name".into(),
            "Screen Watcher".into(),
            "--preset".into(),
            "SCREEN".into(),
            "--url".into(),
            "HTTPS://screen.example.com/".into(),
        ])
        .unwrap();
        assert_eq!(parsed.preset, "screen");
        assert_eq!(
            parsed.public_url.as_deref(),
            Some("https://screen.example.com")
        );

        // Oversized --name (>128 chars) must fail fast (char count, post-trim, multibyte-safe)
        let ok_128 = "a".repeat(128);
        assert!(parse_init_args(&["--name".into(), ok_128]).is_ok());
        let ok_unicode_padded = format!("  {}  ", "é".repeat(128));
        assert_eq!(
            normalize_agent_name(&ok_unicode_padded)
                .unwrap()
                .chars()
                .count(),
            128
        );
        let bad_129 = "a".repeat(129);
        assert!(parse_init_args(&["--name".into(), bad_129]).is_err());
        assert!(normalize_agent_name(&"é".repeat(129)).is_err());
        assert!(normalize_agent_name("   ").is_err());
    }
}
