//! Guided 30-second onboarding wizard (`mini-mcpd --init`).
//!
//! Provisions a least-privilege agent profile in `policy.json` (idempotent by
//! agent name), detects local browser & `cloudflared`, and prints the exact
//! ready-to-paste single-URL capability link + client config snippet.

use crate::cli::{build_mcp_config_json, McpClient};
use crate::policy::PolicyStore;
use anyhow::{bail, Result};
use std::io::{self, Write};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOpts {
    pub name: String,
    pub preset: String,
    pub client: McpClient,
    pub non_interactive: bool,
}

impl Default for InitOpts {
    fn default() -> Self {
        Self {
            name: "Gemini Workstation".to_string(),
            preset: "browser".to_string(),
            client: McpClient::Gemini,
            non_interactive: false,
        }
    }
}

pub fn normalize_init_preset(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gemini-safe" | "browser" => Ok("browser".to_string()),
        "claude-dev" | "coder" => Ok("coder".to_string()),
        "readonly" | "read-only" | "ro" => Ok("readonly".to_string()),
        "full" => Ok("full".to_string()),
        other => bail!(
            "unknown --preset '{other}'; expected one of: gemini-safe (browser), claude-dev (coder), readonly, full"
        ),
    }
}

pub fn parse_init_args(args: &[String]) -> Result<InitOpts> {
    let mut opts = InitOpts::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--non-interactive" | "-y" | "--yes" => {
                opts.non_interactive = true;
                i += 1;
            }
            "--name" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--name requires a value"))?;
                if val.trim().is_empty() {
                    bail!("--name cannot be empty");
                }
                opts.name = val.trim().to_string();
                i += 2;
            }
            "--preset" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--preset requires a value"))?;
                opts.preset = normalize_init_preset(val)?;
                i += 2;
            }
            "--client" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--client requires a value"))?;
                opts.client = McpClient::parse(val)?;
                i += 2;
            }
            other => {
                if let Some(val) = other.strip_prefix("--name=") {
                    if val.trim().is_empty() {
                        bail!("--name cannot be empty");
                    }
                    opts.name = val.trim().to_string();
                    i += 1;
                } else if let Some(val) = other.strip_prefix("--preset=") {
                    opts.preset = normalize_init_preset(val)?;
                    i += 1;
                } else if let Some(val) = other.strip_prefix("--client=") {
                    opts.client = McpClient::parse(val)?;
                    i += 1;
                } else {
                    bail!("unknown flag '{other}' for --init (supported: --name, --preset, --client, --non-interactive)");
                }
            }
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
        opts.name = prompt_line("Agent display name", &opts.name);
        let raw_preset = prompt_line(
            "Permission preset (gemini-safe / claude-dev / readonly / full)",
            &opts.preset,
        );
        opts.preset = normalize_init_preset(&raw_preset)?;
        let raw_client = prompt_line(
            "Primary AI client (gemini / claude / cursor / vscode)",
            "gemini",
        );
        opts.client = McpClient::parse(&raw_client)?;
    }

    let store = PolicyStore::load_default();
    let existing = store
        .snapshot()
        .agents
        .into_iter()
        .find(|a| a.name.eq_ignore_ascii_case(&opts.name));

    let agent = if let Some(found) = existing {
        println!(
            "Reusing existing agent profile '{}' (id: {}).",
            found.name, found.id
        );
        found
    } else {
        let created = store.create_agent(
            opts.name.clone(),
            opts.preset.clone(),
            false,
            false,
            1920,
            1080,
        )?;
        println!(
            "Created agent profile '{}' (id: {}, preset: {}).",
            created.name, created.id, opts.preset
        );
        created
    };

    let base_url = store.effective_base_url(fallback_base_url);
    let full_url = format!("{}{}", base_url.trim_end_matches('/'), agent.secret_path);

    println!("\n1. Your Zero-Step Capability MCP URL:");
    println!("   {full_url}");
    if !base_url.starts_with("https://") {
        println!(
            "\n   Note: For cloud agents (Gemini Web, ChatGPT, Claude.ai), run `mini-mcpd --gui`"
        );
        println!("   and click 'Start Quick Tunnel' to get a public HTTPS URL with zero OAuth.");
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
            "--non-interactive",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let parsed = parse_init_args(&args).unwrap();
        assert_eq!(parsed.name, "My Gemini");
        assert_eq!(parsed.preset, "browser");
        assert_eq!(parsed.client, McpClient::Cursor);
        assert!(parsed.non_interactive);
    }

    #[test]
    fn normalize_init_preset_maps_friendly_aliases() {
        assert_eq!(normalize_init_preset("gemini-safe").unwrap(), "browser");
        assert_eq!(normalize_init_preset("claude-dev").unwrap(), "coder");
        assert_eq!(normalize_init_preset("read-only").unwrap(), "readonly");
        assert_eq!(normalize_init_preset("full").unwrap(), "full");
        assert!(normalize_init_preset("unknown").is_err());
    }
}
