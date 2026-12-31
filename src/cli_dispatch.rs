use crate::{cli, cli_init, mcp, policy, tui, updater};
use serde_json::json;
use std::net::ToSocketAddrs;

pub(crate) fn write_stdout_line(text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{text}") {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(e.into());
    }
    Ok(())
}

fn launch_gui(bind_url: &str, host_port: &str) -> anyhow::Result<()> {
    let url = format!("{bind_url}/ui");
    let addr = host_port
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next());
    let online = addr.is_some_and(|a| {
        std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_millis(150)).is_ok()
    });
    if !online {
        let mut started = false;
        if let Ok(exe) = std::env::current_exe() {
            let mut cmd = std::process::Command::new(exe);
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            if cmd.spawn().is_ok() {
                if let Some(a) = addr {
                    for _ in 0..25 {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        if std::net::TcpStream::connect_timeout(
                            &a,
                            std::time::Duration::from_millis(100),
                        )
                        .is_ok()
                        {
                            started = true;
                            break;
                        }
                    }
                }
            }
        }
        if !started {
            eprintln!(
                "Note: mini-mcpd daemon is not running on {host_port} yet. Start it with 'mini-mcpd' first."
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let app_arg = format!("--app={url}");
        let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
        let launched = if std::path::Path::new(chrome).exists() {
            std::process::Command::new(chrome)
                .arg(&app_arg)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
        } else {
            std::process::Command::new("open")
                .arg(&url)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
        };
        if launched.is_err() {
            write_stdout_line(&format!("Open {url} in your browser."))?;
        } else {
            write_stdout_line(&format!("Opened Control Center GUI at {url}"))?;
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let app_arg = format!("--app={url}");
        let mut launched = false;
        for bin in [
            "google-chrome",
            "chromium",
            "chromium-browser",
            "brave-browser",
            "microsoft-edge",
        ] {
            if std::process::Command::new(bin)
                .arg(&app_arg)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .is_ok()
            {
                launched = true;
                break;
            }
        }
        if !launched {
            launched = std::process::Command::new("xdg-open")
                .arg(&url)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .is_ok();
        }
        if !launched {
            write_stdout_line(&format!("Open {url} in your browser."))?;
        } else {
            write_stdout_line(&format!("Opened Control Center GUI at {url}"))?;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let app_arg = format!("--app={url}");
        let mut candidates: Vec<std::path::PathBuf> = vec![
            r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe".into(),
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".into(),
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe".into(),
        ];
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
            candidates.insert(
                0,
                std::path::PathBuf::from(local_app)
                    .join("Google")
                    .join("Chrome")
                    .join("Application")
                    .join("chrome.exe"),
            );
        }
        let mut launched = false;
        for bin in &candidates {
            if bin.exists()
                && std::process::Command::new(bin)
                    .arg(&app_arg)
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .is_ok()
            {
                launched = true;
                break;
            }
        }
        if !launched {
            let _ = std::process::Command::new("cmd")
                .args(["/C", "start", "", &url])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
        write_stdout_line(&format!("Opened Control Center GUI at {url}"))?;
    }
    Ok(())
}

/// Dispatches CLI flags/subcommands. Returns `Ok(true)` if handled and the process should exit.
pub(crate) async fn try_dispatch_cli(cli_args: &[String]) -> anyhow::Result<bool> {
    let Some(flag) = cli_args.first().map(|s| s.as_str()) else {
        return Ok(false);
    };
    let rest = &cli_args[1..];
    match flag {
        "--help" | "-h" => {
            cli::ensure_no_extra_args(rest, flag)?;
            write_stdout_line(&format!(
                "computer-use-mini (mini-mcpd) {}\n\nUSAGE:\n  mini-mcpd [FLAG]\n\nFLAGS:\n  -V, --version            Print version\n      --status [--json] [--port <port>]\n                           Check live daemon health (exit 0 online, 1 offline)\n      --doctor [--strict] [--json]\n                           Run fast self-diagnostic checks (exit 1 if failed)\n  failures [--window 24h|7d|all] [--tool <name>] [--limit <N>] [--json]\n                           Summarize persistent tool failures from tool-failures.jsonl\n      --reload-extension [--port <port>]\n                           Trigger live MV3 browser extension reload via daemon\n      --update [--check] [--json] [--version <tag>] [--no-restart]\n                           Check for or apply a verified self-update (alias: update)\n      --check              Print schema/token budget JSON\n      --print-tools        Print full 21-tool JSON schema\n      --print-url          Print the ready-to-paste zero-step capability MCP URL\n      --mcp-config [--client <claude|claude-code|cursor|vscode|gemini|codex|antigravity|opencode|windsurf|zed|cline>] [--agent <id>] [--local] [--port <port>] [--write|--dry-run] [--output <path>] [--server-name <name>]\n                           Print or safely merge config into an MCP client's config file (atomic write + .bak backup)\n      --export-mcp-json <path> [--agent <id>] [--local] [--port <port>] [--server-name <name>] [--dry-run] [--json]\n                           Export a standalone mcpServers JSON file for scoped CLI helpers\n  connect <claude|claude-code|cursor|vscode|gemini|codex|antigravity|opencode|windsurf|zed|cline> [--agent <id>] [--local] [--port <port>] [--dry-run] [--rollback|--disconnect] [--output <path>] [--export-mcp-json <path>] [--server-name <name>] [--json]\n                           One-command atomic registration into an AI client's native MCP config (.bak backup & rollback)\n      --init [--preset <gemini-safe|browser-desktop|claude-dev|readonly|full>] [--client <gemini|claude|claude-code|cursor|vscode|codex|antigravity|opencode|windsurf|zed|cline>] [--name <agent>] [--url <https://...>] [--port <port>] [--deny-path <dir>] [--non-interactive]\n                           30-second guided setup wizard (provisions agent & prints 1-URL link)\n      --tui                Launch native terminal Control Center (tools, scope, agents, URL & tunnel)\n      --gui                Open localhost Web Control Center in app window\n  -h, --help               Print this help message",
                env!("CARGO_PKG_VERSION")
            ))?;
            Ok(true)
        }
        "--status" => {
            let opts = cli::parse_status_args(rest)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd --status [--json] [--port <port>]\n\nCheck live daemon health (exit 0 online, 1 offline).",
                )?;
                return Ok(true);
            }
            let code = cli::run_status(opts).await;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(true)
        }
        "--reload-extension" => {
            let opts = cli::parse_reload_extension_args(rest)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd --reload-extension [--port <port>]\n\nTrigger live MV3 browser extension reload via the running daemon.",
                )?;
                return Ok(true);
            }
            let code = cli::run_reload_extension(opts.port).await;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(true)
        }
        "--update" | "update" => {
            let opts = cli::parse_update_args(rest)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd --update [--check] [--json] [--version <tag>] [--no-restart]\n\nCheck for or apply a verified self-update from GitHub Releases.",
                )?;
                return Ok(true);
            }
            let code =
                updater::run_cli_update(opts.check_only, opts.version, opts.no_restart, opts.json)
                    .await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(true)
        }
        "--doctor" => {
            let opts = cli::parse_doctor_args(rest)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd --doctor [--strict] [--json]\n\nRun fast self-diagnostic checks (exit 1 if any check fails).",
                )?;
                return Ok(true);
            }
            let code = cli::run_doctor(opts).await;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(true)
        }
        "failures" | "--failures" => {
            let opts = crate::failure_log::parse_failures_cli_args(rest)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd failures [--window 24h|7d|all] [--tool <name>] [--limit <N>] [--json]\n\nSummarize persisted agent tool failures from tool-failures.jsonl.",
                )?;
                return Ok(true);
            }
            let report = crate::failure_log::summarize_failures(
                opts.window,
                opts.limit,
                opts.tool.as_deref(),
            );
            if opts.json {
                write_stdout_line(&serde_json::to_string_pretty(&report)?)?;
            } else {
                write_stdout_line(
                    crate::failure_log::format_failure_report_text(&report).trim_end(),
                )?;
            }
            Ok(true)
        }
        "--init" | "init" => {
            let opts = cli_init::parse_init_args(rest)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd --init [--name <agent>] [--preset <gemini-safe|browser-desktop|claude-dev|readonly|full>] [--client <gemini|claude|claude-code|cursor|vscode|codex|antigravity|opencode|windsurf|zed|cline>] [--url <https://...>] [--port <port>] [--deny-path <dir>] [--non-interactive]\n\n30-second guided setup wizard.",
                )?;
                return Ok(true);
            }
            cli_init::run_init(opts, &crate::resolve_base_url())?;
            Ok(true)
        }
        "--tui" | "tui" => {
            cli::ensure_no_extra_args(rest, flag)?;
            let (_, port) = crate::resolve_local_bind_url();
            tui::run_tui(&crate::resolve_base_url(), port)?;
            Ok(true)
        }
        "--gui" | "gui" => {
            cli::ensure_no_extra_args(rest, flag)?;
            let (bind_url, host_port, _) = cli::local_bind_url_for_port(None);
            launch_gui(&bind_url, &host_port)?;
            Ok(true)
        }
        "--version" | "-V" => {
            cli::ensure_no_extra_args(rest, flag)?;
            write_stdout_line(&format!("mini-mcpd {}", env!("CARGO_PKG_VERSION")))?;
            Ok(true)
        }
        "--print-url" => {
            cli::ensure_no_extra_args(rest, flag)?;
            write_stdout_line(&crate::resolve_capability_url())?;
            Ok(true)
        }
        "--export-mcp-json" => {
            let mut synthetic = Vec::with_capacity(rest.len() + 1);
            synthetic.push("--export-mcp-json".to_string());
            synthetic.extend(rest.iter().cloned());
            let opts = cli::parse_connect_args(&synthetic, cli::ConnectAction::Connect)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd --export-mcp-json <path> [--agent <id>] [--local] [--port <port>] [--server-name <name>] [--client <client>] [--dry-run] [--json]\n\nAtomically write or merge a standalone mcpServers JSON file for scoped CLI helpers.",
                )?;
                return Ok(true);
            }
            let target = opts
                .export_mcp_json
                .ok_or_else(|| anyhow::anyhow!("--export-mcp-json requires a target file path"))?;
            let server_name = opts
                .server_name
                .as_deref()
                .unwrap_or(cli::DEFAULT_MCP_SERVER_NAME);
            let cfg_policy = policy::PolicyStore::load_default().snapshot();
            let base_url = if opts.local || opts.port.is_some() {
                cli::local_bind_url_for_port(opts.port).0
            } else {
                crate::resolve_base_url()
            };
            let url = cli::resolve_mcp_config_url(
                &base_url,
                &crate::read_secret_path(),
                &cfg_policy,
                opts.agent.as_deref(),
                opts.local,
            )?;
            let report =
                cli::export_mcp_json_write(&target, opts.client, server_name, &url, opts.dry_run)?;
            if opts.json {
                write_stdout_line(&serde_json::to_string(&json!({
                    "ok": true,
                    "action": "export_mcp_json",
                    "server_name": server_name,
                    "path": report.path.display().to_string(),
                    "backup_path": report.backup_path.as_ref().map(|p| p.display().to_string()),
                    "changed": report.changed,
                    "created": report.created,
                    "dry_run": opts.dry_run,
                }))?)?;
            } else if opts.dry_run {
                write_stdout_line(&format!(
                    "[dry-run] {}:\n{}",
                    report.path.display(),
                    report.rendered.trim_end()
                ))?;
            } else {
                write_stdout_line(&format!(
                    "Exported MCP JSON config to {} (server '{}')",
                    report.path.display(),
                    server_name
                ))?;
            }
            Ok(true)
        }
        "connect" | "--connect" | "disconnect" | "--disconnect" => {
            let default_action = if matches!(flag, "disconnect" | "--disconnect") {
                cli::ConnectAction::Disconnect
            } else {
                cli::ConnectAction::Connect
            };
            let opts = cli::parse_connect_args(rest, default_action)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd connect <claude|claude-code|cursor|vscode|gemini|codex|opencode|windsurf|zed|cline> [--agent <id>] [--local] [--port <port>] [--dry-run] [--rollback|--disconnect] [--output <path>] [--server-name <name>] [--json]\n  mini-mcpd connect --list|--status [--server-name <name>] [--json]\n\nAtomically register computer-use-mini into an AI client's native MCP config without clobbering sibling servers or env vars.\nCreates a .bak backup before modifying an existing file; use --list/--status to audit all 10 clients read-only, --dry-run to preview, --rollback to restore .bak, or --disconnect to remove only this server entry.",
                )?;
                return Ok(true);
            }
            let server_name = opts
                .server_name
                .as_deref()
                .unwrap_or(cli::DEFAULT_MCP_SERVER_NAME);
            let resolve_target =
                |client_opt: Option<cli::McpClient>,
                 output_opt: Option<std::path::PathBuf>|
                 -> anyhow::Result<(cli::McpClient, std::path::PathBuf)> {
                    let client = client_opt.ok_or_else(|| {
                        anyhow::anyhow!(
                            "connect requires a client target: {}",
                            cli::McpClient::SUPPORTED_LIST
                        )
                    })?;
                    let target = match output_opt {
                        Some(p) => p,
                        None => cli::default_client_config_path(client)?,
                    };
                    Ok((client, target))
                };
            match opts.action {
                cli::ConnectAction::List => {
                    let items = cli::inspect_all_clients(server_name);
                    if opts.json {
                        write_stdout_line(&serde_json::to_string(
                            &cli::format_connect_list_json(&items, server_name),
                        )?)?;
                    } else {
                        write_stdout_line(&cli::format_connect_list_table(&items, server_name))?;
                    }
                }
                cli::ConnectAction::Rollback => {
                    let (client, target) = resolve_target(opts.client, opts.output)?;
                    let report = cli::rollback_mcp_config_write(&target, opts.dry_run)?;
                    if opts.json {
                        write_stdout_line(&serde_json::to_string(&json!({
                            "ok": true,
                            "action": "rollback",
                            "client": client.as_str(),
                            "path": report.path.display().to_string(),
                            "backup_path": report.backup_path.display().to_string(),
                            "restored": report.restored,
                            "dry_run": opts.dry_run,
                        }))?)?;
                    } else if opts.dry_run {
                        write_stdout_line(&format!(
                            "[dry-run] would restore {} from {}:\n{}",
                            report.path.display(),
                            report.backup_path.display(),
                            report.rendered.trim_end()
                        ))?;
                    } else {
                        write_stdout_line(&format!(
                            "Restored {} from backup {}",
                            report.path.display(),
                            report.backup_path.display()
                        ))?;
                    }
                }
                cli::ConnectAction::Disconnect => {
                    let (client, target) = resolve_target(opts.client, opts.output)?;
                    let report =
                        cli::remove_mcp_config_entry(&target, client, server_name, opts.dry_run)?;
                    if opts.json {
                        write_stdout_line(&serde_json::to_string(&json!({
                            "ok": true,
                            "action": "disconnect",
                            "client": client.as_str(),
                            "server_name": server_name,
                            "path": report.path.display().to_string(),
                            "backup_path": report.backup_path.as_ref().map(|p| p.display().to_string()),
                            "changed": report.changed,
                            "dry_run": opts.dry_run,
                        }))?)?;
                    } else if opts.dry_run {
                        let status = if report.changed {
                            "would remove"
                        } else {
                            "not present"
                        };
                        let preview = report.rendered.trim_end();
                        if preview.is_empty() {
                            write_stdout_line(&format!(
                                "[dry-run] {} ({status} '{server_name}')",
                                report.path.display(),
                            ))?;
                        } else {
                            write_stdout_line(&format!(
                                "[dry-run] {} ({status} '{server_name}'):\n{preview}",
                                report.path.display(),
                            ))?;
                        }
                    } else if !report.changed {
                        write_stdout_line(&format!(
                            "No changes needed: '{server_name}' is not configured in {}",
                            report.path.display()
                        ))?;
                    } else if let Some(bak) = report.backup_path {
                        write_stdout_line(&format!(
                            "Removed '{server_name}' from {} (backup saved to {})",
                            report.path.display(),
                            bak.display()
                        ))?;
                    } else {
                        write_stdout_line(&format!(
                            "Removed '{server_name}' from {}",
                            report.path.display()
                        ))?;
                    }
                }
                cli::ConnectAction::Connect => {
                    let cfg_policy = policy::PolicyStore::load_default().snapshot();
                    let base_url = if opts.local || opts.port.is_some() {
                        cli::local_bind_url_for_port(opts.port).0
                    } else {
                        crate::resolve_base_url()
                    };
                    let url = cli::resolve_mcp_config_url(
                        &base_url,
                        &crate::read_secret_path(),
                        &cfg_policy,
                        opts.agent.as_deref(),
                        opts.local,
                    )?;
                    if let Some(export_path) = opts.export_mcp_json.as_deref() {
                        let report = cli::export_mcp_json_write(
                            export_path,
                            opts.client,
                            server_name,
                            &url,
                            opts.dry_run,
                        )?;
                        if opts.json && opts.client.is_none() {
                            write_stdout_line(&serde_json::to_string(&json!({
                                "ok": true,
                                "action": "export_mcp_json",
                                "server_name": server_name,
                                "path": report.path.display().to_string(),
                                "backup_path": report.backup_path.as_ref().map(|p| p.display().to_string()),
                                "changed": report.changed,
                                "created": report.created,
                                "dry_run": opts.dry_run,
                            }))?)?;
                        } else if !opts.json {
                            write_stdout_line(&format!(
                                "Exported MCP JSON config to {} (server '{}')",
                                report.path.display(),
                                server_name
                            ))?;
                        }
                        if opts.client.is_none() {
                            return Ok(true);
                        }
                    }
                    let (client, target) = resolve_target(opts.client, opts.output)?;
                    let report = cli::apply_mcp_config_write(
                        &target,
                        client,
                        server_name,
                        &url,
                        opts.dry_run,
                    )?;
                    if opts.json {
                        write_stdout_line(&serde_json::to_string(&json!({
                            "ok": true,
                            "action": "connect",
                            "client": client.as_str(),
                            "server_name": server_name,
                            "path": report.path.display().to_string(),
                            "backup_path": report.backup_path.as_ref().map(|p| p.display().to_string()),
                            "changed": report.changed,
                            "created": report.created,
                            "dry_run": opts.dry_run,
                        }))?)?;
                    } else if opts.dry_run {
                        let action = if report.created {
                            "would create"
                        } else if report.changed {
                            "would update"
                        } else {
                            "already up to date"
                        };
                        write_stdout_line(&format!(
                            "[dry-run] {} ({action}):\n{}",
                            report.path.display(),
                            report.rendered.trim_end()
                        ))?;
                    } else if !report.changed {
                        write_stdout_line(&format!(
                            "Already connected: '{server_name}' is up to date in {}",
                            report.path.display()
                        ))?;
                    } else if let Some(bak) = report.backup_path {
                        write_stdout_line(&format!(
                            "Connected {} in {} (server '{server_name}', backup saved to {})",
                            client.as_str(),
                            report.path.display(),
                            bak.display()
                        ))?;
                    } else {
                        write_stdout_line(&format!(
                            "Connected {} in {} (server '{server_name}')",
                            client.as_str(),
                            report.path.display()
                        ))?;
                    }
                }
            }
            Ok(true)
        }
        "--mcp-config" => {
            let opts = cli::parse_mcp_config_args(rest)?;
            if opts.help {
                write_stdout_line(
                    "USAGE:\n  mini-mcpd --mcp-config [--client <claude|claude-code|cursor|vscode|gemini|codex|opencode|windsurf|zed|cline>] [--agent <id>] [--local] [--port <port>] [--write|--dry-run] [--output <path>] [--server-name <name>]\n\nPrint ready-to-paste JSON config for MCP clients, or safely merge it into the client's config file with --write (atomic write + .bak backup, never clobbers sibling servers).\nUse --dry-run to preview the merged file without writing, --output <path> to target a custom file, --server-name <name> for multi-host setups, and --local to always emit http://127.0.0.1:<port>.",
                )?;
                return Ok(true);
            }
            let cfg_policy = policy::PolicyStore::load_default().snapshot();
            let base_url = if opts.local || opts.port.is_some() {
                cli::local_bind_url_for_port(opts.port).0
            } else {
                crate::resolve_base_url()
            };
            let url = cli::resolve_mcp_config_url(
                &base_url,
                &crate::read_secret_path(),
                &cfg_policy,
                opts.agent.as_deref(),
                opts.local,
            )?;
            let server_name = opts
                .server_name
                .as_deref()
                .unwrap_or(cli::DEFAULT_MCP_SERVER_NAME);
            if opts.write || opts.dry_run {
                let client = opts
                    .client
                    .ok_or_else(|| anyhow::anyhow!("--write and --dry-run require --client"))?;
                let target = match opts.output {
                    Some(p) => p,
                    None => cli::default_client_config_path(client)?,
                };
                let report =
                    cli::apply_mcp_config_write(&target, client, server_name, &url, opts.dry_run)?;
                if opts.dry_run {
                    let action = if report.created {
                        "would create"
                    } else if report.changed {
                        "would update"
                    } else {
                        "already up to date"
                    };
                    write_stdout_line(&format!(
                        "[dry-run] {} ({action}):\n{}",
                        report.path.display(),
                        report.rendered.trim_end()
                    ))?;
                } else if !report.changed {
                    write_stdout_line(&format!(
                        "No changes needed: '{}' is already configured in {}",
                        server_name,
                        report.path.display()
                    ))?;
                } else if let Some(bak) = report.backup_path {
                    write_stdout_line(&format!(
                        "Updated {} (server '{}', backup saved to {})",
                        report.path.display(),
                        server_name,
                        bak.display()
                    ))?;
                } else {
                    write_stdout_line(&format!(
                        "Created {} (server '{}')",
                        report.path.display(),
                        server_name
                    ))?;
                }
            } else {
                let cfg = cli::build_mcp_config_json_named(&url, opts.client, server_name);
                write_stdout_line(&serde_json::to_string_pretty(&cfg)?)?;
            }
            Ok(true)
        }
        "--print-tools" => {
            cli::ensure_no_extra_args(rest, flag)?;
            write_stdout_line(&serde_json::to_string_pretty(&mcp::tool_definitions())?)?;
            Ok(true)
        }
        "--check" => {
            cli::ensure_no_extra_args(rest, flag)?;
            let defs = mcp::tool_definitions();
            let count = defs.as_array().map(|a| a.len()).unwrap_or(0);
            let bytes = serde_json::to_string(&defs)?.len();
            write_stdout_line(
                &json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "tools": count,
                    "schema_bytes": bytes,
                    "est_tokens": bytes / 4
                })
                .to_string(),
            )?;
            Ok(true)
        }
        other => {
            anyhow::bail!("unknown argument '{other}'. Run 'mini-mcpd --help' for usage.");
        }
    }
}
