use super::*;

#[test]
fn ensure_no_extra_args_rejects_trailing_arguments() {
    assert!(ensure_no_extra_args(&[], "--version").is_ok());
    let err = ensure_no_extra_args(&["--bogus".into()], "--version").unwrap_err();
    assert!(err.to_string().contains("--bogus"));
    assert!(err.to_string().contains("--version"));
}

#[test]
fn mcp_config_client_agent_parsing_and_formatting() {
    let url = "https://mini.example.com/mcp-secret";

    assert_eq!(
        parse_mcp_config_args(&[]).unwrap(),
        McpConfigArgs::default()
    );
    assert!(parse_mcp_config_args(&["--help".into()]).unwrap().help);
    assert!(parse_mcp_config_args(&["-h".into()]).unwrap().help);
    assert_eq!(
        build_mcp_config_json(url, None),
        json!({"mcpServers": {"computer-use-mini": {"type": "http", "url": url}}})
    );

    let vscode = parse_mcp_config_args(&["--client".into(), "vscode".into()]).unwrap();
    assert_eq!(vscode.client, Some(McpClient::Vscode));
    assert_eq!(
        build_mcp_config_json(url, vscode.client),
        json!({"servers": {"computer-use-mini": {"type": "http", "url": url}}})
    );

    let cursor = parse_mcp_config_args(&["--client=Cursor".into()]).unwrap();
    assert_eq!(
        build_mcp_config_json(url, cursor.client),
        json!({"mcpServers": {"computer-use-mini": {"url": url}}})
    );

    let combo =
        parse_mcp_config_args(&["--agent=agent-1".into(), "--client".into(), "gemini".into()])
            .unwrap();
    assert_eq!(combo.client, Some(McpClient::Gemini));
    assert_eq!(combo.agent.as_deref(), Some("agent-1"));
    assert_eq!(
        build_mcp_config_json(url, combo.client),
        json!({"mcpServers": {"computer-use-mini": {"httpUrl": url}}})
    );

    let codex = parse_mcp_config_args(&["--client".into(), "codex".into()]).unwrap();
    assert_eq!(codex.client, Some(McpClient::Codex));
    assert_eq!(codex.client.unwrap().as_str(), "codex");
    assert_eq!(
        build_mcp_config_json(url, codex.client),
        json!({"mcpServers": {"computer-use-mini": {"type": "http", "url": url}}})
    );
    assert_eq!(McpClient::parse("codex-cli").unwrap(), McpClient::Codex);

    let opencode = parse_mcp_config_args(&["--client".into(), "opencode".into()]).unwrap();
    assert_eq!(opencode.client, Some(McpClient::Opencode));
    assert_eq!(opencode.client.unwrap().as_str(), "opencode");
    assert_eq!(McpClient::parse("open-code").unwrap(), McpClient::Opencode);
    assert_eq!(
        build_mcp_config_json(url, opencode.client),
        json!({"mcp": {"computer-use-mini": {"type": "remote", "url": url, "enabled": true}}})
    );

    let windsurf = parse_mcp_config_args(&["--client".into(), "windsurf".into()]).unwrap();
    assert_eq!(windsurf.client, Some(McpClient::Windsurf));
    assert_eq!(windsurf.client.unwrap().as_str(), "windsurf");
    assert_eq!(
        build_mcp_config_json(url, windsurf.client),
        json!({"mcpServers": {"computer-use-mini": {"serverUrl": url}}})
    );

    let zed = parse_mcp_config_args(&["--client".into(), "zed".into()]).unwrap();
    assert_eq!(zed.client, Some(McpClient::Zed));
    assert_eq!(zed.client.unwrap().as_str(), "zed");
    assert_eq!(
        build_mcp_config_json(url, zed.client),
        json!({"context_servers": {"computer-use-mini": {"source": "custom", "url": url}}})
    );

    let cline = parse_mcp_config_args(&["--client".into(), "cline".into()]).unwrap();
    assert_eq!(cline.client, Some(McpClient::Cline));
    assert_eq!(cline.client.unwrap().as_str(), "cline");
    assert_eq!(
        build_mcp_config_json(url, cline.client),
        json!({"mcpServers": {"computer-use-mini": {"type": "streamableHttp", "url": url}}})
    );

    let mut pol = policy::PolicyConfig::default();
    pol.agents.push(policy::AgentProfile::test_fixture(
        "agent-1",
        "Agent 1",
        "/mcp-agent1",
        true,
    ));
    assert_eq!(
        resolve_mcp_config_url("https://mini.example.com", "/mcp-main", &pol, None, false).unwrap(),
        "https://mini.example.com/mcp-main"
    );
    assert_eq!(
        resolve_mcp_config_url(
            "https://mini.example.com",
            "/mcp-main",
            &pol,
            Some("agent-1"),
            false
        )
        .unwrap(),
        "https://mini.example.com/mcp-agent1"
    );
    assert!(resolve_mcp_config_url(
        "https://mini.example.com",
        "/mcp-main",
        &pol,
        Some("missing"),
        false
    )
    .is_err());

    for bad in [
        vec!["--client".into()],
        vec!["--client=".into()],
        vec!["--client".into(), "unknown".into()],
        vec!["--agent".into()],
        vec!["--agent=".into()],
        vec!["--agent".into(), "has space".into()],
        vec!["--port".into()],
        vec!["--port=0".into()],
        vec!["--port=8790".into(), "--port=8791".into()],
        vec!["--bogus".into()],
    ] {
        assert!(parse_mcp_config_args(&bad).is_err());
    }
}

#[test]
fn mcp_config_local_flag_ignores_public_base_url_and_supports_client_agent_port() {
    let parsed = parse_mcp_config_args(&[
        "--local".into(),
        "--client".into(),
        "cursor".into(),
        "--agent".into(),
        "agent-1".into(),
        "--port".into(),
        "9876".into(),
    ])
    .unwrap();
    assert_eq!(
        parsed,
        McpConfigArgs {
            client: Some(McpClient::Cursor),
            agent: Some("agent-1".into()),
            local: true,
            port: Some(9876),
            ..Default::default()
        }
    );

    let mut pol = policy::PolicyConfig::default();
    pol.public_base_url = Some("https://public.example.com".into());
    pol.agents.push(policy::AgentProfile::test_fixture(
        "agent-1",
        "Agent 1",
        "/mcp-agent1",
        true,
    ));

    let (loopback_base, _, port) = local_bind_url_for_port(parsed.port);
    assert_eq!(port, 9876);
    assert_eq!(loopback_base, "http://127.0.0.1:9876");

    // Without --local, public_base_url wins
    assert_eq!(
        resolve_mcp_config_url(&loopback_base, "/mcp-main", &pol, None, false).unwrap(),
        "https://public.example.com/mcp-main"
    );
    // With --local, public_base_url is ignored for both primary and agent
    assert_eq!(
        resolve_mcp_config_url(&loopback_base, "/mcp-main", &pol, None, true).unwrap(),
        "http://127.0.0.1:9876/mcp-main"
    );
    let agent_local_url = resolve_mcp_config_url(
        &loopback_base,
        "/mcp-main",
        &pol,
        parsed.agent.as_deref(),
        parsed.local,
    )
    .unwrap();
    assert_eq!(agent_local_url, "http://127.0.0.1:9876/mcp-agent1");
    assert_eq!(
        build_mcp_config_json(&agent_local_url, parsed.client),
        json!({"mcpServers": {"computer-use-mini": {"url": "http://127.0.0.1:9876/mcp-agent1"}}})
    );
}

#[test]
fn status_reload_and_update_parsing_help_duplicates_and_formatting() {
    assert_eq!(parse_status_args(&[]).unwrap(), StatusArgs::default());
    assert!(parse_status_args(&["--help".into()]).unwrap().help);
    assert!(parse_status_args(&["-h".into()]).unwrap().help);
    assert_eq!(
        parse_status_args(&["--json".into(), "--port=9001".into()]).unwrap(),
        StatusArgs {
            json: true,
            port: Some(9001),
            help: false,
        }
    );
    assert!(parse_status_args(&["--port=9001".into(), "--port=9002".into()]).is_err());
    assert!(parse_status_args(&["--port=0".into()]).is_err());
    assert!(parse_status_args(&["--nope".into()]).is_err());

    assert_eq!(
        parse_reload_extension_args(&["--port".into(), "8795".into()]).unwrap(),
        ReloadExtensionArgs {
            port: Some(8795),
            help: false,
        }
    );
    assert!(
        parse_reload_extension_args(&["--help".into()])
            .unwrap()
            .help
    );
    assert!(parse_reload_extension_args(&["--port=8790".into(), "--port=8791".into()]).is_err());
    assert!(parse_reload_extension_args(&["--json".into()]).is_err());

    let upd_check = parse_update_args(&["--check".into()]).unwrap();
    assert!(upd_check.check_only && !upd_check.json && !upd_check.help);
    let upd_check_json = parse_update_args(&["--check".into(), "--json".into()]).unwrap();
    assert!(upd_check_json.check_only && upd_check_json.json && !upd_check_json.help);
    assert!(parse_update_args(&["-h".into()]).unwrap().help);
    assert!(parse_update_args(&["--unknown".into()]).is_err());

    let online = json!({
        "version": "0.9.5",
        "tools": 21,
        "extension": {"connected": true, "version": "0.9.5"}
    });
    assert_eq!(
        format_status_line(&online),
        "mini-mcpd v0.9.5 · online · 21 tools · extension v0.9.5 (connected)"
    );
    let offline_ext = json!({
        "version": "0.9.5",
        "tools": 21,
        "extension": {"connected": false, "version": null}
    });
    assert_eq!(
        format_status_line(&offline_ext),
        "mini-mcpd v0.9.5 · online · 21 tools · extension (disconnected)"
    );
    assert_eq!(
        format_status_offline_line("127.0.0.1:8790"),
        "mini-mcpd · offline (127.0.0.1:8790)"
    );
    assert_eq!(
        format_status_offline_json(8790, "connection refused at 127.0.0.1:8790"),
        json!({"status": "offline", "port": 8790, "error": "connection refused at 127.0.0.1:8790"})
    );
}

#[test]
fn doctor_formatting_json_strict_help_and_schtasks() {
    assert_eq!(parse_doctor_args(&[]).unwrap(), DoctorArgs::default());
    assert!(parse_doctor_args(&["--help".into()]).unwrap().help);
    assert!(parse_doctor_args(&["-h".into()]).unwrap().help);
    assert_eq!(
        parse_doctor_args(&["--strict".into(), "--json".into()]).unwrap(),
        DoctorArgs {
            strict: true,
            json: true,
            help: false,
        }
    );
    assert!(parse_doctor_args(&["--unknown".into()]).is_err());

    let checks = vec![
        DoctorCheck::new("binary", DoctorStatus::Pass, "v0.9.5"),
        DoctorCheck::new("daemon /health", DoctorStatus::Warn, "unreachable"),
    ];
    assert_eq!(doctor_exit_code(&checks), 0);
    let report = format_doctor_report(&checks);
    assert!(report.contains("[PASS] binary") && report.contains("1 passed, 1 warnings, 0 failed"));
    let doc_json = format_doctor_json(&checks);
    assert_eq!(doc_json["ok"], true);
    assert_eq!(doc_json["checks"][1]["status"], "warn");

    let strict_checks = vec![
        DoctorCheck::new("binary", DoctorStatus::Pass, "v0.9.5"),
        DoctorCheck::new("daemon /health", DoctorStatus::Fail, "unreachable"),
    ];
    assert_eq!(doctor_exit_code(&strict_checks), 1);
    assert_eq!(format_doctor_json(&strict_checks)["ok"], false);

    let health_json = json!({
        "version": "0.9.5",
        "tools": 21,
        "extension": {"connected": true, "agent_windows": 2}
    });
    assert_eq!(
        format_health_summary(&health_json),
        "v0.9.5, 21 tools, MV3 extension: connected, 2 agent windows"
    );
    assert_eq!(
        parse_schtasks_status("TaskName: \\ComputerUseMiniMcp\nStatus: Running\n").as_deref(),
        Some("Running")
    );
    assert_eq!(parse_schtasks_status("TaskName: \\Other\n"), None);
}

#[test]
fn doctor_classifies_windows_task_status() {
    let (st, detail) = classify_windows_task_status("Running", false);
    assert_eq!(st, DoctorStatus::Pass);
    assert_eq!(detail, "ComputerUseMiniMcp (Running)");

    let (st, detail) = classify_windows_task_status("Ready", true);
    assert_eq!(st, DoctorStatus::Pass);
    assert_eq!(detail, "ComputerUseMiniMcp (Ready; daemon live)");

    let (st, detail) = classify_windows_task_status("Ready", false);
    assert_eq!(st, DoctorStatus::Warn);
    assert_eq!(detail, "ComputerUseMiniMcp (Ready)");

    let (st, detail) = classify_windows_task_status("Disabled", true);
    assert_eq!(st, DoctorStatus::Warn);
    assert_eq!(detail, "ComputerUseMiniMcp (Disabled)");
}

#[cfg(unix)]
#[test]
fn doctor_policy_file_permission_check() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-doctor-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("policy.json");

    let missing = check_policy_file(&file);
    assert_eq!(missing.status, DoctorStatus::Warn);

    std::fs::write(&file, "{}").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let loose = check_policy_file(&file);
    assert_eq!(loose.status, DoctorStatus::Warn);
    assert!(loose.detail.contains("0644"));

    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let strict = check_policy_file(&file);
    assert_eq!(strict.status, DoctorStatus::Pass);
    assert!(strict.detail.contains("0600"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_parses_loginctl_linger_output() {
    assert_eq!(parse_linger_output("Linger=yes\n"), Some(true));
    assert_eq!(parse_linger_output("Linger=no\n"), Some(false));
    assert_eq!(parse_linger_output("Other=yes\n"), None);
}

#[test]
fn mcp_config_write_and_dry_run_arg_parsing() {
    let parsed = parse_mcp_config_args(&[
        "--client".into(),
        "cursor".into(),
        "--write".into(),
        "--output".into(),
        "/tmp/custom-mcp.json".into(),
        "--server-name=mini-linux".into(),
    ])
    .unwrap();
    assert_eq!(parsed.client, Some(McpClient::Cursor));
    assert!(parsed.write);
    assert!(!parsed.dry_run);
    assert_eq!(
        parsed.output.as_deref(),
        Some(std::path::Path::new("/tmp/custom-mcp.json"))
    );
    assert_eq!(parsed.server_name.as_deref(), Some("mini-linux"));

    let dry = parse_mcp_config_args(&["--client=zed".into(), "--dry-run".into()]).unwrap();
    assert!(dry.dry_run);
    assert!(!dry.write);

    let apply = parse_mcp_config_args(&["--client=gemini".into(), "--apply".into()]).unwrap();
    assert!(apply.write);

    assert!(parse_mcp_config_args(&["--write".into()]).is_err());
    assert!(parse_mcp_config_args(&["--dry-run".into()]).is_err());
    assert!(parse_mcp_config_args(&["--output".into(), "/tmp/a.json".into()]).is_err());
    assert!(parse_mcp_config_args(&[
        "--client=claude".into(),
        "--server-name".into(),
        "bad name".into(),
    ])
    .is_err());

    assert_eq!(
        build_mcp_config_json_named(
            "http://127.0.0.1:8787/mcp-x",
            Some(McpClient::Cursor),
            "mini-linux"
        ),
        json!({"mcpServers": {"mini-linux": {"url": "http://127.0.0.1:8787/mcp-x"}}})
    );
}

#[test]
fn connect_cli_arg_parsing_covers_all_clients_actions_and_conflicts() {
    assert!(
        parse_connect_args(&["--help".into()], ConnectAction::Connect)
            .unwrap()
            .help
    );

    let cc = parse_connect_args(
        &[
            "claude-code".into(),
            "--dry-run".into(),
            "--local".into(),
            "--port=8790".into(),
            "--agent".into(),
            "ops-1".into(),
            "--output".into(),
            "/tmp/cc.json".into(),
            "--server-name".into(),
            "mini-box".into(),
            "--json".into(),
        ],
        ConnectAction::Connect,
    )
    .unwrap();
    assert_eq!(cc.client, Some(McpClient::ClaudeCode));
    assert_eq!(cc.action, ConnectAction::Connect);
    assert!(cc.dry_run);
    assert!(cc.local);
    assert_eq!(cc.port, Some(8790));
    assert_eq!(cc.agent.as_deref(), Some("ops-1"));
    assert_eq!(
        cc.output.as_deref(),
        Some(std::path::Path::new("/tmp/cc.json"))
    );
    assert_eq!(cc.server_name.as_deref(), Some("mini-box"));
    assert!(cc.json);

    let rb = parse_connect_args(
        &[
            "--client=cursor".into(),
            "--rollback".into(),
            "--config-path=/tmp/cursor.json".into(),
        ],
        ConnectAction::Connect,
    )
    .unwrap();
    assert_eq!(rb.client, Some(McpClient::Cursor));
    assert_eq!(rb.action, ConnectAction::Rollback);
    assert_eq!(
        rb.output.as_deref(),
        Some(std::path::Path::new("/tmp/cursor.json"))
    );

    let disc = parse_connect_args(&["codex".into()], ConnectAction::Disconnect).unwrap();
    assert_eq!(disc.client, Some(McpClient::Codex));
    assert_eq!(disc.action, ConnectAction::Disconnect);

    // Trailing --output (must not panic on eager evaluation) and duplicate --output/--config-path
    let trailing = parse_connect_args(
        &[
            "cursor".into(),
            "--output".into(),
            "/tmp/trailing.json".into(),
        ],
        ConnectAction::Connect,
    )
    .unwrap();
    assert_eq!(
        trailing.output.as_deref(),
        Some(std::path::Path::new("/tmp/trailing.json"))
    );
    assert!(parse_connect_args(
        &[
            "cursor".into(),
            "--output".into(),
            "/tmp/a.json".into(),
            "--config-path".into(),
            "/tmp/b.json".into(),
        ],
        ConnectAction::Connect
    )
    .is_err());

    // disconnect subcommand rejects contradictory --rollback / --undo
    assert!(parse_connect_args(
        &["cursor".into(), "--rollback".into()],
        ConnectAction::Disconnect
    )
    .is_err());
    assert!(parse_connect_args(
        &["cursor".into(), "--undo".into()],
        ConnectAction::Disconnect
    )
    .is_err());

    // Missing client, duplicate client, and conflicting actions fail closed
    assert!(parse_connect_args(&[], ConnectAction::Connect).is_err());
    assert!(parse_connect_args(&["cursor".into(), "zed".into()], ConnectAction::Connect).is_err());
    assert!(parse_connect_args(
        &["cursor".into(), "--rollback".into(), "--disconnect".into()],
        ConnectAction::Connect
    )
    .is_err());
    assert!(parse_connect_args(
        &["cursor".into(), "--rollback".into(), "--local".into()],
        ConnectAction::Connect
    )
    .is_err());
    assert!(parse_connect_args(
        &["cursor".into(), "--disconnect".into(), "--port=8790".into()],
        ConnectAction::Connect
    )
    .is_err());
}

#[test]
fn connect_hardening_preserves_original_bak_snapshots_rollback_and_blocks_symlinks() {
    assert!(cli_mcp_write::validate_server_name(".").is_err());
    assert!(cli_mcp_write::validate_server_name("..").is_err());
    assert!(cli_mcp_write::validate_server_name("-leading").is_err());

    let tmp = std::env::temp_dir().join(format!(
        "mini-mcpd-hardening-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    // Missing file disconnect returns empty rendered string
    let missing = tmp.join("does-not-exist.json");
    let miss_rep =
        remove_mcp_config_entry(&missing, McpClient::Cursor, DEFAULT_MCP_SERVER_NAME, true)
            .unwrap();
    assert!(!miss_rep.changed);
    assert!(miss_rep.rendered.is_empty());

    // Consecutive writes preserve original pre-automation .bak; rollback snapshots manual edits
    let target = tmp.join("cursor.json");
    let original = "{\n  \"theme\": \"light\"\n}\n";
    std::fs::write(&target, original).unwrap();

    let w1 = apply_mcp_config_write(
        &target,
        McpClient::Cursor,
        DEFAULT_MCP_SERVER_NAME,
        "http://127.0.0.1:8787/mcp-1",
        false,
    )
    .unwrap();
    let bak = w1.backup_path.unwrap();
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), original);

    let _w2 = apply_mcp_config_write(
        &target,
        McpClient::Cursor,
        DEFAULT_MCP_SERVER_NAME,
        "http://127.0.0.1:8787/mcp-2",
        false,
    )
    .unwrap();
    // Original .bak must not be clobbered by second write
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), original);

    let rb = rollback_mcp_config_write(&target, false).unwrap();
    assert!(rb.restored);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
    let pre_rb = tmp.join("cursor.json.pre-rollback.bak");
    assert!(pre_rb.exists());
    assert!(std::fs::read_to_string(&pre_rb).unwrap().contains("mcp-2"));

    #[cfg(unix)]
    {
        // Dry-run must catch a symlinked .bak before real execution
        let real_file = tmp.join("real.json");
        std::fs::write(&real_file, "{}\n").unwrap();
        let sym_bak_target = tmp.join("dry-bak.json");
        std::fs::write(&sym_bak_target, "{}\n").unwrap();
        let sym_bak = tmp.join("dry-bak.json.bak");
        std::os::unix::fs::symlink(&real_file, &sym_bak).unwrap();
        let dry_err = apply_mcp_config_write(
            &sym_bak_target,
            McpClient::Cursor,
            DEFAULT_MCP_SERVER_NAME,
            "http://127.0.0.1:8787/mcp-3",
            true,
        )
        .unwrap_err();
        assert!(dry_err.to_string().contains("symlink"));

        // Symlinked parent directory is rejected
        let real_dir = tmp.join("real-dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = tmp.join("sym-dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let sym_parent_err = apply_mcp_config_write(
            &sym_dir.join("mcp.json"),
            McpClient::Cursor,
            DEFAULT_MCP_SERVER_NAME,
            "http://127.0.0.1:8787/mcp-4",
            false,
        )
        .unwrap_err();
        assert!(sym_parent_err.to_string().contains("symlink"));
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn parse_connect_list_and_status_flags_and_reject_conflicts() {
    let list = parse_connect_args(&["--list".to_string()], ConnectAction::Connect).unwrap();
    assert_eq!(list.action, ConnectAction::List);
    assert!(list.client.is_none());
    assert!(!list.json);

    let status_json = parse_connect_args(
        &[
            "--status".to_string(),
            "--json".to_string(),
            "--server-name".to_string(),
            "work-mini".to_string(),
        ],
        ConnectAction::Connect,
    )
    .unwrap();
    assert_eq!(status_json.action, ConnectAction::List);
    assert!(status_json.json);
    assert_eq!(status_json.server_name.as_deref(), Some("work-mini"));

    // Contradictory combinations must fail closed
    assert!(parse_connect_args(
        &["--list".to_string(), "--rollback".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &["--list".to_string(), "--disconnect".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(&["--list".to_string()], ConnectAction::Disconnect,).is_err());
    assert!(parse_connect_args(
        &["cursor".to_string(), "--list".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &["--list".to_string(), "--dry-run".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &[
            "--list".to_string(),
            "--output".to_string(),
            "/tmp/a.json".to_string()
        ],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &[
            "--list".to_string(),
            "--agent".to_string(),
            "research".to_string()
        ],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &["--list".to_string(), "--local".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &[
            "--list".to_string(),
            "--port".to_string(),
            "8790".to_string()
        ],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &["--status".to_string(), "--rollback".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &["--status".to_string(), "--disconnect".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &["--status".to_string(), "--dry-run".to_string()],
        ConnectAction::Connect,
    )
    .is_err());
    assert!(parse_connect_args(
        &[
            "--status".to_string(),
            "--output".to_string(),
            "/tmp/a.json".to_string()
        ],
        ConnectAction::Connect,
    )
    .is_err());
}
