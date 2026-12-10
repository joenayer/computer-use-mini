use super::*;

#[test]
fn mcp_config_client_agent_parsing_and_formatting() {
    let url = "https://mini.example.com/mcp-secret";

    assert_eq!(
        parse_mcp_config_args(&[]).unwrap(),
        McpConfigArgs::default()
    );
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

    let mut pol = policy::PolicyConfig::default();
    pol.agents.push(policy::AgentProfile {
        id: "agent-1".into(),
        name: "Agent 1".into(),
        enabled: true,
        secret_path: "/mcp-agent1".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        preset: "standard".into(),
        color: "#3b82f6".into(),
        permissions: policy::PermissionSet::default(),
        input_seat: Default::default(),
        virtual_monitor: Default::default(),
    });
    assert_eq!(
        resolve_mcp_config_url("https://mini.example.com", "/mcp-main", &pol, None).unwrap(),
        "https://mini.example.com/mcp-main"
    );
    assert_eq!(
        resolve_mcp_config_url(
            "https://mini.example.com",
            "/mcp-main",
            &pol,
            Some("agent-1")
        )
        .unwrap(),
        "https://mini.example.com/mcp-agent1"
    );
    assert!(resolve_mcp_config_url(
        "https://mini.example.com",
        "/mcp-main",
        &pol,
        Some("missing")
    )
    .is_err());

    for bad in [
        vec!["--client".into()],
        vec!["--client=".into()],
        vec!["--client".into(), "unknown".into()],
        vec!["--agent".into()],
        vec!["--agent=".into()],
        vec!["--agent".into(), "has space".into()],
        vec!["--bogus".into()],
    ] {
        assert!(parse_mcp_config_args(&bad).is_err());
    }
}

#[test]
fn status_and_reload_parsing_and_formatting() {
    assert_eq!(parse_status_args(&[]).unwrap(), StatusArgs::default());
    assert_eq!(
        parse_status_args(&["--json".into(), "--port=9001".into()]).unwrap(),
        StatusArgs {
            json: true,
            port: Some(9001)
        }
    );
    assert_eq!(
        parse_reload_extension_args(&["--port".into(), "8795".into()]).unwrap(),
        Some(8795)
    );
    assert!(parse_status_args(&["--port=0".into()]).is_err());
    assert!(parse_status_args(&["--nope".into()]).is_err());
    assert!(parse_reload_extension_args(&["--json".into()]).is_err());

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
        format_status_offline_line(8790),
        "mini-mcpd · offline (127.0.0.1:8790)"
    );
    assert_eq!(
        format_status_offline_json(8790, "connection refused"),
        json!({"status": "offline", "port": 8790, "error": "connection refused"})
    );
}

#[test]
fn doctor_formatting_json_strict_and_schtasks() {
    assert_eq!(parse_doctor_args(&[]).unwrap(), DoctorArgs::default());
    assert_eq!(
        parse_doctor_args(&["--strict".into(), "--json".into()]).unwrap(),
        DoctorArgs {
            strict: true,
            json: true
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
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("policy.json");

    // Missing file -> Warn
    let missing = check_policy_file(&file);
    assert_eq!(missing.status, DoctorStatus::Warn);

    // Mode 0644 -> Warn
    fs::write(&file, "{}").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let loose = check_policy_file(&file);
    assert_eq!(loose.status, DoctorStatus::Warn);
    assert!(loose.detail.contains("0644"));

    // Mode 0600 -> Pass
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let strict = check_policy_file(&file);
    assert_eq!(strict.status, DoctorStatus::Pass);
    assert!(strict.detail.contains("0600"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_parses_loginctl_linger_output() {
    assert_eq!(parse_linger_output("Linger=yes\n"), Some(true));
    assert_eq!(parse_linger_output("Linger=no\n"), Some(false));
    assert_eq!(parse_linger_output("Other=yes\n"), None);
}
