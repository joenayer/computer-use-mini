use super::*;
use crate::cli::cli_mcp_write::{ClientInspection, ClientStatus};
use crate::cli::McpClient;
use std::path::PathBuf;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "mini-mcpd-doctor-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn extension_check_handles_connected_mismatch_disconnected_and_custom_port() {
    let pkg_ver = env!("CARGO_PKG_VERSION");

    let ok_body = json!({
        "extension": {
            "connected": true,
            "browser": "Chrome",
            "version": pkg_ver,
            "agent_windows": 1
        }
    });
    let pass = check_extension_status(Some(&ok_body), 8790);
    assert_eq!(pass.name, "extension");
    assert_eq!(pass.status, DoctorStatus::Pass);
    assert!(pass.detail.contains(pkg_ver));
    assert!(!pass.detail.contains("custom port"));

    let mismatch_body = json!({
        "extension": {
            "connected": true,
            "browser": "Chrome",
            "version": "0.0.1",
            "agent_windows": 0
        }
    });
    let mismatch = check_extension_status(Some(&mismatch_body), 8790);
    assert_eq!(mismatch.status, DoctorStatus::Warn);
    assert!(mismatch.detail.contains("0.0.1"));
    assert!(mismatch.detail.contains(pkg_ver));

    let disc_body = json!({
        "extension": {
            "connected": false,
            "version": null,
            "agent_windows": 0
        }
    });
    let disc = check_extension_status(Some(&disc_body), 9999);
    assert_eq!(disc.status, DoctorStatus::Warn);
    assert!(disc.detail.contains("disconnected"));
    assert!(disc.detail.contains("9999"));

    let unreachable = check_extension_status(None, 9999);
    assert_eq!(unreachable.status, DoctorStatus::Warn);
    assert!(unreachable.detail.contains("9999"));
}

#[test]
fn linux_keyring_helpers_parse_windows_detect_chrome_flags_and_classify_states() {
    assert_eq!(parse_xdotool_window_ids(""), 0);
    assert_eq!(parse_xdotool_window_ids("44040220\n  44040227 \n\n"), 2);
    assert_eq!(parse_xdotool_window_ids("err: no display\n12345\n"), 1);

    assert!(is_interactive_chrome_without_basic_store(&[
        "/opt/google/chrome/chrome"
    ]));
    assert!(is_interactive_chrome_without_basic_store(&[
        "google-chrome-stable",
        "--enable-features=UseOzonePlatform"
    ]));
    assert!(!is_interactive_chrome_without_basic_store(&[
        "/opt/google/chrome/chrome",
        "--password-store=basic"
    ]));
    assert!(!is_interactive_chrome_without_basic_store(&[
        "/opt/google/chrome/chrome",
        "--type=renderer"
    ]));
    assert!(!is_interactive_chrome_without_basic_store(&[
        "/opt/google/chrome/chrome",
        "--headless=new"
    ]));
    assert!(!is_interactive_chrome_without_basic_store(&[
        "/opt/google/chrome/chrome",
        "--user-data-dir=/tmp/google-chrome-mcp"
    ]));
    assert!(!is_interactive_chrome_without_basic_store(&[
        "/usr/bin/bash"
    ]));
    assert!(!is_interactive_chrome_without_basic_store(&[]));

    let blocked = classify_linux_keyring_state(false, 2, true, true);
    assert_eq!(blocked.name, "keyring");
    assert_eq!(blocked.status, DoctorStatus::Warn);
    assert!(blocked.detail.contains("2 visible window(s)"));
    assert!(blocked.detail.contains("blocking Chrome NetworkService"));

    let prompt_while_connected = classify_linux_keyring_state(true, 1, true, true);
    assert_eq!(prompt_while_connected.status, DoctorStatus::Warn);
    assert!(prompt_while_connected
        .detail
        .contains("1 visible window(s)"));

    let suspected = classify_linux_keyring_state(false, 0, true, true);
    assert_eq!(suspected.status, DoctorStatus::Warn);
    assert!(suspected.detail.contains("--password-store=basic"));

    let healthy = classify_linux_keyring_state(true, 0, true, true);
    assert_eq!(healthy.status, DoctorStatus::Pass);
    assert!(healthy.detail.contains("no blocking"));

    let basic_store_ok = classify_linux_keyring_state(false, 0, true, false);
    assert_eq!(basic_store_ok.status, DoctorStatus::Pass);
}

#[test]
fn policy_check_warns_when_missing() {
    let dir = TempDir::new("missing");
    let file = dir.path().join("policy.json");

    let res = check_policy_file(&file);
    assert_eq!(res.name, "policy");
    assert_eq!(res.status, DoctorStatus::Warn);
    assert!(res.detail.contains("not found (using built-in defaults)"));
}

#[test]
fn policy_check_fails_on_invalid_json_without_leaking_secrets() {
    let dir = TempDir::new("badjson");
    let file = dir.path().join("policy.json");
    let invalid_cases = [
        r#"{"primary_secret_path": "/super-secret-token-xyz", broken"#,
        "[]",
        r#""super-secret-token-xyz""#,
        "null",
        r#"{"primary_enabled":"yes","primary_secret_path":"/super-secret-token-xyz"}"#,
    ];

    for payload in invalid_cases {
        fs::write(&file, payload).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let res = check_policy_file(&file);
        assert_eq!(res.name, "policy");
        assert_eq!(res.status, DoctorStatus::Fail, "payload: {payload}");
        assert!(res.detail.contains("invalid policy JSON"));
        assert!(!res.detail.contains("super-secret-token-xyz"));
    }
}

#[cfg(unix)]
#[test]
fn policy_check_fails_on_symlink() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("symlink");
    let target = dir.path().join("real-policy.json");
    let link = dir.path().join("policy.json");
    fs::write(&target, "{}").unwrap();
    symlink(&target, &link).unwrap();

    let res = check_policy_file(&link);
    assert_eq!(res.name, "policy");
    assert_eq!(res.status, DoctorStatus::Fail);
    assert!(res.detail.contains("symlink"));
}

#[test]
fn policy_check_fails_on_directory() {
    let dir = TempDir::new("dir");
    let res = check_policy_file(dir.path());
    assert_eq!(res.name, "policy");
    assert_eq!(res.status, DoctorStatus::Fail);
    assert!(res.detail.contains("not a regular file"));
}

#[test]
fn policy_check_enforces_exact_512_kib_size_boundary() {
    let dir = TempDir::new("size-boundary");
    let file = dir.path().join("policy.json");

    // Exact 512 KiB valid JSON must pass size check
    let mut exact = String::from("{}");
    exact.push_str(&" ".repeat((MAX_POLICY_FILE_BYTES as usize) - 2));
    assert_eq!(exact.len() as u64, MAX_POLICY_FILE_BYTES);
    fs::write(&file, &exact).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let ok = check_policy_file(&file);
    assert_eq!(ok.status, DoctorStatus::Pass);

    // 512 KiB + 1 byte must fail
    exact.push(' ');
    assert_eq!(exact.len() as u64, MAX_POLICY_FILE_BYTES + 1);
    fs::write(&file, &exact).unwrap();
    let too_big = check_policy_file(&file);
    assert_eq!(too_big.name, "policy");
    assert_eq!(too_big.status, DoctorStatus::Fail);
    assert!(too_big.detail.contains("512 KiB"));
}

#[test]
fn policy_check_reports_agent_summary_permissions_and_redacts_secrets() {
    let dir = TempDir::new("summary");
    let file = dir.path().join("policy.json");

    // Primary disabled, 0 agents, 0600 -> Pass
    fs::write(
        &file,
        r#"{"primary_enabled":false,"primary_secret_path":"/ultra-secret-999","agents":[]}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let disabled = check_policy_file(&file);
    assert_eq!(disabled.name, "policy");
    assert_eq!(disabled.status, DoctorStatus::Pass);
    assert!(disabled.detail.contains("0 agent(s)"));
    assert!(disabled.detail.contains("primary disabled"));
    assert!(!disabled.detail.contains("ultra-secret-999"));
    #[cfg(unix)]
    assert!(disabled.detail.contains("mode 0600"));

    // Primary enabled, 2 agents -> Pass (0600) and Warn (0644)
    let two_agents = json!({
        "primary_enabled": true,
        "primary_secret_path": "/ultra-secret-999",
        "agents": [
            {
                "id": "a1",
                "name": "Alpha",
                "secret_path": "/agent-secret-1",
                "created_at": "2026-12-22T00:00:00Z",
                "preset": "coder",
                "enabled": true,
                "permissions": serde_json::to_value(policy::PermissionSet::default()).unwrap()
            },
            {
                "id": "a2",
                "name": "Beta",
                "secret_path": "/agent-secret-2",
                "created_at": "2026-12-22T00:00:00Z",
                "preset": "readonly",
                "enabled": true,
                "permissions": serde_json::to_value(policy::PermissionSet::default()).unwrap()
            }
        ]
    });
    fs::write(&file, two_agents.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let enabled = check_policy_file(&file);
    assert_eq!(enabled.status, DoctorStatus::Pass);
    assert!(enabled.detail.contains("2 agent(s)"));
    assert!(enabled.detail.contains("primary enabled"));
    assert!(!enabled.detail.contains("ultra-secret-999"));
    assert!(!enabled.detail.contains("agent-secret-1"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let loose = check_policy_file(&file);
        assert_eq!(loose.status, DoctorStatus::Warn);
        assert!(loose.detail.contains("mode 0644"));
        assert!(loose.detail.contains("expected 0600"));
        assert!(loose.detail.contains("chmod 600"));
        assert!(loose.detail.contains("2 agent(s)"));
    }
}

fn mock_inspection(client: McpClient, status: ClientStatus) -> ClientInspection {
    ClientInspection {
        client,
        path: PathBuf::from(format!("/tmp/{}.json", client.as_str())),
        status,
        has_backup: false,
        detail: None,
    }
}

#[test]
fn mcp_clients_check_classifies_connected_empty_and_errors() {
    let empty_slice = classify_mcp_clients(&[]);
    assert_eq!(empty_slice.name, "mcp clients");
    assert_eq!(empty_slice.status, DoctorStatus::Warn);
    assert_eq!(
        empty_slice.detail,
        "0/0 connected (run: mini-mcpd connect <client>)"
    );

    let connected = vec![
        mock_inspection(McpClient::Claude, ClientStatus::Connected),
        mock_inspection(McpClient::Cursor, ClientStatus::Connected),
        mock_inspection(McpClient::Vscode, ClientStatus::NotFound),
    ];
    let pass = classify_mcp_clients(&connected);
    assert_eq!(pass.name, "mcp clients");
    assert_eq!(pass.status, DoctorStatus::Pass);
    assert!(pass.detail.contains("2/3 connected"));
    assert!(pass.detail.contains("claude"));
    assert!(pass.detail.contains("cursor"));

    let none_with_detected = vec![
        mock_inspection(McpClient::Claude, ClientStatus::Configured),
        mock_inspection(McpClient::Cursor, ClientStatus::Detected),
        mock_inspection(McpClient::Vscode, ClientStatus::NotFound),
    ];
    let warn_none = classify_mcp_clients(&none_with_detected);
    assert_eq!(warn_none.status, DoctorStatus::Warn);
    assert!(warn_none.detail.contains("0/3 connected"));
    assert!(warn_none.detail.contains("2 detected"));
    assert!(warn_none.detail.contains("mini-mcpd connect"));

    let none_at_all = vec![mock_inspection(McpClient::Claude, ClientStatus::NotFound)];
    let warn_empty = classify_mcp_clients(&none_at_all);
    assert_eq!(warn_empty.status, DoctorStatus::Warn);
    assert!(warn_empty.detail.contains("0/1 connected"));
    assert!(!warn_empty.detail.contains("detected"));

    let with_error = vec![
        mock_inspection(McpClient::Claude, ClientStatus::Connected),
        mock_inspection(McpClient::Cursor, ClientStatus::Error),
    ];
    let warn_err = classify_mcp_clients(&with_error);
    assert_eq!(warn_err.status, DoctorStatus::Warn);
    assert!(warn_err.detail.contains("1/2 connected"));
    assert!(warn_err.detail.contains("claude"));
    assert!(warn_err.detail.contains("1 config error(s)"));
    assert!(warn_err.detail.contains("cursor"));
    assert!(warn_err.detail.contains("connect --list"));
}

#[test]
fn mcp_clients_check_reports_zero_connected_with_multiple_errors() {
    let zero_with_errs = vec![
        mock_inspection(McpClient::Claude, ClientStatus::Detected),
        mock_inspection(McpClient::Cursor, ClientStatus::Error),
        mock_inspection(McpClient::Zed, ClientStatus::Error),
    ];
    let res = classify_mcp_clients(&zero_with_errs);
    assert_eq!(res.name, "mcp clients");
    assert_eq!(res.status, DoctorStatus::Warn);
    assert!(res
        .detail
        .contains("0/3 connected; 2 config error(s) (cursor, zed)"));
    assert!(res.detail.contains("connect --list"));
}

#[test]
fn doctor_policy_check_fails_on_semantic_policy_validation_errors() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcp-doctor-val-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create tempdir");
    let default_perms = serde_json::to_value(policy::PermissionSet::default()).unwrap();
    let bad_cases = [
        (
            "zero-port.json",
            json!({ "listen_port": 0 }).to_string(),
            "listen_port",
        ),
        (
            "bad-url.json",
            json!({ "public_base_url": "ftp://evil.example.com" }).to_string(),
            "public_base_url",
        ),
        (
            "reserved-id.json",
            json!({
                "agents": [{
                    "id": "PRIMARY",
                    "name": "Bot",
                    "enabled": true,
                    "secret_path": "/mcp-bot1",
                    "created_at": "2026-12-26T00:00:00Z",
                    "preset": "browser",
                    "permissions": default_perms,
                }]
            })
            .to_string(),
            "invalid agent id",
        ),
        (
            "dup-secret.json",
            json!({
                "primary_secret_path": "/mcp-topsecret-dup",
                "agents": [{
                    "id": "a1",
                    "name": "Bot",
                    "enabled": true,
                    "secret_path": "/mcp-topsecret-dup",
                    "created_at": "2026-12-26T00:00:00Z",
                    "preset": "browser",
                    "permissions": default_perms,
                }]
            })
            .to_string(),
            "duplicate secret_path '<redacted>'",
        ),
        (
            "single-quote-secret.json",
            json!({
                "primary_secret_path": "/mcp'leaked-tail?bad=1"
            })
            .to_string(),
            "invalid primary_secret_path '<redacted>'",
        ),
    ];
    for (fname, body, expected_msg) in bad_cases {
        let path = dir.join(fname);
        std::fs::write(&path, body).expect("write policy");
        let check = super::check_policy_file(&path);
        assert_eq!(
            check.status,
            DoctorStatus::Fail,
            "expected doctor policy check Fail for {fname}, got {:?}: {}",
            check.status,
            check.detail
        );
        assert!(
            check.detail.contains(expected_msg),
            "expected detail for {fname} to mention '{expected_msg}', got: {}",
            check.detail
        );
        assert!(
            !check.detail.contains("mcp-topsecret-dup") && !check.detail.contains("leaked-tail"),
            "doctor policy validation detail must redact secret paths, got: {}",
            check.detail
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
