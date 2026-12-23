use super::*;
use crate::cli::cli_mcp_write::{ClientInspection, ClientStatus};
use crate::cli::McpClient;
use std::path::PathBuf;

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
fn policy_check_fails_on_invalid_json_without_leaking_secrets() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-doctor-badjson-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("policy.json");
    fs::write(
        &file,
        "{\"primary_secret_path\": \"/super-secret-token-xyz\", broken",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let res = check_policy_file(&file);
    assert_eq!(res.name, "policy");
    assert_eq!(res.status, DoctorStatus::Fail);
    assert!(res.detail.contains("invalid policy JSON"));
    assert!(!res.detail.contains("super-secret-token-xyz"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn policy_check_fails_on_symlink() {
    use std::os::unix::fs::symlink;

    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-doctor-symlink-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("real-policy.json");
    let link = dir.join("policy.json");
    fs::write(&target, "{}").unwrap();
    symlink(&target, &link).unwrap();

    let res = check_policy_file(&link);
    assert_eq!(res.name, "policy");
    assert_eq!(res.status, DoctorStatus::Fail);
    assert!(res.detail.contains("symlink"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_check_fails_on_oversized_file() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-doctor-oversize-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("policy.json");
    let big = " ".repeat(512 * 1024 + 16);
    fs::write(&file, big).unwrap();

    let res = check_policy_file(&file);
    assert_eq!(res.name, "policy");
    assert_eq!(res.status, DoctorStatus::Fail);
    assert!(res.detail.contains("512 KiB"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_check_reports_agent_summary_without_exposing_secret_path() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-doctor-summary-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("policy.json");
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

    let res = check_policy_file(&file);
    assert_eq!(res.status, DoctorStatus::Pass);
    assert!(res.detail.contains("0 agent(s)"));
    assert!(res.detail.contains("primary disabled"));
    assert!(!res.detail.contains("ultra-secret-999"));

    let _ = fs::remove_dir_all(&dir);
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
    assert!(warn_err.detail.contains("1 config error(s)"));
    assert!(warn_err.detail.contains("cursor"));
    assert!(warn_err.detail.contains("connect --list"));
}

#[test]
fn policy_check_fails_on_directory() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-doctor-dir-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();

    let res = check_policy_file(&dir);
    assert_eq!(res.name, "policy");
    assert_eq!(res.status, DoctorStatus::Fail);
    assert!(res.detail.contains("not a regular file"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_clients_check_reports_zero_connected_with_errors() {
    let zero_with_err = vec![
        mock_inspection(McpClient::Claude, ClientStatus::NotFound),
        mock_inspection(McpClient::Cursor, ClientStatus::Error),
    ];
    let res = classify_mcp_clients(&zero_with_err);
    assert_eq!(res.name, "mcp clients");
    assert_eq!(res.status, DoctorStatus::Warn);
    assert!(res
        .detail
        .contains("0/2 connected; 1 config error(s) (cursor)"));
    assert!(res.detail.contains("connect --list"));
}
