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
fn default_client_paths_cover_all_ten_clients() {
    let home = PathBuf::from("/tmp/fakehome");
    let xdg = Some(PathBuf::from("/tmp/fakexdg"));
    for client in [
        McpClient::Claude,
        McpClient::ClaudeCode,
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
    assert_eq!(
        default_client_config_path_with_env(McpClient::ClaudeCode, &home, xdg, None),
        home.join(".claude.json")
    );
}

#[test]
fn connect_roundtrip_rollback_and_disconnect_across_all_ten_clients() {
    let tmp = std::env::temp_dir().join(format!(
        "mini-mcpd-connect-roundtrip-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let url = "https://mini.example.com/mcp-connect-test";
    for client in [
        McpClient::Claude,
        McpClient::ClaudeCode,
        McpClient::Cursor,
        McpClient::Vscode,
        McpClient::Gemini,
        McpClient::Codex,
        McpClient::Opencode,
        McpClient::Windsurf,
        McpClient::Zed,
        McpClient::Cline,
    ] {
        let target = tmp.join(format!("{}.json", client.as_str()));
        let (section_key, expected_entry) = build_mcp_config_entry(url, Some(client));
        let initial = json!({
            "theme": "dark",
            section_key: {
                "existing-provider": {
                    "command": "npx",
                    "args": ["-y", "@org/mcp-server"],
                    "env": { "API_KEY": "keep-me-intact" }
                }
            }
        });
        let initial_raw = format!("{}\n", serde_json::to_string_pretty(&initial).unwrap());
        std::fs::write(&target, &initial_raw).unwrap();

        // 1. Dry-run makes zero filesystem changes
        let dry =
            apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, true).unwrap();
        assert!(dry.changed);
        assert!(!dry.created);
        assert!(dry.backup_path.is_none());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), initial_raw);
        assert!(!backup_path_for(&target).exists());

        // 2. Connect atomically writes entry, preserves sibling + env vars, and creates .bak
        let connected =
            apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, false).unwrap();
        assert!(connected.changed);
        let bak = connected.backup_path.clone().unwrap();
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), initial_raw);
        let after_connect: Value =
            serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
        assert_eq!(after_connect["theme"], "dark");
        assert_eq!(
            after_connect[section_key]["existing-provider"]["env"]["API_KEY"],
            "keep-me-intact"
        );
        assert_eq!(
            after_connect[section_key][DEFAULT_MCP_SERVER_NAME],
            expected_entry
        );

        // 3. Second connect is idempotent
        let idem =
            apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, false).unwrap();
        assert!(!idem.changed);

        // 4. Rollback dry-run previews without modifying target
        let rb_dry = rollback_mcp_config_write(&target, true).unwrap();
        assert!(!rb_dry.restored);
        assert_eq!(rb_dry.rendered, initial_raw);

        // 5. Rollback restores exact pre-connect content
        let rb = rollback_mcp_config_write(&target, false).unwrap();
        assert!(rb.restored);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), initial_raw);

        // 6. Re-connect then disconnect removes only computer-use-mini and preserves sibling
        apply_mcp_config_write(&target, client, DEFAULT_MCP_SERVER_NAME, url, false).unwrap();
        let disc_dry =
            remove_mcp_config_entry(&target, client, DEFAULT_MCP_SERVER_NAME, true).unwrap();
        assert!(disc_dry.changed);
        let disc =
            remove_mcp_config_entry(&target, client, DEFAULT_MCP_SERVER_NAME, false).unwrap();
        assert!(disc.changed);
        let after_disc: Value =
            serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
        assert!(after_disc[section_key]
            .get(DEFAULT_MCP_SERVER_NAME)
            .is_none());
        assert_eq!(
            after_disc[section_key]["existing-provider"]["env"]["API_KEY"],
            "keep-me-intact"
        );

        // 7. Second disconnect is idempotent
        let disc_idem =
            remove_mcp_config_entry(&target, client, DEFAULT_MCP_SERVER_NAME, false).unwrap();
        assert!(!disc_idem.changed);
    }

    // Rollback fails closed when no .bak exists
    let missing_target = tmp.join("no-backup.json");
    assert!(rollback_mcp_config_write(&missing_target, false).is_err());

    // Symlink guard on Unix: refuse symlinked target and symlinked .bak
    #[cfg(unix)]
    {
        let real_file = tmp.join("real.json");
        std::fs::write(&real_file, "{}\n").unwrap();
        let sym_target = tmp.join("symlink-target.json");
        std::os::unix::fs::symlink(&real_file, &sym_target).unwrap();
        let sym_err = apply_mcp_config_write(
            &sym_target,
            McpClient::ClaudeCode,
            DEFAULT_MCP_SERVER_NAME,
            url,
            false,
        )
        .unwrap_err();
        assert!(sym_err.to_string().contains("symlink"));

        let normal_target = tmp.join("normal.json");
        std::fs::write(&normal_target, "{}\n").unwrap();
        let sym_bak = backup_path_for(&normal_target);
        std::os::unix::fs::symlink(&real_file, &sym_bak).unwrap();
        let bak_err = apply_mcp_config_write(
            &normal_target,
            McpClient::ClaudeCode,
            DEFAULT_MCP_SERVER_NAME,
            url,
            false,
        )
        .unwrap_err();
        assert!(bak_err.to_string().contains("symlink"));
        let rb_sym_err = rollback_mcp_config_write(&normal_target, false).unwrap_err();
        assert!(rb_sym_err.to_string().contains("symlink"));
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn file_lock_guard_blocks_concurrent_writer_and_cleans_up_on_drop() {
    let tmp = std::env::temp_dir().join(format!(
        "mini-mcpd-lock-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let target = tmp.join("cursor.json");
    std::fs::write(&target, "{}\n").unwrap();

    {
        let _guard = FileLockGuard::acquire(&target).unwrap();
        let err = apply_mcp_config_write(
            &target,
            McpClient::Cursor,
            DEFAULT_MCP_SERVER_NAME,
            "http://127.0.0.1:8787/mcp-lock",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("config lock"));
        assert!(err.to_string().contains("remove manually if stale"));
    }

    // Once guard is dropped, lock is released and write succeeds
    let ok = apply_mcp_config_write(
        &target,
        McpClient::Cursor,
        DEFAULT_MCP_SERVER_NAME,
        "http://127.0.0.1:8787/mcp-lock",
        false,
    )
    .unwrap();
    assert!(ok.changed);
    let _ = std::fs::remove_dir_all(&tmp);
}
