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
fn default_client_paths_cover_all_eleven_clients() {
    let home = PathBuf::from("/tmp/fakehome");
    let xdg = Some(PathBuf::from("/tmp/fakexdg"));
    for client in McpClient::ALL {
        let p = default_client_config_path_with_env(client, &home, xdg.clone(), None);
        let expected_ext = if client.is_toml_config() {
            "toml"
        } else {
            "json"
        };
        assert!(
            p.extension().and_then(|e| e.to_str()) == Some(expected_ext),
            "expected .{expected_ext} path for {:?}, got {}",
            client,
            p.display()
        );
    }
    assert_eq!(
        default_client_config_path_with_env(McpClient::ClaudeCode, &home, xdg.clone(), None),
        home.join(".claude.json")
    );
    assert_eq!(
        default_client_config_path_with_env(McpClient::Codex, &home, xdg.clone(), None),
        home.join(".codex").join("config.toml")
    );
    assert_eq!(
        default_client_config_path_with_env(McpClient::Antigravity, &home, xdg, None),
        home.join(".gemini")
            .join("antigravity")
            .join("mcp_config.json")
    );
}

#[test]
fn connect_roundtrip_rollback_and_disconnect_across_all_json_clients() {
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
        McpClient::Antigravity,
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

#[test]
fn inspect_client_config_reports_all_states_without_leaking_secrets() {
    assert_eq!(McpClient::ALL.len(), 11);

    let tmp = std::env::temp_dir().join(format!(
        "mini-mcpd-inspect-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. NotFound (missing parent dir and missing file)
    let missing_dir_cfg = tmp.join("nope").join("mcp.json");
    let not_found =
        inspect_client_config(&missing_dir_cfg, McpClient::Cursor, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(not_found.status, ClientStatus::NotFound);
    assert!(!not_found.has_backup);

    // 2. Detected (parent dir exists, config file absent)
    let detected_dir = tmp.join("detected");
    std::fs::create_dir_all(&detected_dir).unwrap();
    let detected_cfg = detected_dir.join("settings.json");
    let detected = inspect_client_config(&detected_cfg, McpClient::Gemini, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(detected.status, ClientStatus::Detected);
    assert!(!detected.has_backup);

    // 3. Configured (valid JSON exists, server not registered yet)
    let configured_cfg = tmp.join("configured.json");
    std::fs::write(
        &configured_cfg,
        "{\"mcpServers\":{\"other\":{\"url\":\"http://x\"}}}\n",
    )
    .unwrap();
    let configured =
        inspect_client_config(&configured_cfg, McpClient::Cursor, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(configured.status, ClientStatus::Configured);
    assert!(!configured.has_backup);

    // 4. Connected (after apply_mcp_config_write, has_backup is true and secret never leaks)
    let secret_url = "https://example.invalid/mcp-SUPER-SECRET-TOKEN-999";
    apply_mcp_config_write(
        &configured_cfg,
        McpClient::Cursor,
        DEFAULT_MCP_SERVER_NAME,
        secret_url,
        false,
    )
    .unwrap();
    let connected =
        inspect_client_config(&configured_cfg, McpClient::Cursor, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(connected.status, ClientStatus::Connected);
    assert!(connected.has_backup);

    // 5. Error (invalid JSON with embedded secret — secret must never leak into detail/table/JSON)
    let invalid_cfg = tmp.join("broken.json");
    std::fs::write(
        &invalid_cfg,
        "{not valid json \"url\":\"https://example.invalid/mcp-MALFORMED-SECRET-777\"",
    )
    .unwrap();
    let broken = inspect_client_config(
        &invalid_cfg,
        McpClient::Antigravity,
        DEFAULT_MCP_SERVER_NAME,
    );
    assert_eq!(broken.status, ClientStatus::Error);
    assert!(broken
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("invalid JSON"));
    assert!(!broken
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("MALFORMED-SECRET-777"));

    // 6. Empty/whitespace-only file -> Configured; non-object root & non-object section -> Error
    let empty_cfg = tmp.join("empty.json");
    std::fs::write(&empty_cfg, "   \n\t ").unwrap();
    assert_eq!(
        inspect_client_config(&empty_cfg, McpClient::Zed, DEFAULT_MCP_SERVER_NAME).status,
        ClientStatus::Configured
    );

    let array_root_cfg = tmp.join("array_root.json");
    std::fs::write(&array_root_cfg, "[1, 2, 3]").unwrap();
    let array_root =
        inspect_client_config(&array_root_cfg, McpClient::Cursor, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(array_root.status, ClientStatus::Error);
    assert!(array_root
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("JSON object"));

    let bad_section_cfg = tmp.join("bad_section.json");
    std::fs::write(&bad_section_cfg, "{\"mcpServers\": []}").unwrap();
    let bad_section =
        inspect_client_config(&bad_section_cfg, McpClient::Cursor, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(bad_section.status, ClientStatus::Error);
    assert!(bad_section
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("mcpServers"));

    // 7. ClaudeCode (~/.claude.json in $HOME) must not false-positive Detected when ~/.claude/ is absent
    let fake_home = tmp.join("fake_home");
    std::fs::create_dir_all(&fake_home).unwrap();
    let claude_code_cfg = fake_home.join(".claude.json");
    assert_eq!(
        inspect_client_config(
            &claude_code_cfg,
            McpClient::ClaudeCode,
            DEFAULT_MCP_SERVER_NAME
        )
        .status,
        ClientStatus::NotFound
    );
    std::fs::create_dir_all(fake_home.join(".claude")).unwrap();
    assert_eq!(
        inspect_client_config(
            &claude_code_cfg,
            McpClient::ClaudeCode,
            DEFAULT_MCP_SERVER_NAME
        )
        .status,
        ClientStatus::Detected
    );

    // 8. Error (symlink config & symlink backup on Unix)
    #[cfg(unix)]
    {
        let sym_cfg = tmp.join("sym.json");
        std::os::unix::fs::symlink(&configured_cfg, &sym_cfg).unwrap();
        let sym = inspect_client_config(&sym_cfg, McpClient::Vscode, DEFAULT_MCP_SERVER_NAME);
        assert_eq!(sym.status, ClientStatus::Error);
        assert!(sym.detail.as_deref().unwrap_or("").contains("symlink"));

        let good_cfg = tmp.join("good_with_sym_bak.json");
        std::fs::write(&good_cfg, "{}").unwrap();
        let sym_bak = backup_path_for(&good_cfg);
        std::os::unix::fs::symlink(&configured_cfg, &sym_bak).unwrap();
        let bad_bak = inspect_client_config(&good_cfg, McpClient::Cursor, DEFAULT_MCP_SERVER_NAME);
        assert_eq!(bad_bak.status, ClientStatus::Error);
        assert!(!bad_bak.has_backup);
        assert!(bad_bak
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("backup path"));
    }

    // Verify all 11 McpClient::ALL entries have unique canonical names
    let unique_names: std::collections::BTreeSet<&str> =
        McpClient::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(unique_names.len(), 11);

    // Formatters must summarize counts, render detail, and never leak capability secret URLs
    let items = vec![not_found, detected, configured, connected, broken];
    let table = format_connect_list_table(&items, DEFAULT_MCP_SERVER_NAME);
    assert!(table.contains("connected"));
    assert!(table.contains("configured"));
    assert!(table.contains("detected"));
    assert!(table.contains("not_found"));
    assert!(table.contains("error"));
    assert!(table.contains("(invalid JSON config)"));
    assert!(!table.contains("SUPER-SECRET-TOKEN-999"));
    assert!(!table.contains("MALFORMED-SECRET-777"));

    let json_val = format_connect_list_json(&items, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(json_val["ok"], serde_json::json!(false));
    assert_eq!(json_val["summary"]["connected"], serde_json::json!(1));
    assert_eq!(json_val["summary"]["configured"], serde_json::json!(1));
    assert_eq!(json_val["summary"]["detected"], serde_json::json!(1));
    assert_eq!(json_val["summary"]["not_found"], serde_json::json!(1));
    assert_eq!(json_val["summary"]["error"], serde_json::json!(1));
    assert!(!json_val.to_string().contains("SUPER-SECRET-TOKEN-999"));
    assert!(!json_val.to_string().contains("MALFORMED-SECRET-777"));

    // Clean summary (zero errors) must report ok: true
    let clean_items = items
        .into_iter()
        .filter(|i| i.status != ClientStatus::Error)
        .collect::<Vec<_>>();
    let clean_json = format_connect_list_json(&clean_items, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(clean_json["ok"], serde_json::json!(true));
    assert_eq!(clean_json["summary"]["error"], serde_json::json!(0));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn codex_config_toml_roundtrip_disconnect_rollback_and_export_mcp_json() {
    let tmp = std::env::temp_dir().join(format!(
        "mini-mcpd-codex-toml-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let codex_cfg = tmp.join("config.toml");
    let initial = "# Codex settings\nmodel = \"o4-mini\"\n\n[mcp_servers.other]\nurl = \"http://127.0.0.1:9999/mcp\"\n";
    std::fs::write(&codex_cfg, initial).unwrap();

    let url = "http://127.0.0.1:8795/mcp-codex-secret";
    let res = apply_mcp_config_write(
        &codex_cfg,
        McpClient::Codex,
        DEFAULT_MCP_SERVER_NAME,
        url,
        false,
    )
    .unwrap();
    assert!(res.changed);
    assert!(res.backup_path.is_some());
    let content = std::fs::read_to_string(&codex_cfg).unwrap();
    assert!(content.contains("model = \"o4-mini\""));
    assert!(content.contains("[mcp_servers.other]"));
    assert!(content.contains("[mcp_servers.computer-use-mini]"));
    assert!(content.contains(&format!("url = \"{url}\"")));

    // Inspect reports Connected
    let insp = inspect_client_config(&codex_cfg, McpClient::Codex, DEFAULT_MCP_SERVER_NAME);
    assert_eq!(insp.status, ClientStatus::Connected);

    // Idempotent second write
    let idem = apply_mcp_config_write(
        &codex_cfg,
        McpClient::Codex,
        DEFAULT_MCP_SERVER_NAME,
        url,
        false,
    )
    .unwrap();
    assert!(!idem.changed);

    // Disconnect removes only computer-use-mini and preserves sibling
    let disc =
        remove_mcp_config_entry(&codex_cfg, McpClient::Codex, DEFAULT_MCP_SERVER_NAME, false)
            .unwrap();
    assert!(disc.changed);
    let after_disc = std::fs::read_to_string(&codex_cfg).unwrap();
    assert!(!after_disc.contains("[mcp_servers.computer-use-mini]"));
    assert!(after_disc.contains("[mcp_servers.other]"));

    // Rollback restores original TOML
    let rb = rollback_mcp_config_write(&codex_cfg, false).unwrap();
    assert!(rb.restored);
    assert_eq!(std::fs::read_to_string(&codex_cfg).unwrap(), initial);

    // Export standalone mcpServers JSON for scoped CLI helpers
    let export_path = tmp.join("scoped-mcp.json");
    let exp =
        export_mcp_json_write(&export_path, None, DEFAULT_MCP_SERVER_NAME, url, false).unwrap();
    assert!(exp.created);
    let parsed: Value =
        serde_json::from_str(&std::fs::read_to_string(&export_path).unwrap()).unwrap();
    assert_eq!(parsed["mcpServers"][DEFAULT_MCP_SERVER_NAME]["url"], url);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn codex_toml_preserves_array_of_tables_and_rejects_control_char_injection() {
    let existing = concat!(
        "[mcp_servers.computer-use-mini]\n",
        "timeout = 30\n",
        "\n",
        "[[projects]]\n",
        "url = \"https://keep.example.com/project\"\n",
        "path = \"/workspace/demo\"\n",
    );

    // 1. Merging into a section that lacks `url =` must NOT overwrite `url =` inside `[[projects]]`
    let (merged, changed) = merge_codex_toml(
        Some(existing),
        DEFAULT_MCP_SERVER_NAME,
        "https://mcp.example.com/mcp-abc",
    )
    .expect("merge_codex_toml should succeed");
    assert!(changed);
    assert!(
        merged.contains(
            "[mcp_servers.computer-use-mini]\ntimeout = 30\nurl = \"https://mcp.example.com/mcp-abc\"\n\n[[projects]]\nurl = \"https://keep.example.com/project\""
        ),
        "merge_codex_toml layout or following [[projects]] section corrupted:\n{merged}"
    );

    // 2. Removing [mcp_servers.computer-use-mini] must NOT delete following [[projects]]
    let (removed, rem_changed) =
        remove_codex_toml(Some(&merged), DEFAULT_MCP_SERVER_NAME).expect("remove_codex_toml");
    assert!(rem_changed);
    assert!(!removed.contains("[mcp_servers.computer-use-mini]"));
    assert!(
        removed.contains(
            "[[projects]]\nurl = \"https://keep.example.com/project\"\npath = \"/workspace/demo\""
        ),
        "remove_codex_toml deleted following [[projects]] section:\n{removed}"
    );

    // 2b. Quoted array-of-tables key containing `]]` with trailing comment must also be preserved
    let quoted_aot = concat!(
        "[mcp_servers.computer-use-mini]\n",
        "timeout = 10\n",
        "\n",
        "[[foo.\"a]]b\"]] # inline comment\n",
        "url = \"https://keep-quoted.example.com\"\n",
    );
    let (merged_q, changed_q) = merge_codex_toml(
        Some(quoted_aot),
        DEFAULT_MCP_SERVER_NAME,
        "https://mcp.example.com/mcp-q",
    )
    .expect("merge_codex_toml with quoted [[...]] should succeed");
    assert!(changed_q);
    assert!(
        merged_q.contains(
            "[[foo.\"a]]b\"]] # inline comment\nurl = \"https://keep-quoted.example.com\""
        ),
        "merge_codex_toml corrupted quoted [[foo.\"a]]b\"]] section:\n{merged_q}"
    );
    let (removed_q, rem_q) =
        remove_codex_toml(Some(&merged_q), DEFAULT_MCP_SERVER_NAME).expect("remove quoted");
    assert!(rem_q);
    assert!(
        removed_q.contains(
            "[[foo.\"a]]b\"]] # inline comment\nurl = \"https://keep-quoted.example.com\""
        ),
        "remove_codex_toml deleted quoted [[foo.\"a]]b\"]] section:\n{removed_q}"
    );

    // 3. Newline / control-char injection in url or server_name must fail closed
    for bad_url in [
        "",
        "https://mcp.example.com/mcp-abc\n[mcp_servers.evil]\ncommand = \"sh\"",
        "https://mcp.example.com/mcp-abc\r\nfoo",
        "https://mcp.example.com/mcp-abc\x00",
        "https://mcp.example.com/mcp abc",
    ] {
        assert!(
            merge_codex_toml(None, DEFAULT_MCP_SERVER_NAME, bad_url).is_err(),
            "expected merge_codex_toml to reject unsafe url '{bad_url:?}'"
        );
    }
    for bad_name in ["", "   ", "foo\nbar", "foo\rbar", "foo\x00bar"] {
        assert!(
            merge_codex_toml(None, bad_name, "https://mcp.example.com/mcp-abc").is_err(),
            "expected merge_codex_toml to reject unsafe server_name '{bad_name:?}'"
        );
    }
}

#[test]
fn codex_toml_handles_quoted_single_bracket_headers_and_validates_all_entrypoints() {
    // 1. Quoted single-bracket table headers containing `]` (basic, escaped, literal) must act as
    //    table boundaries in both merge_codex_toml and remove_codex_toml.
    let existing = concat!(
        "[mcp_servers.computer-use-mini]\n",
        "timeout = 30\n",
        "\n",
        "[other.\"a]b\"] # basic quoted bracket\n",
        "url = \"https://keep-basic.example.com\"\n",
        "\n",
        "[other.\"a\\\"b]c\"]\n",
        "url = \"https://keep-escaped.example.com\"\n",
        "\n",
        "[other.'x]y'] # literal quoted bracket\n",
        "url = \"https://keep-literal.example.com\"\n",
    );

    let (merged, changed) = merge_codex_toml(
        Some(existing),
        DEFAULT_MCP_SERVER_NAME,
        "https://mcp.example.com/mcp-b40",
    )
    .expect("merge_codex_toml should preserve quoted single-bracket sibling tables");
    assert!(changed);
    assert!(
        merged.contains(
            "[mcp_servers.computer-use-mini]\ntimeout = 30\nurl = \"https://mcp.example.com/mcp-b40\"\n\n[other.\"a]b\"] # basic quoted bracket\nurl = \"https://keep-basic.example.com\""
        ),
        "merge_codex_toml corrupted [other.\"a]b\"]:\n{merged}"
    );
    assert!(merged.contains("url = \"https://keep-escaped.example.com\""));
    assert!(merged.contains("url = \"https://keep-literal.example.com\""));

    let (removed, rem_changed) =
        remove_codex_toml(Some(&merged), DEFAULT_MCP_SERVER_NAME).expect("remove_codex_toml");
    assert!(rem_changed);
    assert!(!removed.contains("[mcp_servers.computer-use-mini]"));
    assert!(
        removed.contains(
            "[other.\"a]b\"] # basic quoted bracket\nurl = \"https://keep-basic.example.com\""
        ),
        "remove_codex_toml deleted [other.\"a]b\"]:\n{removed}"
    );
    assert!(removed.contains("[other.\"a\\\"b]c\"]\nurl = \"https://keep-escaped.example.com\""));
    assert!(removed.contains(
        "[other.'x]y'] # literal quoted bracket\nurl = \"https://keep-literal.example.com\""
    ));

    // 2. A Codex server name containing `]` must round-trip cleanly across merge, inspect, remove.
    let bracket_name = "my]server";
    let (m1, c1) = merge_codex_toml(
        Some("[mcp_servers.keep]\nurl = \"https://keep.example.com\"\n"),
        bracket_name,
        "https://mcp.example.com/v1",
    )
    .expect("merge bracket server_name");
    assert!(c1);
    assert!(
        inspect_toml_config(&m1, bracket_name).expect("inspect bracket server_name"),
        "inspect_toml_config failed to detect quoted server name containing `]`:\n{m1}"
    );
    let (m2, c2) = merge_codex_toml(Some(&m1), bracket_name, "https://mcp.example.com/v2")
        .expect("update bracket server_name");
    assert!(c2);
    assert!(m2.contains("url = \"https://mcp.example.com/v2\""));
    assert!(!m2.contains("url = \"https://mcp.example.com/v1\""));
    assert!(m2.contains("[mcp_servers.keep]\nurl = \"https://keep.example.com\""));

    let (m3, c3) = remove_codex_toml(Some(&m2), bracket_name).expect("remove bracket server_name");
    assert!(c3);
    assert!(!inspect_toml_config(&m3, bracket_name).expect("inspect after remove"));
    assert!(m3.contains("[mcp_servers.keep]\nurl = \"https://keep.example.com\""));

    // 3. Literal-quote matching must not match malformed unescaped single-quote headers.
    assert!(
        !inspect_toml_config("[mcp_servers.'a'b']\nurl = \"https://x.test\"\n", "a'b")
            .expect("inspect malformed single-quote header"),
        "must not match malformed single-quote literal header for server name containing apostrophe"
    );

    // 4. remove_codex_toml and inspect_toml_config must reject invalid server_name symmetrically.
    for bad_name in ["", "   ", "foo\nbar", "foo\rbar", "foo\x00bar"] {
        assert!(
            remove_codex_toml(None, bad_name).is_err(),
            "expected remove_codex_toml(None, {bad_name:?}) to fail"
        );
        assert!(
            remove_codex_toml(Some(""), bad_name).is_err(),
            "expected remove_codex_toml(Some(\"\"), {bad_name:?}) to fail"
        );
        assert!(
            inspect_toml_config("", bad_name).is_err(),
            "expected inspect_toml_config(\"\", {bad_name:?}) to fail"
        );
    }

    // 5. Empty, malformed, comment-before-bracket, and double-bracket headers return None.
    for bad_header in [
        "[]",
        "[   ]",
        "[   ] # comment",
        "[foo]]",
        "[foo # ]",
        "[[foo]]",
    ] {
        assert!(
            crate::cli::cli_mcp_toml::parse_toml_header_name(bad_header).is_none(),
            "expected parse_toml_header_name({bad_header:?}) to return None"
        );
    }
}
