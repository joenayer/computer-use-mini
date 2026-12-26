use super::*;

#[test]
fn policy_presets_and_enforcement() {
    let ro = PermissionSet::from_preset("readonly");
    let mut a = json!({"path": "/tmp/a.txt", "content": "hi"});
    assert!(enforce_tool_policy(&ro, "fs_write", &mut a).is_err());

    let mut b = json!({"path": "/tmp/a.txt"});
    assert!(enforce_tool_policy(&ro, "fs_read", &mut b).is_ok());

    let mut c = json!({"action": "open", "url": "https://example.com"});
    assert!(enforce_tool_policy(&ro, "browser_tabs", &mut c).is_err());

    let mut d = json!({"action": "list"});
    assert!(enforce_tool_policy(&ro, "browser_tabs", &mut d).is_ok());
}

#[test]
fn policy_path_allowlist_and_denylist_and_depth_cap() {
    let mut perms = PermissionSet::from_preset("full");
    perms.allowed_paths = vec!["/tmp/workspace".to_string()];
    perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];
    perms.max_fs_depth = 2;

    let mut ok_args = json!({"path": "/tmp/workspace/app", "depth": 6});
    assert!(enforce_tool_policy(&perms, "fs_list", &mut ok_args).is_ok());
    assert_eq!(ok_args["depth"], json!(2));

    let mut denied_args = json!({"path": "/tmp/workspace/secrets/key.pem"});
    assert!(enforce_tool_policy(&perms, "fs_read", &mut denied_args).is_err());

    let mut outside_args = json!({"path": "/tmp/other/.bashrc"});
    assert!(enforce_tool_policy(&perms, "fs_read", &mut outside_args).is_err());
}

#[test]
fn policy_rejects_dotdot_traversal() {
    let mut perms = PermissionSet::from_preset("full");
    perms.allowed_paths = vec!["/tmp/workspace".to_string()];
    perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];

    let mut escape_allowed = json!({"path": "/tmp/workspace/../etc/passwd"});
    assert!(enforce_tool_policy(&perms, "fs_read", &mut escape_allowed).is_err());

    let mut enter_denied = json!({"path": "/tmp/workspace/app/../secrets/key.pem"});
    assert!(enforce_tool_policy(&perms, "fs_read", &mut enter_denied).is_err());
}

#[test]
fn path_matches_ct_rejects_empty_target() {
    assert!(!path_matches_ct("/anything", ""));
    assert!(!path_matches_ct("/anything", "/"));
    assert!(!path_matches_ct("/anything", "///"));
    assert!(!path_matches_ct("/", "/"));
}

#[test]
fn secret_path_generation_has_high_entropy() {
    let p1 = generate_secret_path();
    let p2 = generate_secret_path();
    assert!(p1.starts_with("/mcp-"));
    assert!(p1.len() >= 53);
    assert_ne!(p1, p2);
}

#[test]
fn policy_enforces_nested_batch_calls() {
    let mut ro = PermissionSet::from_preset("readonly");
    ro.allowed_paths = vec!["/tmp/workspace".to_string()];

    // Nested batch is blocked (including whitespace-padded " batch ")
    let mut nested_batch = json!({
        "calls": [{"tool": "batch", "args": {"calls": []}}]
    });
    assert!(enforce_tool_policy(&ro, "batch", &mut nested_batch).is_err());

    let mut padded_nested_batch = json!({
        "calls": [{"tool": " batch ", "args": {"calls": []}}]
    });
    let padded_err = enforce_tool_policy(&ro, "batch", &mut padded_nested_batch)
        .expect_err("whitespace-padded nested batch must be blocked by policy");
    assert!(
        padded_err.contains("nested 'batch'"),
        "expected nested batch policy block, got: {padded_err}"
    );

    let mut null_args_disabled = json!({
        "calls": [{"tool": " fs_write ", "args": null}]
    });
    let null_disabled_err = enforce_tool_policy(&ro, "batch", &mut null_args_disabled)
        .expect_err("whitespace-padded disabled sub-tool with null args must be blocked");
    assert!(
        null_disabled_err.contains("batch calls[0] (fs_write):")
            && null_disabled_err.contains("Policy blocked"),
        "expected disabled sub-tool policy block, got: {null_disabled_err}"
    );

    let mut null_args_allowed = json!({
        "calls": [{"tool": " system_info ", "args": null}]
    });
    assert!(
        enforce_tool_policy(&ro, "batch", &mut null_args_allowed).is_ok(),
        "whitespace-padded allowed read-only sub-tool with null args should pass policy"
    );

    // Disabled sub-tool inside batch is blocked upfront
    let mut write_in_batch = json!({
        "calls": [{"tool": "fs_write", "args": {"path": "/tmp/workspace/a.txt", "content": "x"}}]
    });
    assert!(enforce_tool_policy(&ro, "batch", &mut write_in_batch).is_err());

    // Path scope inside batch is enforced upfront
    let mut outside_in_batch = json!({
        "calls": [{"tool": "fs_read", "args": {"path": "/etc/passwd"}}]
    });
    assert!(enforce_tool_policy(&ro, "batch", &mut outside_in_batch).is_err());

    // Read-only batch caps even Full sub-tools to ReadOnly
    let mut custom = PermissionSet::from_preset("full");
    custom.tools.insert("batch".into(), ToolLevel::ReadOnly);
    let mut mutating_in_ro_batch = json!({
        "calls": [{"tool": "fs_write", "args": {"path": "/tmp/a.txt", "content": "x"}}]
    });
    assert!(enforce_tool_policy(&custom, "batch", &mut mutating_in_ro_batch).is_err());

    // Valid read + template interpolation passes batch pre-flight
    let mut ok_batch = json!({
        "calls": [
            {"id": "s1", "tool": "fs_list", "args": {"path": "/tmp/workspace", "depth": 9}},
            {"id": "s2", "tool": "fs_read", "args": {"path": "${{steps.s1.first_file}}"}}
        ]
    });
    assert!(enforce_tool_policy(&ro, "batch", &mut ok_batch).is_ok());
    assert_eq!(ok_batch["calls"][0]["args"]["depth"], json!(4));
}

#[test]
fn policy_enforces_fs_edit_multifile_and_readonly_rollback_guard() {
    let mut perms = PermissionSet::from_preset("full");
    perms.allowed_paths = vec!["/tmp/workspace".to_string()];
    perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];

    let mut bad_multi = json!({
        "edits": [
            {"path": "/tmp/workspace/ok.txt", "old_string": "a", "new_string": "b"},
            {"path": "/tmp/workspace/secrets/env", "old_string": "a", "new_string": "b"}
        ]
    });
    assert!(enforce_tool_policy(&perms, "fs_edit", &mut bad_multi).is_err());

    let mut escape_multi = json!({
        "edits": [
            {"path": "/tmp/workspace/ok.txt", "old_string": "a", "new_string": "b"},
            {"path": "/etc/hosts", "old_string": "a", "new_string": "b"}
        ]
    });
    assert!(enforce_tool_policy(&perms, "fs_edit", &mut escape_multi).is_err());

    // ReadOnly fs_edit allows dry_run without rollback_id, blocks dry_run + rollback_id
    let mut ro_edit = PermissionSet::from_preset("readonly");
    ro_edit.tools.insert("fs_edit".into(), ToolLevel::ReadOnly);
    let mut dry = json!({"path": "/tmp/a.txt", "dry_run": true});
    assert!(enforce_tool_policy(&ro_edit, "fs_edit", &mut dry).is_ok());
    let mut rollback_bypass = json!({"dry_run": true, "rollback_id": "rb-deadbeef"});
    assert!(enforce_tool_policy(&ro_edit, "fs_edit", &mut rollback_bypass).is_err());
}

#[test]
fn policy_enforces_fs_write_move_destination_and_browser_inspect_pdf_and_root_scope() {
    let mut perms = PermissionSet::from_preset("full");
    perms.allowed_paths = vec!["/tmp/workspace".to_string()];
    perms.denied_paths = vec!["/tmp/workspace/secrets".to_string()];

    // fs_write move/rename destination outside allowed_paths or inside denied_paths
    let mut move_out = json!({
        "action": "move",
        "path": "/tmp/workspace/a.txt",
        "destination": "/tmp/outside.txt"
    });
    assert!(enforce_tool_policy(&perms, "fs_write", &mut move_out).is_err());

    let mut rename_denied = json!({
        "action": "rename",
        "path": "/tmp/workspace/a.txt",
        "destination": "/tmp/workspace/secrets/a.txt"
    });
    assert!(enforce_tool_policy(&perms, "fs_write", &mut rename_denied).is_err());

    let mut move_ok = json!({
        "action": "move",
        "path": "/tmp/workspace/a.txt",
        "destination": "/tmp/workspace/b.txt"
    });
    assert!(enforce_tool_policy(&perms, "fs_write", &mut move_ok).is_ok());

    // browser_inspect mode=pdf checks output_path and path
    let mut pdf_out = json!({"mode": "pdf", "output_path": "/tmp/outside.pdf"});
    assert!(enforce_tool_policy(&perms, "browser_inspect", &mut pdf_out).is_err());
    let mut pdf_path = json!({"mode": "pdf", "path": "/tmp/outside.pdf"});
    assert!(enforce_tool_policy(&perms, "browser_inspect", &mut pdf_path).is_err());
    let mut pdf_ok = json!({"mode": "pdf", "output_path": "/tmp/workspace/out.pdf"});
    assert!(enforce_tool_policy(&perms, "browser_inspect", &mut pdf_ok).is_ok());

    // ReadOnly blocks browser_inspect mode=pdf
    let ro = PermissionSet::from_preset("readonly");
    let mut pdf_ro = json!({"mode": "pdf", "output_path": "/tmp/workspace/out.pdf"});
    assert!(enforce_tool_policy(&ro, "browser_inspect", &mut pdf_ro).is_err());

    // Omitted path on fs_list/fs_search checks CWD against allowed_paths
    let mut no_path_list = json!({});
    assert!(enforce_tool_policy(&perms, "fs_list", &mut no_path_list).is_err());

    // Root "/" in denied_paths blocks all paths, and NUL byte is rejected
    let mut deny_all = PermissionSet::from_preset("full");
    deny_all.denied_paths = vec!["/".to_string()];
    let mut any_file = json!({"path": "/tmp/anything"});
    assert!(enforce_tool_policy(&deny_all, "fs_read", &mut any_file).is_err());

    let mut nul_path = json!({"path": "/tmp/workspace/a\0b"});
    assert!(enforce_tool_policy(&perms, "fs_read", &mut nul_path).is_err());
}

#[test]
fn policy_agent_capability_revocation_and_concurrent_hot_reload() {
    let tmp_path = std::env::temp_dir().join(format!(
        "mini_mcp_policy_test_{}.json",
        uuid::Uuid::new_v4().simple()
    ));
    let store = PolicyStore::load_from(tmp_path.clone());
    let primary = "/mcp-primary-secret-0000000000000000000000000000000000";

    // Unknown preset must be rejected rather than silently escalating to Full
    assert!(store
        .create_agent(CreateAgentParams::new("Bad Preset", "read_only"))
        .is_err());

    let agent = store
        .create_agent(CreateAgentParams::new("Audit Agent", "readonly"))
        .expect("create agent");
    assert!(store
        .resolve_for_request(&agent.secret_path, primary)
        .is_some());

    // Disabling agent revokes its capability URL immediately
    let mut cfg = store.snapshot();
    cfg.agents[0].enabled = false;
    store.save_config(cfg).expect("save disabled");
    assert!(store
        .resolve_for_request(&agent.secret_path, primary)
        .is_none());

    // Deleting agent removes and revokes it permanently
    assert!(store.delete_agent(&agent.id).expect("delete agent"));
    assert!(!store.delete_agent(&agent.id).expect("delete missing"));
    assert!(store
        .resolve_for_request(&agent.secret_path, primary)
        .is_none());

    // Concurrent save + reload stress test: must never panic or corrupt policy.json
    let s1 = store.clone();
    let s2 = store.clone();
    let h1 = std::thread::spawn(move || {
        for i in 0..15 {
            let mut c = s1.snapshot();
            c.global.max_fs_depth = (i % 10) + 1;
            s1.save_config(c).expect("concurrent save");
        }
    });
    let h2 = std::thread::spawn(move || {
        for _ in 0..15 {
            s2.reload().expect("concurrent reload");
        }
    });
    h1.join().unwrap();
    h2.join().unwrap();
    assert!(store.reload().is_ok());

    let _ = fs::remove_file(&tmp_path);
}

#[test]
fn policy_windows_verbatim_prefix_and_case_folding() {
    assert_eq!(
        normalize_path_slashes_and_case(r"\\?\C:\Users\Alice\Work\", true),
        "c:/users/alice/work"
    );
    assert_eq!(
        normalize_path_slashes_and_case(r"\\.\C:\Program Files\App", true),
        "c:/program files/app"
    );
    assert_eq!(
        normalize_path_slashes_and_case(r"\\?\C:\Users\Alice\Work\", false),
        "C:/Users/Alice/Work"
    );
    let denied = normalize_path_slashes_and_case(r"C:\Workspace\Secrets", true);
    let target = normalize_path_slashes_and_case(r"\\?\c:\workspace\SECRETS\key.pem", true);
    assert!(path_within(&target, &denied));
}

#[test]
fn secret_path_matching_is_exact_and_collision_free() {
    assert!(path_matches_ct("/s3cr3t", "/s3cr3t"));
    assert!(path_matches_ct("/s3cr3t/", "/s3cr3t"));
    assert!(path_matches_ct("/s3cr3t/mcp", "/s3cr3t"));
    assert!(!path_matches_ct("/s3cr3t2", "/s3cr3t"));
    assert!(!path_matches_ct("/s3cr3", "/s3cr3t"));
    assert!(!path_matches_ct("/mcp", "/s3cr3t"));
}

#[test]
fn policy_store_load_save_normalization_and_corrupt_fallback() {
    let dir = std::env::temp_dir().join(format!(
        "mini_mcp_policy_norm_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let path = dir.join("policy.json");

    // Missing file loads normalized defaults
    let store = PolicyStore::load_from(path.clone());
    assert_eq!(store.path(), path.as_path());
    let snap = store.snapshot();
    assert_eq!(snap.global.max_fs_depth, 6);
    assert_eq!(snap.global.default_browser_profile, "auto");
    assert_eq!(snap.global.level_for("fs_read"), ToolLevel::Full);

    // Save clamps out-of-range values and normalizes public_base_url
    let mut cfg = store.snapshot();
    cfg.global.max_fs_depth = 99;
    cfg.global.default_browser_profile = "invalid_profile".into();
    cfg.public_base_url = Some("https://mini.example.com///".into());
    let saved = store.save_config(cfg).expect("save normalized config");
    assert_eq!(saved.global.max_fs_depth, 6);
    assert_eq!(saved.global.default_browser_profile, "auto");
    assert_eq!(
        saved.public_base_url.as_deref(),
        Some("https://mini.example.com")
    );
    assert_eq!(
        store.effective_base_url("http://127.0.0.1:8790/"),
        "https://mini.example.com"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "policy.json must be written with 0600 mode");
    }

    // Fresh store reads back persisted normalized values
    let reopened = PolicyStore::load_from(path.clone());
    assert_eq!(reopened.snapshot().global.max_fs_depth, 6);

    // Non-HTTP(S) public_base_url is stripped to None, falling back cleanly
    let mut bad_url = reopened.snapshot();
    bad_url.public_base_url = Some("ftp://invalid.example.com".into());
    let saved_bad = reopened.save_config(bad_url).expect("save strips bad url");
    assert_eq!(saved_bad.public_base_url, None);
    assert_eq!(
        reopened.effective_base_url("http://127.0.0.1:8790/"),
        "http://127.0.0.1:8790"
    );

    // Corrupt JSON on disk falls back safely to defaults on load_from
    fs::write(&path, "{not valid json").unwrap();
    let recovered = PolicyStore::load_from(path.clone());
    assert_eq!(recovered.snapshot().global.max_fs_depth, 6);
    assert!(recovered.reload().is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_store_preset_application_covers_all_presets() {
    let full = PermissionSet::from_preset("full");
    assert!(full.allow_sudo);
    assert!(full.allow_destructive);
    assert_eq!(full.max_fs_depth, 6);
    assert_eq!(full.level_for("desktop_act"), ToolLevel::Full);

    let coder = PermissionSet::from_preset("coder");
    assert!(!coder.allow_sudo);
    assert!(!coder.allow_destructive);
    assert_eq!(coder.level_for("desktop_act"), ToolLevel::Off);
    assert_eq!(coder.level_for("browser_act"), ToolLevel::Off);
    assert_eq!(coder.level_for("shell_exec"), ToolLevel::Scoped);
    assert_eq!(coder.level_for("fs_write"), ToolLevel::Scoped);
    assert_eq!(coder.level_for("fs_read"), ToolLevel::Full);

    let browser = PermissionSet::from_preset("browser");
    assert!(!browser.allow_sudo);
    assert_eq!(browser.default_browser_profile, "agent");
    assert_eq!(browser.level_for("browser_act"), ToolLevel::Full);
    assert_eq!(browser.level_for("shell_exec"), ToolLevel::Off);
    assert_eq!(browser.level_for("system_info"), ToolLevel::ReadOnly);

    let readonly = PermissionSet::from_preset("readonly");
    assert!(!readonly.allow_sudo);
    assert_eq!(readonly.max_fs_depth, 4);
    assert_eq!(readonly.level_for("fs_read"), ToolLevel::ReadOnly);
    assert_eq!(readonly.level_for("fs_write"), ToolLevel::Off);
}

#[test]
fn policy_store_agent_update_rotate_and_visual_identity() {
    let path = std::env::temp_dir().join(format!(
        "mini_mcp_policy_agent_{}.json",
        uuid::Uuid::new_v4().simple()
    ));
    let store = PolicyStore::load_from(path.clone());
    let primary = "/mcp-primary-token";

    // Empty and oversized agent names are rejected
    assert!(store
        .create_agent(CreateAgentParams::new("   ", "coder"))
        .is_err());
    assert!(store
        .create_agent(CreateAgentParams::new("x".repeat(129), "coder"))
        .is_err());

    // Create with explicit uppercase hex color -> normalized lowercase
    let mut ops_params = CreateAgentParams::new("Ops Bot", "browser");
    ops_params.color = Some("#ABCDEF".into());
    let agent = store.create_agent(ops_params).expect("create agent");
    assert_eq!(agent.isolation_summary(), ("disabled", "disabled"));

    let vi_agent = store.visual_identity(Some(&agent.id));
    assert_eq!(vi_agent["name"], json!("Ops Bot"));
    assert_eq!(vi_agent["color"], json!("#abcdef"));

    let vi_primary = store.visual_identity(None);
    assert_eq!(vi_primary["id"], json!("primary"));
    assert_eq!(vi_primary["name"], json!("Agent 1"));

    // Primary and agent secret paths resolve to their respective identities
    let (resolved_primary, _) = store
        .resolve_for_request(primary, primary)
        .expect("primary resolves");
    assert_eq!(resolved_primary, "primary");
    let (resolved_agent, resolved_perms) = store
        .resolve_for_request(&agent.secret_path, primary)
        .expect("agent resolves");
    assert_eq!(resolved_agent, agent.id);
    assert_eq!(resolved_perms.default_browser_profile, "agent");

    // Rotate secret immediately revokes old secret and authorizes new secret
    let old_secret = agent.secret_path.clone();
    let rotated = store
        .rotate_agent_secret(&agent.id)
        .expect("rotate ok")
        .expect("agent existed");
    assert_ne!(rotated.secret_path, old_secret);
    assert!(store.resolve_for_request(&old_secret, primary).is_none());
    assert!(store
        .resolve_for_request(&rotated.secret_path, primary)
        .is_some());
    assert!(store
        .rotate_agent_secret("nonexistent")
        .expect("rotate missing")
        .is_none());

    // Update name, color, and disable -> revokes access until re-enabled
    let updated = store
        .update_agent(
            &agent.id,
            Some("Ops Bot v2".into()),
            Some("#123456".into()),
            Some(false),
            None,
        )
        .expect("update ok")
        .expect("agent existed");
    assert_eq!(updated.name, "Ops Bot v2");
    assert!(!updated.enabled);
    assert!(store
        .resolve_for_request(&rotated.secret_path, primary)
        .is_none());
    assert_eq!(
        store.visual_identity(Some(&agent.id))["color"],
        json!("#123456")
    );
    assert!(store
        .update_agent("nonexistent", Some("X".into()), None, None, None)
        .expect("update missing")
        .is_none());

    let _ = fs::remove_file(&path);
}

#[test]
fn policy_path_scope_and_tool_gates_enforced() {
    let mut perms = PermissionSet::from_preset("coder");
    perms.allowed_paths = vec!["/tmp/workspace".to_string()];
    perms.denied_paths = vec!["/tmp/workspace/private".to_string()];

    // Sibling prefix must not match allowed_paths
    assert!(check_path_scope(&perms, "/tmp/workspace/ok.rs").is_ok());
    assert!(check_path_scope(&perms, "/tmp/workspace2/escape.rs").is_err());
    assert!(check_path_scope(&perms, "/tmp/workspace/private/key").is_err());
    assert!(check_path_scope(&perms, "/tmp/workspace/bad\0name").is_err());

    // Sudo and confirm_destructive blocked for coder (Scoped + allow_* = false)
    let mut sudo_args = json!({"command": "id", "sudo": true});
    assert!(enforce_tool_policy(&perms, "shell_exec", &mut sudo_args).is_err());

    let mut nested_destr = json!({"params": {"confirm_destructive": true}});
    assert!(enforce_tool_policy(&perms, "shell_exec", &mut nested_destr).is_err());

    // Network fetch gate
    perms.allow_network_fetch = false;
    let mut fetch_args = json!({"url": "https://example.com"});
    assert!(enforce_tool_policy(&perms, "fs_read", &mut fetch_args).is_err());
    let mut fast_fetch = json!({"mode": "fast_fetch", "url": "https://example.com"});
    assert!(enforce_tool_policy(&perms, "browser_inspect", &mut fast_fetch).is_err());

    // Default browser profile injected when omitted, preserved when explicit
    let browser = PermissionSet::from_preset("browser");
    let mut tabs_default = json!({"action": "list"});
    assert!(enforce_tool_policy(&browser, "browser_tabs", &mut tabs_default).is_ok());
    assert_eq!(tabs_default["profile"], json!("agent"));

    let mut tabs_explicit = json!({"action": "list", "profile": "user"});
    assert!(enforce_tool_policy(&browser, "browser_tabs", &mut tabs_explicit).is_ok());
    assert_eq!(tabs_explicit["profile"], json!("user"));
}

#[test]
fn visual_on_finish_defaults_normalizes_and_readonly_allows_release() {
    let dir = std::env::temp_dir().join(format!("mini-mcp-on-finish-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let store = PolicyStore::load_from(dir.join("policy.json"));

    // Default on_finish is "release" and is projected into _visual
    let vis = store.visual_identity(None);
    assert_eq!(vis["on_finish"], json!("release"));

    // Updating to "close" persists and projects into _visual
    let mut cfg = store.snapshot();
    cfg.visual_indicators.on_finish = "CLOSE".to_string();
    store.save_config(cfg).expect("save close mode");
    assert_eq!(store.visual_identity(None)["on_finish"], json!("close"));

    // Invalid value normalizes safely back to "release"
    let mut cfg2 = store.snapshot();
    cfg2.visual_indicators.on_finish = "bogus".to_string();
    store.save_config(cfg2).expect("save bogus mode");
    assert_eq!(store.visual_identity(None)["on_finish"], json!("release"));

    // ReadOnly preset permits non-destructive release, blocks close and finish
    let ro = PermissionSet::from_preset("readonly");
    let mut rel = json!({"action": "release", "tab_id": "123"});
    assert!(enforce_tool_policy(&ro, "browser_tabs", &mut rel).is_ok());
    let mut cls = json!({"action": "close", "tab_id": "123"});
    assert!(enforce_tool_policy(&ro, "browser_tabs", &mut cls).is_err());
    let mut fin = json!({"action": "finish", "tab_id": "123"});
    assert!(enforce_tool_policy(&ro, "browser_tabs", &mut fin).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auto_update_config_defaults_backcompat_and_normalization() {
    // Defaults
    let def = AutoUpdateConfig::default();
    assert!(!def.enabled);
    assert_eq!(def.channel, "stable");
    assert_eq!(def.check_interval_hours, 24);
    assert!(def.auto_reload_extension);
    assert_eq!(def.extension_dir, None);

    // Backwards compatibility: existing policy.json without `auto_update` field
    let legacy_json = r#"{"version": 1, "agents": []}"#;
    let mut parsed: PolicyConfig = serde_json::from_str(legacy_json).expect("parse legacy policy");
    parsed.normalize();
    assert_eq!(parsed.auto_update, AutoUpdateConfig::default());

    // Normalization clamping & sanitization
    let mut cfg = AutoUpdateConfig {
        enabled: true,
        channel: "  PRERELEASE ".to_string(),
        check_interval_hours: 0,
        auto_reload_extension: false,
        extension_dir: Some("   ".to_string()),
    };
    cfg.normalize();
    assert_eq!(cfg.channel, "prerelease");
    assert_eq!(cfg.check_interval_hours, 1);
    assert_eq!(cfg.extension_dir, None);

    let mut cfg_hi = AutoUpdateConfig {
        enabled: true,
        channel: "nightly".to_string(),
        check_interval_hours: 999,
        auto_reload_extension: true,
        extension_dir: Some("  /opt/ext  ".to_string()),
    };
    cfg_hi.normalize();
    assert_eq!(cfg_hi.channel, "stable");
    assert_eq!(cfg_hi.check_interval_hours, 168);
    assert_eq!(cfg_hi.extension_dir.as_deref(), Some("/opt/ext"));
}

#[test]
fn fail_closed_tool_lookup_preset_backfill_control_plane_and_inline_sudo() {
    // Unknown tools fail closed to Off even on Full preset
    let full = PermissionSet::from_preset("full");
    assert_eq!(full.level_for("unregistered_future_tool"), ToolLevel::Off);

    // Upgrading an older policy.json missing newly added tools must backfill from preset, not Full
    let mut cfg: PolicyConfig = serde_json::from_value(json!({
        "version": 1,
        "agents": [{
            "id": "ro-agent",
            "name": "RO",
            "secret_path": "/mcp/tok-ro",
            "enabled": true,
            "created_at": "2026-01-01T00:00:00Z",
            "preset": "readonly",
            "permissions": {
                "tools": { "fs_read": "read_only" },
                "allow_sudo": false,
                "allow_destructive": false
            }
        }]
    }))
    .expect("parse legacy agent");
    cfg.normalize();
    let ro_perms = &cfg.agents[0].permissions;
    assert_eq!(ro_perms.level_for("shell_exec"), ToolLevel::Off);
    assert_eq!(ro_perms.level_for("fs_write"), ToolLevel::Off);

    // Control-plane files are blocked for non-destructive agents even under scoped roots
    let mut scoped = PermissionSet::from_preset("workspace");
    scoped.allow_destructive = false;
    let config_dir = crate::config_dir();
    scoped.allowed_paths = vec![config_dir.to_string_lossy().to_string()];
    let mut policy_read = json!({"path": config_dir.join("policy.json").to_string_lossy()});
    assert!(enforce_tool_policy(&scoped, "fs_read", &mut policy_read).is_err());
    let mut secret_read = json!({"path": config_dir.join("secret-path").to_string_lossy()});
    assert!(enforce_tool_policy(&scoped, "fs_read", &mut secret_read).is_err());
    let mut url_read = json!({"path": crate::url_file_path().to_string_lossy()});
    assert!(enforce_tool_policy(&scoped, "fs_read", &mut url_read).is_err());

    // Inline sudo word blocked in shell_exec and pty_io when !allow_sudo
    let mut no_sudo = PermissionSet::from_preset("developer");
    no_sudo.allow_sudo = false;
    let mut sh_args = json!({"command": "sudo -n id"});
    assert!(enforce_tool_policy(&no_sudo, "shell_exec", &mut sh_args).is_err());
    let mut pty_args = json!({"session_id": "pty-1", "input": "sudo id\n"});
    assert!(enforce_tool_policy(&no_sudo, "pty_io", &mut pty_args).is_err());
}

struct PolicyTestDir(PathBuf);

impl PolicyTestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "mini_mcp_policy_io_{label}_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for PolicyTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn policy_store_reload_rejects_non_object_json_and_preserves_active_policy() {
    let dir = PolicyTestDir::new("non_object");
    let path = dir.path().join("policy.json");
    let store = PolicyStore::load_from(path.clone());

    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 2;
    store.save_config(restricted).expect("save restricted");

    for payload in ["[]", "null", "\"hello\"", "42", "true"] {
        fs::write(&path, payload).expect("write non-object payload");
        let err = store
            .reload()
            .expect_err(&format!("non-object payload {payload} must fail reload"));
        assert!(
            err.to_string().to_lowercase().contains("object"),
            "expected object error for {payload}, got: {err}"
        );
        let snap = store.snapshot();
        assert!(
            !snap.primary_enabled && snap.global.max_fs_depth == 2,
            "failed reload on {payload} must preserve active in-memory policy"
        );
    }
}

#[cfg(unix)]
#[test]
fn policy_store_reload_and_load_reject_symlink_and_preserve_active_policy() {
    let dir = PolicyTestDir::new("symlink");
    let path = dir.path().join("policy.json");
    let target = dir.path().join("real_target.json");

    let store = PolicyStore::load_from(path.clone());
    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 2;
    store.save_config(restricted).expect("save restricted");

    fs::write(
        &target,
        r#"{"version":1,"primary_enabled":true,"global":{"tools":{},"max_fs_depth":5}}"#,
    )
    .expect("write target");
    fs::remove_file(&path).expect("remove original");
    std::os::unix::fs::symlink(&target, &path).expect("create symlink");

    let err = store.reload().expect_err("symlink reload must fail");
    assert!(
        err.to_string().to_lowercase().contains("symlink"),
        "expected symlink error, got: {err}"
    );
    let snap = store.snapshot();
    assert!(!snap.primary_enabled);
    assert_eq!(snap.global.max_fs_depth, 2);

    // load_from must not follow symlink target's custom max_fs_depth=5
    let fresh = PolicyStore::load_from(path.clone());
    assert_eq!(
        fresh.snapshot().global.max_fs_depth,
        PolicyConfig::default().global.max_fs_depth
    );

    // Dangling symlink must fail closed (never treated as NotFound/default)
    let dangling = dir.path().join("does_not_exist.json");
    fs::remove_file(&path).expect("remove first symlink");
    std::os::unix::fs::symlink(&dangling, &path).expect("create dangling symlink");
    let dangling_err = store
        .reload()
        .expect_err("dangling symlink reload must fail");
    assert!(
        dangling_err.to_string().to_lowercase().contains("symlink"),
        "expected symlink error for dangling symlink, got: {dangling_err}"
    );
    let snap_after_dangling = store.snapshot();
    assert!(!snap_after_dangling.primary_enabled);
    assert_eq!(snap_after_dangling.global.max_fs_depth, 2);
}

#[cfg(unix)]
#[test]
fn policy_store_reload_rejects_fifo_without_blocking() {
    let dir = PolicyTestDir::new("fifo");
    let path = dir.path().join("policy.json");
    let store = PolicyStore::load_from(path.clone());

    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 2;
    store.save_config(restricted).expect("save restricted");

    fs::remove_file(&path).expect("remove regular policy.json");
    let status = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed");

    let err = store
        .reload()
        .expect_err("FIFO at policy.json must fail without blocking");
    assert!(
        err.to_string().to_lowercase().contains("regular file"),
        "expected regular file error for FIFO, got: {err}"
    );
    let snap = store.snapshot();
    assert!(!snap.primary_enabled);
    assert_eq!(snap.global.max_fs_depth, 2);
}

#[test]
fn policy_store_reload_rejects_duplicate_keys_and_preserves_active_policy() {
    let dir = PolicyTestDir::new("dup_keys");
    let path = dir.path().join("policy.json");
    let store = PolicyStore::load_from(path.clone());

    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 2;
    store.save_config(restricted).expect("save restricted");

    fs::write(
        &path,
        r#"{"version":1,"primary_enabled":false,"primary_enabled":true}"#,
    )
    .expect("write duplicate-key payload");
    let err = store
        .reload()
        .expect_err("duplicate JSON keys must fail reload");
    assert!(
        err.to_string().contains("invalid schema"),
        "expected invalid schema error for duplicate keys, got: {err}"
    );
    let snap = store.snapshot();
    assert!(!snap.primary_enabled);
    assert_eq!(snap.global.max_fs_depth, 2);
}

#[test]
fn policy_store_reload_rejects_directory_and_preserves_active_policy() {
    let dir = PolicyTestDir::new("directory");
    let path = dir.path().join("policy.json");
    let store = PolicyStore::load_from(path.clone());

    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 3;
    store.save_config(restricted).expect("save restricted");

    fs::remove_file(&path).expect("remove file");
    fs::create_dir(&path).expect("create dir at policy.json");

    let err = store
        .reload()
        .expect_err("directory at policy.json must fail reload");
    assert!(
        err.to_string().to_lowercase().contains("regular file"),
        "expected regular file error for directory, got: {err}"
    );
    let snap = store.snapshot();
    assert!(!snap.primary_enabled);
    assert_eq!(snap.global.max_fs_depth, 3);
}

#[test]
fn policy_store_reload_enforces_512kib_boundary() {
    let dir = PolicyTestDir::new("size_boundary");
    let path = dir.path().join("policy.json");
    let store = PolicyStore::load_from(path.clone());

    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 2;
    store.save_config(restricted).expect("save restricted");

    // Exact 512 KiB valid JSON object succeeds
    let base = r#"{"version":1,"primary_enabled":false,"global":{"tools":{},"max_fs_depth":4}}"#;
    let exact_limit = 512 * 1024usize;
    let mut exact_payload = String::with_capacity(exact_limit);
    exact_payload.push_str(base);
    exact_payload.extend(std::iter::repeat_n(' ', exact_limit - base.len()));
    assert_eq!(exact_payload.len(), exact_limit);
    fs::write(&path, &exact_payload).expect("write exact 512 KiB");
    let reloaded = store.reload().expect("exact 512 KiB must pass reload");
    assert_eq!(reloaded.global.max_fs_depth, 4);

    // 512 KiB + 1 byte fails closed and preserves active policy (max_fs_depth=4)
    let mut over_payload = exact_payload;
    over_payload.push(' ');
    assert_eq!(over_payload.len(), exact_limit + 1);
    fs::write(&path, &over_payload).expect("write 512 KiB + 1");
    let over_err = store
        .reload()
        .expect_err("512 KiB + 1 byte policy.json must fail reload");
    assert!(
        over_err.to_string().contains("512 KiB"),
        "expected 512 KiB limit error, got: {over_err}"
    );
    let snap = store.snapshot();
    assert!(!snap.primary_enabled);
    assert_eq!(snap.global.max_fs_depth, 4);
}

#[test]
fn policy_store_reload_redacts_secrets_on_syntax_and_schema_errors() {
    let dir = PolicyTestDir::new("secret_redaction");
    let path = dir.path().join("policy.json");
    let store = PolicyStore::load_from(path.clone());

    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 2;
    store.save_config(restricted).expect("save restricted");

    let syntax_secret = "/mcp-super-secret-syntax-999";
    fs::write(
        &path,
        format!(r#"{{"primary_secret_path":"{syntax_secret}", broken}}"#),
    )
    .expect("write broken json");
    let syntax_err = store
        .reload()
        .expect_err("broken json must fail")
        .to_string();
    assert!(
        syntax_err.contains("invalid JSON") && syntax_err.contains("line "),
        "expected sanitized syntax error, got: {syntax_err}"
    );
    assert!(
        !syntax_err.contains(syntax_secret),
        "syntax error leaked secret: {syntax_err}"
    );
    assert!(!store.snapshot().primary_enabled);
    assert_eq!(store.snapshot().global.max_fs_depth, 2);

    // Place secret directly inside the offending field value to prove serde error redaction
    let schema_secret = "/mcp-super-secret-schema-888";
    fs::write(
        &path,
        format!(r#"{{"version":1,"primary_enabled":"{schema_secret}"}}"#),
    )
    .expect("write schema mismatch json");
    let schema_err = store
        .reload()
        .expect_err("schema mismatch must fail")
        .to_string();
    assert!(
        schema_err.contains("invalid schema") && schema_err.contains("category:"),
        "expected sanitized schema error, got: {schema_err}"
    );
    assert!(
        !schema_err.contains(schema_secret),
        "schema error leaked secret: {schema_err}"
    );
    assert!(!store.snapshot().primary_enabled);
    assert_eq!(store.snapshot().global.max_fs_depth, 2);
}

#[test]
fn policy_store_reload_missing_file_resets_to_default() {
    let dir = PolicyTestDir::new("missing_reset");
    let path = dir.path().join("policy.json");
    let store = PolicyStore::load_from(path.clone());

    let mut restricted = store.snapshot();
    restricted.primary_enabled = false;
    restricted.global.max_fs_depth = 2;
    store.save_config(restricted).expect("save restricted");

    fs::remove_file(&path).expect("delete policy.json");
    let reloaded = store.reload().expect("missing file resets to default");
    let default_cfg = PolicyConfig::default();
    assert_eq!(reloaded.primary_enabled, default_cfg.primary_enabled);
    assert_eq!(
        reloaded.global.max_fs_depth,
        default_cfg.global.max_fs_depth
    );
}

#[test]
fn policy_readonly_pty_manage_trims_action_and_fails_closed_on_non_string() {
    let ro = PermissionSet::from_preset("readonly");
    for mut ok_args in [
        json!({}),
        json!({"action": null}),
        json!({"action": " list "}),
        json!({"action": " processes "}),
    ] {
        assert!(
            enforce_tool_policy(&ro, "pty_manage", &mut ok_args).is_ok(),
            "expected readonly pty_manage allow for {ok_args}"
        );
    }
    for mut blocked_args in [
        json!({"action": " kill "}),
        json!({"action": ""}),
        json!({"action": "   "}),
        json!({"action": 123}),
        json!({"action": {}}),
    ] {
        let err = enforce_tool_policy(&ro, "pty_manage", &mut blocked_args).expect_err(&format!(
            "expected readonly pty_manage block for {blocked_args}"
        ));
        assert!(
            err.contains("restricted to READ_ONLY"),
            "unexpected error for {blocked_args}: {err}"
        );
    }
}
