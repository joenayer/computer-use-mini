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

    // Nested batch is blocked
    let mut nested_batch = json!({
        "calls": [{"tool": "batch", "args": {"calls": []}}]
    });
    assert!(enforce_tool_policy(&ro, "batch", &mut nested_batch).is_err());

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
        .create_agent(
            "Bad Preset".into(),
            "read_only".into(),
            false,
            false,
            1920,
            1080
        )
        .is_err());

    let agent = store
        .create_agent(
            "Audit Agent".into(),
            "readonly".into(),
            false,
            false,
            1920,
            1080,
        )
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
