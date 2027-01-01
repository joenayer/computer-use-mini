use super::missing_path_hint;
use crate::fs_ops::{fs_edit, fs_list, fs_read, fs_search, RollbackStore};
use crate::shell::shell_exec;
use serde_json::json;
use std::fs;

#[tokio::test]
async fn fs_read_not_found_suggests_closest_sibling_filename_and_preserves_prefix() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_read_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("edit_hints.rs"), "pub fn a() {}\n").unwrap();
    fs::write(dir.join("edit_tests.rs"), "pub fn b() {}\n").unwrap();
    fs::write(dir.join("README.md"), "# hi\n").unwrap();

    let typo = dir.join("edit_hint.rs");
    let http = reqwest::Client::new();
    let err = fs_read(&json!({"path": typo.to_string_lossy()}), &http)
        .await
        .expect_err("missing file must error")
        .to_string();
    assert!(
        err.starts_with("file not found:"),
        "must preserve `file not found:` prefix for downstream callers, got: {err}"
    );
    assert!(
        err.contains("did you mean") && err.contains("edit_hints.rs"),
        "expected closest sibling hint for `edit_hint.rs`, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_read_not_found_suggests_case_insensitive_match() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_case_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("README.md"), "# hi\n").unwrap();

    let wrong_case = dir.join("readme.md");
    if wrong_case.exists() {
        // Case-insensitive filesystem (e.g. macOS/Windows) resolves directly; test pure helper instead.
        let hint = missing_path_hint(&dir.join("READM.md"));
        assert!(hint.contains("README.md"), "got: {hint}");
    } else {
        let http = reqwest::Client::new();
        let err = fs_read(&json!({"path": wrong_case.to_string_lossy()}), &http)
            .await
            .expect_err("wrong case must error on case-sensitive FS")
            .to_string();
        assert!(
            err.contains("README.md"),
            "expected case-insensitive sibling hint `README.md`, got: {err}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_not_found_suggests_closest_sibling_filename() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_edit_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("edit_hints.rs"), "pub fn a() {}\n").unwrap();

    let typo = dir.join("edit_hint.rs");
    let store = RollbackStore::new();
    let err = fs_edit(
        &json!({
            "path": typo.to_string_lossy(),
            "old_string": "a",
            "new_string": "b"
        }),
        &store,
    )
    .await
    .expect_err("missing edit target must error")
    .to_string();
    assert!(
        err.contains("failed to resolve")
            && err.contains("did you mean")
            && err.contains("edit_hints.rs"),
        "expected fs_edit NotFound sibling hint, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_read_not_found_missing_parent_suggests_nearest_existing_ancestor() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_anc_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();

    let deep = dir.join("missing_sub").join("nested").join("file.rs");
    let http = reqwest::Client::new();
    let err = fs_read(&json!({"path": deep.to_string_lossy()}), &http)
        .await
        .expect_err("missing parent must error")
        .to_string();
    assert!(
        err.contains("parent directory does not exist")
            && err.contains(&dir.to_string_lossy().to_string())
            && err.contains("fs_list"),
        "expected nearest existing ancestor hint, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_path_hint_skips_unrelated_files_and_sensitive_dotfiles() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_sec_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(".env"), "SECRET=1\n").unwrap();
    fs::write(dir.join("completely_unrelated_xyz.txt"), "hi\n").unwrap();

    let hint_unrelated = missing_path_hint(&dir.join("config.toml"));
    assert!(
        hint_unrelated.is_empty(),
        "must not suggest unrelated files, got: {hint_unrelated}"
    );

    let hint_env = missing_path_hint(&dir.join("env"));
    assert!(
        !hint_env.contains(".env"),
        "must not suggest hidden dotfiles when caller did not ask for a dotfile, got: {hint_env}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_search_not_found_errors_with_sibling_hint_instead_of_empty_matches() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_srch_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(dir.join("src_code")).unwrap();
    fs::write(dir.join("src_code/lib.rs"), "pub fn needle() {}\n").unwrap();

    let perms = crate::policy::PermissionSet::from_preset("developer");
    let typo = dir.join("src_cod");
    let err = fs_search(
        &json!({"path": typo.to_string_lossy(), "pattern": "needle"}),
        &perms,
    )
    .await
    .expect_err("missing search root must error instead of returning empty matches")
    .to_string();
    assert!(
        err.starts_with("path does not exist:")
            && err.contains("did you mean")
            && err.contains("src_code"),
        "expected fs_search NotFound sibling hint, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_list_not_found_suggests_closest_sibling_and_preserves_prefix() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_list_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(dir.join("src_code")).unwrap();

    let perms = crate::policy::PermissionSet::from_preset("developer");
    let typo = dir.join("src_cod");
    let err = fs_list(&json!({"path": typo.to_string_lossy()}), &perms)
        .await
        .expect_err("missing list path must error")
        .to_string();
    assert!(
        err.starts_with("path does not exist:")
            && err.contains("did you mean")
            && err.contains("src_code"),
        "expected fs_list NotFound sibling hint, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_search_and_list_hints_respect_denied_paths() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_deny_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(dir.join("secret_vault")).unwrap();
    fs::create_dir_all(dir.join("public_docs")).unwrap();

    let mut perms = crate::policy::PermissionSet::from_preset("readonly");
    perms.denied_paths = vec![dir.join("secret_vault").to_string_lossy().to_string()];

    let typo = dir.join("secret_vaul");
    let err_list = fs_list(&json!({"path": typo.to_string_lossy()}), &perms)
        .await
        .expect_err("missing path must error")
        .to_string();
    assert!(
        !err_list.contains("secret_vault"),
        "fs_list hint must not leak denied_paths entries, got: {err_list}"
    );

    let err_search = fs_search(
        &json!({"path": typo.to_string_lossy(), "pattern": "x"}),
        &perms,
    )
    .await
    .expect_err("missing search path must error")
    .to_string();
    assert!(
        !err_search.contains("secret_vault"),
        "fs_search hint must not leak denied_paths entries, got: {err_search}"
    );

    // Also verify missing-parent ancestor walk skips denied ancestors
    let deep_under_denied = dir
        .join("secret_vault")
        .join("missing_child")
        .join("leaf.txt");
    let hint_anc = super::missing_path_hint_scoped(&deep_under_denied, false, Some(&perms));
    assert!(
        !hint_anc.contains("secret_vault") && hint_anc.contains(&dir.to_string_lossy().to_string()),
        "ancestor walk must skip denied ancestor 'secret_vault' and report allowed parent, got: {hint_anc}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn shell_exec_invalid_cwd_not_found_suggests_directory_only_and_skips_files() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_cwd_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(dir.join("worktrees")).unwrap();
    fs::write(dir.join("worktre"), "not a dir\n").unwrap();

    let typo = dir.join("worktree");
    let err = shell_exec(&json!({
        "command": "echo hi",
        "cwd": typo.to_string_lossy()
    }))
    .await
    .expect_err("missing cwd must error")
    .to_string();
    assert!(
        err.contains("directory does not exist")
            && err.contains("did you mean")
            && err.contains("'worktrees'")
            && !err.contains("'worktre'"),
        "expected directory-only cwd hint skipping regular file 'worktre', got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn shell_exec_invalid_cwd_missing_parent_suggests_nearest_existing_ancestor() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ph_cwdanc_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();

    let deep = dir.join("missing_a").join("missing_b");
    let err = shell_exec(&json!({
        "command": "echo hi",
        "cwd": deep.to_string_lossy()
    }))
    .await
    .expect_err("missing deep cwd must error")
    .to_string();
    assert!(
        err.contains("directory does not exist")
            && err.contains("parent directory does not exist")
            && err.contains(&dir.to_string_lossy().to_string()),
        "expected nearest existing ancestor hint for deep missing cwd, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}
