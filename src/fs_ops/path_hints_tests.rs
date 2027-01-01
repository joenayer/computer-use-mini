use super::missing_path_hint;
use crate::fs_ops::{fs_edit, fs_read, RollbackStore};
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
