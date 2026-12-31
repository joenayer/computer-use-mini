use super::*;

#[test]
fn glob_matching_exact_and_wildcards() {
    let rs_re = glob_to_regex("*.rs").unwrap();
    assert!(rs_re.is_match("main.rs"));
    assert!(!rs_re.is_match("foo.rs.bak"));
    assert!(!rs_re.is_match("src/main.rs"));

    let py_re = glob_to_regex("test_*.py").unwrap();
    assert!(py_re.is_match("test_alpha.py"));
    assert!(py_re.is_match("test_.py"));
    assert!(!py_re.is_match("my_test_alpha.py"));
    assert!(!py_re.is_match("test_alpha.py.bak"));

    let brace_re = glob_to_regex("*.{rs,toml}").unwrap();
    assert!(brace_re.is_match("Cargo.toml"));
    assert!(brace_re.is_match("lib.rs"));
    assert!(!brace_re.is_match("lib.rs.orig"));

    let q_re = glob_to_regex("a?.txt").unwrap();
    assert!(q_re.is_match("a1.txt"));
    assert!(!q_re.is_match("a12.txt"));
}

#[tokio::test]
async fn fs_list_hidden_filtering() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_list_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(dir.join(".git/objects")).unwrap();
    fs::create_dir_all(dir.join("target/debug")).unwrap();
    fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(dir.join("__pycache__")).unwrap();
    fs::create_dir_all(dir.join(".venv/bin")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join(".env"), "SECRET=1").unwrap();
    fs::write(dir.join("src/main.rs"), "fn main() {}").unwrap();

    let perms = crate::policy::PermissionSet::default();
    let default_res = fs_list(
        &json!({
            "path": dir.to_string_lossy(),
            "depth": 3
        }),
        &perms,
    )
    .await
    .unwrap();
    let default_paths: Vec<String> = default_res["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str().map(|s| s.to_string()))
        .collect();
    assert!(default_paths.contains(&"src".to_string()));
    assert!(default_paths.contains(&"src/main.rs".to_string()));
    assert!(!default_paths.iter().any(|p| p.contains(".git")));
    assert!(!default_paths.iter().any(|p| p.contains("target")));
    assert!(!default_paths.iter().any(|p| p.contains("node_modules")));
    assert!(!default_paths.iter().any(|p| p.contains("__pycache__")));
    assert!(!default_paths.iter().any(|p| p.contains(".venv")));
    assert!(!default_paths.iter().any(|p| p.contains(".env")));

    let hidden_res = fs_list(
        &json!({
            "path": dir.to_string_lossy(),
            "depth": 2,
            "include_hidden": true
        }),
        &perms,
    )
    .await
    .unwrap();
    let hidden_paths: Vec<String> = hidden_res["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str().map(|s| s.to_string()))
        .collect();
    assert!(hidden_paths.contains(&".git".to_string()));
    assert!(hidden_paths.contains(&".env".to_string()));
    assert!(hidden_paths.contains(&"target".to_string()));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn fs_list_reports_cyclic_dir_symlink_without_recursing() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_sym_list_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let loop_link = dir.join("self_loop");
    std::os::unix::fs::symlink(&dir, &loop_link).unwrap();

    let perms = crate::policy::PermissionSet::default();
    let res = fs_list(
        &json!({
            "path": dir.to_string_lossy(),
            "depth": 4
        }),
        &perms,
    )
    .await
    .unwrap();
    let entries = res["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["path"], "self_loop");
    assert_eq!(entries[0]["kind"], "symlink");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_search_and_list_enforce_denied_paths_and_protected_files() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_scope_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(dir.join("public")).unwrap();
    fs::create_dir_all(dir.join("secret")).unwrap();
    fs::write(dir.join("public/ok.txt"), "needle visible").unwrap();
    fs::write(dir.join("secret/hidden.txt"), "needle secret").unwrap();

    let mut perms = crate::policy::PermissionSet::from_preset("readonly");
    perms.allow_destructive = false;
    perms.denied_paths = vec![dir.join("secret").to_string_lossy().to_string()];

    let search_content = fs_search(
        &json!({
            "path": dir.to_string_lossy(),
            "pattern": "needle",
            "mode": "content"
        }),
        &perms,
    )
    .await
    .unwrap();
    let content_matches = search_content["matches"].as_array().unwrap();
    assert_eq!(content_matches.len(), 1);
    assert!(content_matches[0]["path"]
        .as_str()
        .unwrap()
        .ends_with("ok.txt"));

    let search_files = fs_search(
        &json!({
            "path": dir.to_string_lossy(),
            "pattern": "txt",
            "mode": "files"
        }),
        &perms,
    )
    .await
    .unwrap();
    let file_matches = search_files["matches"].as_array().unwrap();
    assert_eq!(file_matches.len(), 1);
    assert!(file_matches[0]["path"]
        .as_str()
        .unwrap()
        .ends_with("ok.txt"));

    let listed = fs_list(
        &json!({
            "path": dir.to_string_lossy(),
            "depth": 3
        }),
        &perms,
    )
    .await
    .unwrap();
    let paths: Vec<String> = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str().map(String::from))
        .collect();
    assert!(paths.iter().any(|p| p == "public/ok.txt"));
    assert!(!paths.iter().any(|p| p.contains("secret")));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_search_reports_elapsed_ms_and_truncation_hint() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_trunc_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("a.txt"),
        "match one\nmatch two\nmatch three\nmatch four\nmatch five\n",
    )
    .unwrap();
    fs::write(dir.join("b.txt"), "other").unwrap();
    fs::write(dir.join("c.txt"), "other").unwrap();

    let perms = crate::policy::PermissionSet::default();

    // Under cap: truncated == false, elapsed_ms present, no hint
    let under = fs_search(
        &json!({
            "path": dir.to_string_lossy(),
            "pattern": "match",
            "mode": "content",
            "max_results": 10
        }),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(under["count"], json!(5));
    assert_eq!(under["truncated"], json!(false));
    assert!(under["elapsed_ms"].is_u64(), "expected elapsed_ms u64");
    assert!(
        under.get("hint").is_none(),
        "expected no hint when not truncated"
    );

    // Hit cap in content mode: truncated == true, elapsed_ms present, actionable hint
    let capped = fs_search(
        &json!({
            "path": dir.to_string_lossy(),
            "pattern": "match",
            "mode": "content",
            "max_results": 2
        }),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(capped["count"], json!(2));
    assert_eq!(capped["truncated"], json!(true));
    assert!(capped["elapsed_ms"].is_u64(), "expected elapsed_ms u64");
    let hint = capped["hint"].as_str().expect("expected truncation hint");
    assert!(
        hint.contains("(2)")
            && hint.contains("glob")
            && hint.contains("path")
            && hint.contains("max_results"),
        "unexpected hint: {hint}"
    );

    // Hit cap in files mode: truncated == true, elapsed_ms present, actionable hint
    let files_capped = fs_search(
        &json!({
            "path": dir.to_string_lossy(),
            "pattern": "\\.txt$",
            "mode": "files",
            "max_results": 2
        }),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(files_capped["count"], json!(2));
    assert_eq!(files_capped["truncated"], json!(true));
    assert!(files_capped["elapsed_ms"].is_u64());
    assert!(files_capped["hint"]
        .as_str()
        .unwrap_or("")
        .contains("Result cap reached (2)"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_search_rejects_empty_pattern() {
    let dir = std::env::temp_dir().join(format!("cum_search_empty_{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let perms = crate::policy::PermissionSet::from_preset("full");
    let err = fs_search(
        &json!({"path": dir.to_string_lossy(), "pattern": ""}),
        &perms,
    )
    .await
    .expect_err("empty pattern must be rejected");
    assert!(
        err.to_string()
            .contains("'pattern' must not be empty (use fs_list to browse files)"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_search_and_list_reject_invalid_parameter_types() {
    let dir = std::env::temp_dir().join(format!("cum_srch_val_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let perms = crate::policy::PermissionSet::from_preset("full");

    for (case, args, expect) in [
        (
            "fs_search unknown mode",
            json!({"path": dir.to_string_lossy(), "pattern": "x", "mode": "typo"}),
            "unknown fs_search mode 'typo'",
        ),
        (
            "fs_search non-string mode",
            json!({"path": dir.to_string_lossy(), "pattern": "x", "mode": 123}),
            "'mode' must be a string",
        ),
        (
            "fs_search non-bool ignore_case",
            json!({"path": dir.to_string_lossy(), "pattern": "x", "ignore_case": "false"}),
            "'ignore_case' must be a boolean",
        ),
        (
            "fs_search non-bool literal",
            json!({"path": dir.to_string_lossy(), "pattern": "x", "literal": "true"}),
            "'literal' must be a boolean",
        ),
        (
            "fs_search non-bool include_hidden",
            json!({"path": dir.to_string_lossy(), "pattern": "x", "include_hidden": 1}),
            "'include_hidden' must be a boolean",
        ),
        (
            "fs_search negative max_results",
            json!({"path": dir.to_string_lossy(), "pattern": "x", "max_results": -5}),
            "'max_results' must be a non-negative integer",
        ),
        (
            "fs_search non-string glob",
            json!({"path": dir.to_string_lossy(), "pattern": "x", "glob": 99}),
            "'glob' must be a string",
        ),
        (
            "fs_search blank path",
            json!({"path": "  ", "pattern": "x"}),
            "'path' must be a non-empty string",
        ),
    ] {
        let err = fs_search(&args, &perms)
            .await
            .expect_err(&format!("expected error for {case}"))
            .to_string();
        assert!(err.contains(expect), "{case}: got {err}");
    }

    for (case, args, expect) in [
        (
            "fs_list negative depth",
            json!({"path": dir.to_string_lossy(), "depth": -1}),
            "'depth' must be a non-negative integer",
        ),
        (
            "fs_list non-int max_items",
            json!({"path": dir.to_string_lossy(), "max_items": "50"}),
            "'max_items' must be a non-negative integer",
        ),
        (
            "fs_list non-bool include_hidden",
            json!({"path": dir.to_string_lossy(), "include_hidden": "true"}),
            "'include_hidden' must be a boolean",
        ),
        (
            "fs_list blank path",
            json!({"path": "   "}),
            "'path' must be a non-empty string",
        ),
    ] {
        let err = fs_list(&args, &perms)
            .await
            .expect_err(&format!("expected error for {case}"))
            .to_string();
        assert!(err.contains(expect), "{case}: got {err}");
    }

    // Trimmed mode & explicit null defaults must succeed
    let ok_search = fs_search(
        &json!({
            "path": dir.to_string_lossy(),
            "pattern": ".*",
            "mode": " files ",
            "ignore_case": null,
            "literal": null,
            "include_hidden": null,
            "max_results": null,
            "glob": null
        }),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(ok_search["mode"], json!("files"));

    let ok_list = fs_list(
        &json!({
            "path": dir.to_string_lossy(),
            "depth": null,
            "max_items": null,
            "include_hidden": null
        }),
        &perms,
    )
    .await
    .unwrap();
    assert!(ok_list["entries"].is_array());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_list_exact_boundary_not_truncated_and_glob_cap() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_srch_b_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.txt"), "one\n").unwrap();
    fs::write(dir.join("b.txt"), "two\n").unwrap();

    let perms = crate::policy::PermissionSet::default();
    let exact = fs_list(
        &json!({"path": dir.to_string_lossy(), "max_items": 2}),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(exact["count"], json!(2));
    assert_eq!(exact["truncated"], json!(false));

    // Hidden file past max_items with include_hidden=false must not set truncated=true
    fs::write(dir.join(".hidden"), "secret\n").unwrap();
    let with_hidden = fs_list(
        &json!({"path": dir.to_string_lossy(), "max_items": 2, "include_hidden": false}),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(with_hidden["count"], json!(2));
    assert_eq!(with_hidden["truncated"], json!(false));

    // Third visible file must trigger truncated=true
    fs::write(dir.join("c.txt"), "three\n").unwrap();
    let over = fs_list(
        &json!({"path": dir.to_string_lossy(), "max_items": 2}),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(over["count"], json!(2));
    assert_eq!(over["truncated"], json!(true));

    // max_items=0 on empty vs non-empty directory
    let empty_dir =
        std::env::temp_dir().join(format!("mini_mcpd_srch_empty_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&empty_dir).unwrap();
    let zero_empty = fs_list(
        &json!({"path": empty_dir.to_string_lossy(), "max_items": 0}),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(zero_empty["count"], json!(0));
    assert_eq!(zero_empty["truncated"], json!(false));
    let zero_nonempty = fs_list(
        &json!({"path": dir.to_string_lossy(), "max_items": 0}),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(zero_nonempty["count"], json!(0));
    assert_eq!(zero_nonempty["truncated"], json!(true));
    let _ = fs::remove_dir_all(&empty_dir);

    let huge_glob = "*".repeat(1025);
    let glob_err = glob_to_regex(&huge_glob)
        .expect_err("expected oversized glob rejection")
        .to_string();
    assert!(glob_err.contains("glob too long"), "got: {glob_err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_search_file_bounded_enforces_cap_and_skips_binary() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_srch_cap_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let exact = dir.join("exact.txt");
    let over = dir.join("over.txt");
    let bin = dir.join("bin.dat");
    fs::write(&exact, b"12345678").unwrap();
    fs::write(&over, b"123456789").unwrap();
    fs::write(&bin, b"abc\0def").unwrap();

    assert_eq!(
        read_search_file_bounded(&exact, 8).as_deref(),
        Some(b"12345678".as_slice())
    );
    assert!(read_search_file_bounded(&over, 8).is_none());
    assert!(read_search_file_bounded(&bin, 64).is_none());
    assert!(read_search_file_bounded(&dir, 64).is_none());
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ))]
    {
        let link = dir.join("sym.txt");
        std::os::unix::fs::symlink(&exact, &link).unwrap();
        assert!(read_search_file_bounded(&link, 64).is_none());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_search_exact_boundary_and_zero_max_results() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_srch_ex_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.txt"), "NEEDLE_EXACT\n").unwrap();
    fs::write(dir.join("b.txt"), "NEEDLE_EXACT\n").unwrap();

    let perms = crate::policy::PermissionSet::default();
    for mode in ["content", "files"] {
        let pat = if mode == "content" {
            "NEEDLE_EXACT"
        } else {
            r"\.txt$"
        };
        let exact = fs_search(
            &json!({"path": dir.to_string_lossy(), "pattern": pat, "mode": mode, "max_results": 2}),
            &perms,
        )
        .await
        .unwrap();
        assert_eq!(exact["count"], json!(2));
        assert_eq!(exact["truncated"], json!(false));

        let zero_miss = fs_search(
            &json!({"path": dir.to_string_lossy(), "pattern": "NO_SUCH_TOKEN_XYZ", "mode": mode, "max_results": 0}),
            &perms,
        )
        .await
        .unwrap();
        assert_eq!(zero_miss["count"], json!(0));
        assert_eq!(zero_miss["truncated"], json!(false));

        let zero_hit = fs_search(
            &json!({"path": dir.to_string_lossy(), "pattern": pat, "mode": mode, "max_results": 0}),
            &perms,
        )
        .await
        .unwrap();
        assert_eq!(zero_hit["count"], json!(0));
        assert_eq!(zero_hit["truncated"], json!(true));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn fs_search_skips_symlinks_without_following() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_srch_sym_{}", uuid::Uuid::new_v4()));
    let outside = std::env::temp_dir().join(format!("mini_mcpd_srch_out_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let target = outside.join("secret.txt");
    fs::write(&target, "UNIQUE_SYMLINK_TOKEN_171\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.join("link.txt")).unwrap();
    fs::write(dir.join("real.txt"), "hello world\n").unwrap();

    let perms = crate::policy::PermissionSet::default();
    let res = fs_search(
        &json!({
            "path": dir.to_string_lossy(),
            "pattern": "UNIQUE_SYMLINK_TOKEN_171"
        }),
        &perms,
    )
    .await
    .unwrap();
    assert_eq!(res["count"], json!(0));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}
