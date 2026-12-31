use super::hints::{clamp_snippet, closest_line_hint, MAX_HINT_SNIPPET_CHARS};
use super::*;

#[test]
fn closest_line_hint_finds_typo() {
    let src = "fn main() {\n    println!(\"hello world\");\n}\n";
    let hint = closest_line_hint(src, "println!(\"helo world\");");
    assert!(hint.contains("line 2"), "got: {hint}");
}

#[test]
fn closest_line_hint_detects_crlf_mismatch() {
    let src = "line1\r\nline2\r\n";
    let hint = closest_line_hint(src, "line1\nline2");
    assert!(hint.contains("CRLF"), "expected CRLF hint, got: {hint}");

    let src_lf = "line1\nline2\n";
    let hint_lf = closest_line_hint(src_lf, "line1\r\nline2");
    assert!(
        hint_lf.contains("CRLF"),
        "expected CRLF hint, got: {hint_lf}"
    );
}

#[tokio::test]
async fn fs_edit_dry_run_and_validation() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_edit_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("sample.txt");
    fs::write(&file, "hello world\n").unwrap();

    let store = RollbackStore::new();

    // Empty old_string rejected
    let err_empty = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "",
            "new_string": "x"
        }),
        &store,
    )
    .await
    .unwrap_err();
    assert!(err_empty.to_string().contains("must not be empty"));

    // expected_replacements == 0 rejected
    let err_zero = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "hello",
            "new_string": "hi",
            "expected_replacements": 0
        }),
        &store,
    )
    .await
    .unwrap_err();
    assert!(err_zero.to_string().contains("must be >= 1"));

    // dry_run returns diff without modifying file or saving rollback
    let dry = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "hello",
            "new_string": "hi",
            "dry_run": true
        }),
        &store,
    )
    .await
    .unwrap();
    assert_eq!(dry["edited"], json!(false));
    assert_eq!(dry["dry_run"], json!(true));
    assert!(dry["diff"].as_str().unwrap().contains("-hello world"));
    assert!(dry["diff"].as_str().unwrap().contains("+hi world"));
    assert_eq!(fs::read_to_string(&file).unwrap(), "hello world\n");
    assert_eq!(
        store
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshots
            .len(),
        0
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_replace_all_works_and_errors_on_zero() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_rall_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("multi.txt");
    fs::write(&file, "foo bar foo baz foo\n").unwrap();

    let store = RollbackStore::new();
    let res = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "foo",
            "new_string": "qux",
            "replace_all": true
        }),
        &store,
    )
    .await
    .unwrap();
    assert_eq!(res["edited"], json!(true));
    assert_eq!(fs::read_to_string(&file).unwrap(), "qux bar qux baz qux\n");

    let err = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "missing",
            "new_string": "x",
            "replace_all": true
        }),
        &store,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("0 matches"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_crlf_mismatch_reports_actionable_hint() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_crlf_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("win.txt");
    fs::write(&file, "header\r\nalpha\r\nbeta\r\n").unwrap();

    let store = RollbackStore::new();
    let err = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "alpha\nbeta",
            "new_string": "alpha\ngamma"
        }),
        &store,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("Line ending mismatch (CRLF vs LF)"),
        "expected CRLF vs LF hint, got: {msg}"
    );
    assert!(msg.contains("line(s) 2"), "expected line 2, got: {msg}");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_whitespace_and_closest_line_hint_with_clamped_snippet() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ws_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("indent.rs");
    let long_line = format!("    let payload = \"{}\";", "a".repeat(140));
    fs::write(
        &file,
        format!("fn demo() {{\n    let x = 42;\n{long_line}\n}}\n"),
    )
    .unwrap();

    let store = RollbackStore::new();
    // Wrong indentation + leading blank line -> trimmed first non-empty line matches line 2
    let err_ws = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "\n  let x = 42;\n  let y = 0;",
            "new_string": "  let x = 99;"
        }),
        &store,
    )
    .await
    .unwrap_err();
    let msg_ws = err_ws.to_string();
    assert!(
        msg_ws.contains("line 2") && msg_ws.contains("let x = 42;"),
        "expected trimmed line 2 hint, got: {msg_ws}"
    );

    // Closest line match on a very long line -> 1-based line 3 + snippet clamped <= 100 chars
    let near_long = format!("let paylod = \"{}\";", "a".repeat(140));
    let err_close = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": near_long,
            "new_string": "let payload = \"ok\";"
        }),
        &store,
    )
    .await
    .unwrap_err();
    let msg_close = err_close.to_string();
    assert!(
        msg_close.contains("line 3"),
        "expected closest line 3, got: {msg_close}"
    );
    let snippet = msg_close
        .split('`')
        .nth(1)
        .expect("expected backtick-quoted snippet");
    assert!(
        snippet.chars().count() <= MAX_HINT_SNIPPET_CHARS,
        "snippet exceeded {} chars: {}",
        MAX_HINT_SNIPPET_CHARS,
        snippet.chars().count()
    );
    assert!(snippet.ends_with("..."), "expected ellipsis: {snippet}");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_multi_match_reports_exact_line_numbers_and_hint() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_mm_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("dups.txt");
    fs::write(&file, "one\ntarget\nthree\nfour\ntarget\nsix\ntarget\n").unwrap();

    let store = RollbackStore::new();
    let err = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "target",
            "new_string": "updated"
        }),
        &store,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("found 3") && msg.contains("line(s) 2, 5, 7"),
        "expected exact line numbers 2, 5, 7, got: {msg}"
    );
    assert!(
        msg.contains("replace_all: true") && msg.contains("surrounding context"),
        "expected disambiguation hint, got: {msg}"
    );

    // 12 occurrences -> caps at first 10 line numbers and reports total count
    let many = dir.join("many.txt");
    let lines: Vec<String> = (1..=12).map(|_| "dup_token".to_string()).collect();
    fs::write(&many, format!("{}\n", lines.join("\n"))).unwrap();
    let err_many = fs_edit(
        &json!({
            "path": many.to_string_lossy(),
            "old_string": "dup_token",
            "new_string": "fixed"
        }),
        &store,
    )
    .await
    .unwrap_err();
    let msg_many = err_many.to_string();
    assert!(
        msg_many.contains("lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 (showing first 10 of 12)"),
        "expected capped 10-of-12 line list, got: {msg_many}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_rejects_file_exceeding_max_edit_file_bytes() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_big_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("huge.txt");
    let f = fs::File::create(&file).unwrap();
    f.set_len(17 * 1024 * 1024).unwrap();
    drop(f);

    let store = RollbackStore::new();
    let err = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "a",
            "new_string": "b"
        }),
        &store,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("MAX_EDIT_FILE_BYTES") || msg.contains("too large") || msg.contains("exceeds"),
        "expected size-cap error without reading huge file, got: {msg}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_rejects_invalid_parameter_types_without_mutating_file() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_ed_val_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("doc.txt");
    fs::write(&file, "alpha beta\n").unwrap();
    let store = RollbackStore::new();

    for (case, args, expect) in [
        (
            "string dry_run must not mutate",
            json!({"path": file.to_string_lossy(), "old_string": "alpha", "new_string": "gamma", "dry_run": "true"}),
            "'dry_run' must be a boolean",
        ),
        (
            "string confirm_destructive",
            json!({"path": file.to_string_lossy(), "old_string": "alpha", "new_string": "gamma", "confirm_destructive": "true"}),
            "'confirm_destructive' must be a boolean",
        ),
        (
            "string replace_all",
            json!({"path": file.to_string_lossy(), "old_string": "alpha", "new_string": "gamma", "replace_all": "true"}),
            "'replace_all' must be a boolean",
        ),
        (
            "non-string rollback_id",
            json!({"rollback_id": 123}),
            "'rollback_id' must be a string",
        ),
        (
            "blank rollback_id",
            json!({"rollback_id": "   "}),
            "'rollback_id' must be a non-empty string",
        ),
        (
            "non-array edits",
            json!({"path": file.to_string_lossy(), "edits": "bad"}),
            "'edits' must be an array",
        ),
        (
            "non-object edits element",
            json!({"path": file.to_string_lossy(), "edits": [42]}),
            "'edits[0]' must be an object",
        ),
        (
            "negative expected_replacements",
            json!({"path": file.to_string_lossy(), "old_string": "alpha", "new_string": "gamma", "expected_replacements": -1}),
            "'expected_replacements' must be a non-negative integer",
        ),
        (
            "blank path",
            json!({"path": "  ", "old_string": "alpha", "new_string": "gamma"}),
            "'path' must be a non-empty string",
        ),
        (
            "batch nested non-string path",
            json!({"edits": [{"path": 123, "old_string": "alpha", "new_string": "gamma"}]}),
            "'path' must be a string",
        ),
        (
            "batch nested non-string old_string",
            json!({"path": file.to_string_lossy(), "edits": [{"old_string": 123, "new_string": "gamma"}]}),
            "'old_string' must be a string",
        ),
        (
            "batch nested non-string new_string",
            json!({"path": file.to_string_lossy(), "edits": [{"old_string": "alpha", "new_string": 123}]}),
            "'new_string' must be a string",
        ),
        (
            "batch nested negative expected_replacements",
            json!({"path": file.to_string_lossy(), "edits": [{"old_string": "alpha", "new_string": "gamma", "expected_replacements": -1}]}),
            "'expected_replacements' must be a non-negative integer",
        ),
        (
            "batch nested string replace_all",
            json!({"path": file.to_string_lossy(), "edits": [{"old_string": "alpha", "new_string": "gamma", "replace_all": "true"}]}),
            "'replace_all' must be a boolean",
        ),
        (
            "top-level invalid old_string alongside edits",
            json!({"path": file.to_string_lossy(), "old_string": 123, "edits": [{"old_string": "alpha", "new_string": "gamma"}]}),
            "'old_string' must be a string",
        ),
    ] {
        let err = fs_edit(&args, &store)
            .await
            .expect_err(&format!("expected error for {case}"))
            .to_string();
        assert!(err.contains(expect), "{case}: got {err}");
    }
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "alpha beta\n",
        "invalid fs_edit must never mutate target file"
    );

    // Explicit null defaults must succeed cleanly
    let ok = fs_edit(
        &json!({
            "path": file.to_string_lossy(),
            "old_string": "alpha",
            "new_string": "gamma",
            "dry_run": null,
            "replace_all": null,
            "confirm_destructive": null,
            "expected_replacements": null,
            "rollback_id": null,
            "edits": null
        }),
        &store,
    )
    .await
    .expect("explicit null defaults should succeed");
    let rb_id = ok["rollback_id"].as_str().unwrap().to_string();
    assert_eq!(fs::read_to_string(&file).unwrap(), "gamma beta\n");

    // Invalid sibling params alongside rollback_id must fail fast without restoring or consuming snapshot
    for (case, bad_rb, expect) in [
        (
            "rollback + non-array edits",
            json!({"rollback_id": &rb_id, "edits": "bad"}),
            "'edits' must be an array",
        ),
        (
            "rollback + non-string old_string",
            json!({"rollback_id": &rb_id, "old_string": 123}),
            "'old_string' must be a string",
        ),
        (
            "rollback + negative expected_replacements",
            json!({"rollback_id": &rb_id, "expected_replacements": -1}),
            "'expected_replacements' must be a non-negative integer",
        ),
    ] {
        let err = fs_edit(&bad_rb, &store)
            .await
            .expect_err(&format!("expected error for {case}"))
            .to_string();
        assert!(err.contains(expect), "{case}: got {err}");
    }
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "gamma beta\n",
        "failed rollback with invalid sibling params must not restore disk"
    );

    // Snapshot must still be intact and usable for a valid rollback
    let restored = fs_edit(&json!({"rollback_id": rb_id}), &store)
        .await
        .expect("valid rollback should succeed after rejected sibling-param calls");
    assert_eq!(restored["rolled_back"], json!(true));
    assert_eq!(fs::read_to_string(&file).unwrap(), "alpha beta\n");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_edit_coalesces_aliased_paths_in_multi_edit_batch() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_alias_{}", uuid::Uuid::new_v4()));
    let sub = dir.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let file = dir.join("shared.txt");
    fs::write(&file, "first_token\nsecond_token\nthird_token\n").unwrap();

    let dot_alias = dir.join(".").join("shared.txt");
    let parent_alias = sub.join("..").join("shared.txt");

    let store = RollbackStore::new();
    let res = fs_edit(
        &json!({
            "edits": [
                {"path": file.to_string_lossy(), "old_string": "first_token", "new_string": "FIRST"},
                {"path": dot_alias.to_string_lossy(), "old_string": "second_token", "new_string": "SECOND"},
                {"path": parent_alias.to_string_lossy(), "old_string": "third_token", "new_string": "THIRD"}
            ]
        }),
        &store,
    )
    .await
    .expect("aliased multi-edit batch should succeed");

    assert_eq!(res["edited"], json!(true));
    assert!(
        res.get("files_modified").is_none(),
        "coalesced single-file batch should report single-file response, got: {res}"
    );
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "FIRST\nSECOND\nTHIRD\n",
        "all aliased edits must apply sequentially without clobbering earlier edits"
    );

    let rb_id = res["rollback_id"].as_str().unwrap().to_string();
    let restored = fs_edit(&json!({"rollback_id": rb_id}), &store)
        .await
        .expect("rollback of coalesced aliased batch should succeed");
    assert_eq!(restored["rolled_back"], json!(true));
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "first_token\nsecond_token\nthird_token\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clamp_snippet_never_exceeds_max_chars_for_small_limits() {
    for max_chars in 0..=6 {
        let out = clamp_snippet("abcdefghi", max_chars);
        assert!(
            out.chars().count() <= max_chars,
            "clamp_snippet(\"abcdefghi\", {max_chars}) returned {out:?} ({} chars > {max_chars})",
            out.chars().count()
        );
    }
    assert_eq!(clamp_snippet("abcdefghi", 4), "a...");
    assert_eq!(clamp_snippet("abc", 3), "abc");
}

#[cfg(unix)]
#[tokio::test]
async fn fs_edit_rejects_unix_fifo_without_blocking() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_edit_fifo_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("pipe.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo should run on Unix");
    assert!(status.success(), "mkfifo failed");

    let store = RollbackStore::new();
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        fs_edit(
            &json!({
                "path": fifo.to_string_lossy(),
                "old_string": "a",
                "new_string": "b"
            }),
            &store,
        ),
    )
    .await
    .expect("fs_edit must not hang on a Unix FIFO");
    let err = outcome
        .expect_err("fs_edit must reject a Unix FIFO")
        .to_string();
    assert!(
        err.contains("regular file"),
        "expected non-regular file rejection, got: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_edit_file_bounded_enforces_exact_size_utf8_and_non_regular_rejection() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_edit_bnd_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let exact = dir.join("exact.txt");
    fs::write(&exact, "12345").unwrap();
    assert_eq!(read_edit_file_bounded(&exact, 5).unwrap(), "12345");

    let over = dir.join("over.txt");
    fs::write(&over, "123456").unwrap();
    let over_err = read_edit_file_bounded(&over, 5).unwrap_err().to_string();
    assert!(over_err.contains("MAX_EDIT_FILE_BYTES"), "got: {over_err}");

    let bad_utf8 = dir.join("bad.bin");
    fs::write(&bad_utf8, [0xff, 0xfe, 0xfd]).unwrap();
    let utf8_err = read_edit_file_bounded(&bad_utf8, 16)
        .unwrap_err()
        .to_string();
    assert!(
        utf8_err.contains("UTF-8") || utf8_err.contains("utf-8"),
        "got: {utf8_err}"
    );

    let dir_err = read_edit_file_bounded(&dir, 16).unwrap_err().to_string();
    assert!(
        dir_err.contains("regular file") || dir_err.contains("failed to open"),
        "got: {dir_err}"
    );

    #[cfg(unix)]
    {
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&exact, &link).unwrap();
        let link_err = read_edit_file_bounded(&link, 16).unwrap_err().to_string();
        assert!(
            link_err.contains("failed to open"),
            "symlink must fail O_NOFOLLOW, got: {link_err}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
