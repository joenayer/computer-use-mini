use super::*;

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let p = std::env::temp_dir().join(format!(
        "mini_mcp_fail_log_{tag}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    TempDirGuard(p)
}

#[test]
fn test_log_isolation_never_targets_real_home_config() {
    let audit = crate::guard::audit_log_path();
    let failures = failure_log_path();
    assert!(
        !audit
            .to_string_lossy()
            .contains(".config/computer-use-mini")
            && !audit
                .to_string_lossy()
                .contains(".config\\computer-use-mini"),
        "test audit log must not target live ~/.config/computer-use-mini: {}",
        audit.display()
    );
    assert!(
        !failures
            .to_string_lossy()
            .contains(".config/computer-use-mini")
            && !failures
                .to_string_lossy()
                .contains(".config\\computer-use-mini"),
        "test failure log must not target live ~/.config/computer-use-mini: {}",
        failures.display()
    );
    assert_eq!(
        failures.file_name().and_then(|s| s.to_str()),
        Some("tool-failures.jsonl")
    );
}

#[test]
fn redact_error_text_strips_secrets_urls_and_caps_length() {
    let raw = "Request failed for https://alice:s3cr3t@example.com/api?token=abc123&x=1 \
               with Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and ghp_1234567890abcdef1234567890 \
               and api_key=MY_SECRET_KEY and /mcp/supersecretpath123456\nnext line";
    let out = redact_error_text(raw);
    assert!(!out.contains("s3cr3t"), "URL password leaked: {out}");
    assert!(!out.contains("abc123"), "URL query leaked: {out}");
    assert!(
        !out.contains("eyJhbGciOiJIUzI1NiJ9"),
        "Bearer leaked: {out}"
    );
    assert!(
        !out.contains("ghp_1234567890abcdef1234567890"),
        "ghp token leaked: {out}"
    );
    assert!(!out.contains("MY_SECRET_KEY"), "api_key leaked: {out}");
    assert!(
        !out.contains("supersecretpath123456"),
        "mcp capability path leaked: {out}"
    );
    assert!(!out.contains('\n'), "newline must be collapsed: {out}");
    assert!(
        out.contains("https://example.com/api"),
        "host/path kept: {out}"
    );

    let extra = concat!(
        "password=\"my secret\" token='abc 123' api_key: \"xyz\" ",
        "access_token=tok_999 client_secret=shh_val db_password=hunter2 ",
        "postgres://admin:pgpass@db.internal:5432/app?sslmode=require ",
        "redis://:redispass@127.0.0.1:6379 AKIA1234567890ABCDEF glpat-abcdef1234567890abcd"
    );
    let extra_out = redact_error_text(extra);
    for secret in [
        "my secret",
        "abc 123",
        "xyz",
        "tok_999",
        "shh_val",
        "hunter2",
        "pgpass",
        "sslmode",
        "redispass",
        "AKIA1234567890ABCDEF",
        "glpat-abcdef1234567890abcd",
    ] {
        assert!(
            !extra_out.contains(secret),
            "secret `{secret}` leaked in: {extra_out}"
        );
    }
    assert!(extra_out.contains("postgres://db.internal:5432/app"));
    assert!(extra_out.contains("redis://127.0.0.1:6379"));

    let long = "a".repeat(900);
    let capped = redact_error_text(&long);
    assert!(
        capped.chars().count() <= 403,
        "expected <= 403 chars, got {}",
        capped.len()
    );
}

#[test]
fn classify_failure_maps_actionable_categories() {
    assert_eq!(
        classify_failure("bogus_tool", false, "Unknown tool 'bogus_tool'"),
        "unknown_tool"
    );
    assert_eq!(
        classify_failure("shell_exec", true, "Local Confirm Gate denied"),
        "confirm_denied"
    );
    assert_eq!(
        classify_failure("fs_read", true, "Policy blocked: path denied"),
        "policy_blocked"
    );
    assert_eq!(
        classify_failure(
            "browser_act",
            false,
            "Element ref [14] not found (stale snapshot)"
        ),
        "stale_ref"
    );
    assert_eq!(
        classify_failure("fs_edit", false, "Missing required parameter 'old_string'"),
        "invalid_params"
    );
    assert_eq!(
        classify_failure("fs_read", false, "No such file or directory"),
        "not_found"
    );
    assert_eq!(
        classify_failure("shell_exec", false, "Command timed out after 30000ms"),
        "timeout"
    );
}

#[test]
fn summarize_failures_filters_by_window_groups_patterns_and_formats_text() {
    let dir = make_temp_dir("summary");
    let path = dir.0.join("tool-failures.jsonl");
    let now: u64 = 1_800_000_000;
    let lines = [
        json!({
            "ts": crate::time_util::format_unix_rfc3339(now - 7200, 0),
            "ts_unix": now - 7200,
            "tool": "browser_act",
            "agent_id": "primary",
            "category": "stale_ref",
            "blocked": false,
            "duration_ms": 120,
            "error": "Element ref [14] not found",
            "arg_keys": ["action", "ref", "tab_id"]
        }),
        json!({
            "ts": crate::time_util::format_unix_rfc3339(now - 3600, 0),
            "ts_unix": now - 3600,
            "tool": "browser_act",
            "agent_id": "local-qwen",
            "category": "stale_ref",
            "blocked": false,
            "duration_ms": 80,
            "error": "Element ref [42] not found",
            "arg_keys": ["action", "ref", "tab_id"]
        }),
        json!({
            "ts": crate::time_util::format_unix_rfc3339(now - 3 * 86_400, 0),
            "ts_unix": now - 3 * 86_400,
            "tool": "fs_edit",
            "agent_id": "local-qwen",
            "category": "not_found",
            "blocked": false,
            "duration_ms": 15,
            "error": "old_string not found in /tmp/foo.rs",
            "arg_keys": ["new_string", "old_string", "path"]
        }),
        json!({
            "ts": crate::time_util::format_unix_rfc3339(now - 10 * 86_400, 0),
            "ts_unix": now - 10 * 86_400,
            "tool": "shell_exec",
            "agent_id": "primary",
            "category": "timeout",
            "blocked": false,
            "duration_ms": 30000,
            "error": "Command timed out",
            "arg_keys": ["command"]
        }),
    ];
    let body = lines
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&path, body).unwrap();

    let r24 = summarize_failures_from_path(&path, FailureWindow::Hours24, 50, None, now);
    assert_eq!(r24["total_failures"].as_u64(), Some(2));
    assert_eq!(r24["by_tool"][0]["tool"].as_str(), Some("browser_act"));
    assert_eq!(r24["by_tool"][0]["count"].as_u64(), Some(2));
    assert_eq!(r24["top_patterns"][0]["count"].as_u64(), Some(2));

    let r7d = summarize_failures_from_path(&path, FailureWindow::Days7, 50, None, now);
    assert_eq!(r7d["total_failures"].as_u64(), Some(3));

    let rall = summarize_failures_from_path(&path, FailureWindow::All, 50, None, now);
    assert_eq!(rall["total_failures"].as_u64(), Some(4));

    let r_filtered =
        summarize_failures_from_path(&path, FailureWindow::Days7, 50, Some("fs_edit"), now);
    assert_eq!(r_filtered["total_failures"].as_u64(), Some(1));

    let text = format_failure_report_text(&r24);
    assert!(
        text.contains("browser_act"),
        "text report missing tool: {text}"
    );
    assert!(
        text.contains("stale_ref"),
        "text report missing category: {text}"
    );
}

#[test]
fn failure_window_parse_accepts_24h_7d_all_and_rejects_invalid() {
    assert_eq!(FailureWindow::parse(None).unwrap(), FailureWindow::Hours24);
    assert_eq!(
        FailureWindow::parse(Some("24h")).unwrap(),
        FailureWindow::Hours24
    );
    assert_eq!(
        FailureWindow::parse(Some("7d")).unwrap(),
        FailureWindow::Days7
    );
    assert_eq!(
        FailureWindow::parse(Some("all")).unwrap(),
        FailureWindow::All
    );
    assert!(FailureWindow::parse(Some("99y")).is_err());
}

#[test]
fn record_tool_failure_persists_redacted_jsonl_to_isolated_test_log() {
    let args = json!({ "path": "/secret/file", "old_string": "abc", "_agent_id": "x" });
    record_tool_failure(
        Some("slice180-test-agent"),
        "fs_edit",
        false,
        17,
        &args,
        "Failed with Bearer super_secret_token_999 on https://u:p@host.test/a?k=v",
    );
    flush_failure_log();
    let path = failure_log_path();
    let report = summarize_failures_from_path(
        &path,
        FailureWindow::Hours24,
        50,
        Some("fs_edit"),
        now_unix_secs(),
    );
    assert!(
        report["total_failures"].as_u64().unwrap_or(0) >= 1,
        "expected persisted failure in {}",
        path.display()
    );
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("super_secret_token_999"));
    assert!(!raw.contains("u:p@"));
    assert!(!raw.contains("?k=v"));
    assert!(
        !raw.contains("/secret/file"),
        "raw arg values must not be logged"
    );
    assert!(raw.contains("\"old_string\"") && raw.contains("\"path\""));
}
