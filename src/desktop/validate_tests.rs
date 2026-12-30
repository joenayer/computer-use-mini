use super::CuaClient;
use serde_json::json;

fn dead_client() -> CuaClient {
    CuaClient::with_url("http://127.0.0.1:9/mcp".to_string())
}

#[tokio::test]
async fn desktop_clipboard_rejects_invalid_params_fail_fast() {
    let client = dead_client();

    for (args, expected) in [
        (json!({"action": 123}), "'action' must be a string"),
        (json!({"action": true}), "'action' must be a string"),
        (json!({"action": "   "}), "unknown clipboard action"),
        (
            json!({"action": "read", "include_text": "false"}),
            "'include_text' must be a boolean",
        ),
        (
            json!({"action": "write"}),
            "requires at least one of 'text', 'image_path', or 'file_path'",
        ),
        (
            json!({"action": "write", "text": 42}),
            "'text' must be a string",
        ),
        (
            json!({"action": "write", "image_path": "   "}),
            "'image_path' must be a non-empty string",
        ),
        (
            json!({"action": "write", "file_path": 99}),
            "'file_path' must be a string",
        ),
        (
            json!({"action": " WRITE "}),
            "requires at least one of 'text', 'image_path', or 'file_path'",
        ),
    ] {
        let err = client
            .clipboard(&args)
            .await
            .expect_err(&format!("expected error for desktop_clipboard {args}"));
        assert!(
            err.to_string().contains(expected),
            "unexpected error for {args}: {err} (expected '{expected}')"
        );
    }

    // Empty string text is valid (clears clipboard) and should reach the driver instead of failing param validation
    let err = client
        .clipboard(&json!({"action": "write", "text": ""}))
        .await
        .expect_err("dead driver should return transport error");
    assert!(
        !err.to_string().contains("must be a"),
        "empty string text should pass param validation, got: {err}"
    );
}

#[tokio::test]
async fn desktop_advanced_rejects_invalid_params_fail_fast() {
    let client = dead_client();

    for (args, expected) in [
        (json!({"op": 123}), "'op' must be a string"),
        (json!({"op": "   "}), "'op' must be a non-empty string"),
        (
            json!({"op": "health_report", "params": "bad"}),
            "'params' must be an object",
        ),
        (
            json!({"op": "health_report", "params": []}),
            "'params' must be an object",
        ),
        (
            json!({"op": "health_report", "confirm_destructive": "true"}),
            "'confirm_destructive' must be a boolean",
        ),
        (
            json!({"op": "health_report", "params": {"confirm_destructive": "true"}}),
            "'confirm_destructive' must be a boolean",
        ),
        (
            json!({"op": "run_script", "params": {}}),
            "requires a non-empty 'script', 'code', or 'command'",
        ),
        (
            json!({"op": "run_script", "params": {"script": 123}}),
            "'script' must be a string",
        ),
        (
            json!({"op": "run_script", "params": {"code": []}}),
            "'code' must be a string",
        ),
        (
            json!({"op": "run_script", "params": {"command": true}}),
            "'command' must be a string",
        ),
        (
            json!({"op": " run_script ", "params": null}),
            "requires a non-empty 'script', 'code', or 'command'",
        ),
        (
            json!({"op": " RUN_SCRIPT ", "params": {}}),
            "requires a non-empty 'script', 'code', or 'command'",
        ),
    ] {
        let err = client
            .advanced(&args)
            .await
            .expect_err(&format!("expected error for desktop_advanced {args}"));
        assert!(
            err.to_string().contains(expected),
            "unexpected error for {args}: {err} (expected '{expected}')"
        );
    }

    // Null top-level confirm_destructive must NOT shadow params.confirm_destructive = true
    // (invalid params.confirm_destructive must still be caught even when top-level is null)
    let err = client
        .advanced(&json!({
            "op": "run_script",
            "confirm_destructive": null,
            "params": {"script": "echo hi", "confirm_destructive": "yes"}
        }))
        .await
        .expect_err(
            "null top-level confirm_destructive must still validate params.confirm_destructive",
        );
    assert!(
        err.to_string()
            .contains("'confirm_destructive' must be a boolean"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn desktop_act_rejects_invalid_params_fail_fast() {
    let client = dead_client();

    for (args, expected) in [
        (
            json!({"action": "wait_ms", "confirm_destructive": "true"}),
            "'confirm_destructive' must be a boolean",
        ),
        (
            json!({"action": 123, "steps": [{"action": "wait_ms", "ms": 1}]}),
            "'action' must be a string",
        ),
        (json!({"action": 123}), "'action' must be a string"),
        (
            json!({"action": "wait_ms", "ms": -1}),
            "'ms' must be a non-negative integer",
        ),
        (
            json!({"action": "wait_ms", "ms": "500"}),
            "'ms' must be a non-negative integer",
        ),
        (
            json!({"steps": [{"action": "wait_ms", "ms": -5}]}),
            "'ms' must be a non-negative integer",
        ),
        (
            json!({"steps": [{"action": "kill_app", "app": "foo", "confirm_destructive": "true"}]}),
            "'confirm_destructive' must be a boolean",
        ),
        (
            json!({"steps": [{"action": "wait", "ms": -5}]}),
            "'ms' must be a non-negative integer",
        ),
        (
            json!({"action": "resume", "steps": "bad"}),
            "'steps' must be an array",
        ),
        (
            json!({"action": "wait_ms", "ms": -1, "expected_title": "Foo"}),
            "'ms' must be a non-negative integer",
        ),
        (
            json!({"action": "WAIT_MS", "ms": -1}),
            "'ms' must be a non-negative integer",
        ),
    ] {
        let err = client
            .act(&args)
            .await
            .expect_err(&format!("expected error for desktop_act {args}"));
        assert!(
            err.to_string().contains(expected),
            "unexpected error for {args}: {err} (expected '{expected}')"
        );
    }
}

#[tokio::test]
async fn desktop_observe_rejects_invalid_params_fail_fast() {
    let client = dead_client();

    for (args, expected) in [
        (json!({"mode": "   "}), "unknown desktop_observe mode"),
        (
            json!({"mode": "apps", "filter": 123}),
            "'filter' must be a string",
        ),
        (
            json!({"mode": "apps", "limit": -1}),
            "'limit' must be a non-negative integer",
        ),
        (
            json!({"mode": "apps", "limit": "10"}),
            "'limit' must be a non-negative integer",
        ),
        (
            json!({"mode": "windows", "app": 123}),
            "'app' must be a string",
        ),
        (
            json!({"mode": "windows", "pid": "abc"}),
            "'pid' must be a non-negative integer",
        ),
        (
            json!({"mode": "windows", "on_screen_only": "true"}),
            "'on_screen_only' must be a boolean",
        ),
        (
            json!({"mode": "windows", "limit": -5}),
            "'limit' must be a non-negative integer",
        ),
        (
            json!({"mode": "window", "pid": 1, "include_screenshot": "yes"}),
            "'include_screenshot' must be a boolean",
        ),
        (
            json!({"mode": "window", "pid": 1, "max_elements": -1}),
            "'max_elements' must be a non-negative integer",
        ),
        (
            json!({"mode": "hybrid", "max_depth": "deep"}),
            "'max_depth' must be a non-negative integer",
        ),
        (
            json!({"mode": "desktop", "screenshot_out_file": 42}),
            "'screenshot_out_file' must be a string",
        ),
        (
            json!({"mode": "zoom", "pid": -1}),
            "'pid' must be a non-negative integer",
        ),
        (
            json!({"mode": " windows ", "limit": -1}),
            "'limit' must be a non-negative integer",
        ),
        (
            json!({"mode": "WINDOWS", "limit": -1}),
            "'limit' must be a non-negative integer",
        ),
        (
            json!({"mode": "window", "pid": 1, "timeout_ms": "1000"}),
            "'timeout_ms' must be a finite number",
        ),
        (
            json!({"mode": "hybrid", "timeout_ms": true}),
            "'timeout_ms' must be a finite number",
        ),
        (
            json!({"mode": "window", "pid": 1, "max_image_dimension": "1024"}),
            "'max_image_dimension' must be a non-negative integer",
        ),
        (
            json!({"mode": "hybrid", "max_dim": -10}),
            "'max_dim' must be a non-negative integer",
        ),
        (
            json!({"mode": "desktop", "max_width": true}),
            "'max_width' must be a non-negative integer",
        ),
        (
            json!({"mode": "window", "window_id": "   "}),
            "'window_id' must be a non-empty string or non-negative integer",
        ),
        (
            json!({"mode": "hybrid", "window_id": -1}),
            "'window_id' must be a non-empty string or non-negative integer",
        ),
        (
            json!({"mode": "zoom", "window_id": true}),
            "'window_id' must be a non-empty string or non-negative integer",
        ),
        (
            json!({"mode": "zoom", "x1": "10"}),
            "'x1' must be a finite number",
        ),
        (
            json!({"mode": "zoom", "y2": false}),
            "'y2' must be a finite number",
        ),
    ] {
        let err = client
            .observe(&args)
            .await
            .expect_err(&format!("expected error for desktop_observe {args}"));
        assert!(
            err.to_string().contains(expected),
            "unexpected error for {args}: {err} (expected '{expected}')"
        );
    }

    // limit: u64::MAX must clamp cleanly without overflow and reach driver transport
    let err = client
        .observe(&json!({"mode": "apps", "limit": u64::MAX}))
        .await
        .expect_err("dead driver should return transport error");
    assert!(
        !err.to_string().contains("must be a"),
        "u64::MAX limit should pass validation, got: {err}"
    );
}

#[tokio::test]
async fn desktop_act_browser_window_guard_blocks_chrome_and_allows_escape_hatch() {
    let client = dead_client();

    // Must block browser window titles, browser app launches, and steps targeting browsers
    for blocked_args in [
        json!({"action": "click", "window_title": "GitHub - Google Chrome", "x": 100, "y": 200}),
        json!({"action": "type_text", "expected_title": "Inbox - Mozilla Firefox", "text": "hi"}),
        json!({"action": "click", "window_title": "Docs - Microsoft Edge", "x": 50, "y": 50}),
        json!({"action": "launch_app", "name": "chrome.exe"}),
        json!({"action": "click", "app": "Google Chrome", "x": 10, "y": 10}),
        json!({"action": "click", "window_title": "Dashboard - Arc", "x": 10, "y": 10}),
        json!({"steps": [{"action": "click", "window_title": "Settings - Brave", "x": 1, "y": 1}]}),
    ] {
        let res = client
            .act(&blocked_args)
            .await
            .expect("browser guard should return structured blocked payload");
        assert_eq!(
            res["blocked"],
            json!(true),
            "expected block for {blocked_args}: {res}"
        );
        assert_eq!(
            res["browser_guard"],
            json!(true),
            "expected browser_guard for {blocked_args}: {res}"
        );
        assert!(
            res["hint"]
                .as_str()
                .unwrap_or_default()
                .contains("browser_"),
            "expected browser_* redirect hint for {blocked_args}: {res}"
        );
    }

    // Must NOT false-positive on ordinary native apps with words like "Edge" or "Arc" in titles
    for allowed_args in [
        json!({"action": "click", "window_title": "Edge Case Notes - Notepad", "x": 10, "y": 10}),
        json!({"action": "click", "window_title": "Arc Reactor Design - Blender", "x": 10, "y": 10}),
        json!({"action": "click", "window_title": "Inbox - Archive", "x": 10, "y": 10}),
        json!({"action": "click", "window_title": "Diagram - Architecture", "x": 10, "y": 10}),
        json!({"action": "click", "window_title": "Docs - Arcade", "x": 10, "y": 10}),
        // Escape hatch allows browser interaction when explicitly opted in
        json!({"action": "click", "window_title": "Open File - Google Chrome", "x": 10, "y": 10, "allow_browser_desktop": true}),
    ] {
        let err = client.act(&allowed_args).await.expect_err(&format!(
            "expected non-blocked request to reach dead driver for {allowed_args}"
        ));
        assert!(
            !err.to_string().contains("browser_guard"),
            "unexpected browser_guard block for {allowed_args}: {err}"
        );
    }

    // Per-step allow_browser_desktop must be stripped by normalize_step before forwarding to cua-driver
    let normalized = crate::desktop::steps::normalize_step(&json!({
        "action": "click",
        "window_title": "Open File - Google Chrome",
        "allow_browser_desktop": true,
        "x": 10,
        "y": 10
    }));
    assert!(
        normalized.get("allow_browser_desktop").is_none(),
        "normalize_step must strip allow_browser_desktop: {normalized}"
    );
}
