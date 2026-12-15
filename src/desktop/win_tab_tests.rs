use super::*;

#[test]
fn normalize_step_promotes_aliases_and_flattens_nested_args() {
    let s1 = normalize_step(&json!({
        "op": "type",
        "args": {"text": "hello", "element_token": "tok-1"},
        "delivery_mode": "background"
    }));
    assert_eq!(s1["action"], json!("type_text"));
    assert_eq!(s1["text"], json!("hello"));
    assert_eq!(s1["element_token"], json!("tok-1"));
    assert_eq!(s1["delivery_mode"], json!("background"));
    assert!(s1.get("op").is_none());
    assert!(s1.get("args").is_none());

    let s2 = normalize_step(&json!({
        "type": "wait",
        "params": {"ms": 150}
    }));
    assert_eq!(s2["action"], json!("wait_ms"));
    assert_eq!(s2["ms"], json!(150));
    assert!(s2.get("params").is_none());

    // Explicit top-level keys take precedence over nested args
    let s3 = normalize_step(&json!({
        "action": "launch",
        "app": "notepad",
        "args": {"app": "ignored", "extra": 1}
    }));
    assert_eq!(s3["action"], json!("launch_app"));
    assert_eq!(s3["app"], json!("notepad"));
    assert_eq!(s3["extra"], json!(1));
}

#[test]
fn parse_select_tab_request_validates_target_and_tab_selector() {
    let ok_name = parse_select_tab_request(&json!({
        "pid": 4242,
        "tab": "Reconciliation"
    }))
    .unwrap();
    assert_eq!(ok_name.pid, Some(4242));
    assert_eq!(ok_name.tab_name.as_deref(), Some("Reconciliation"));
    assert_eq!(ok_name.tab_index, None);

    let ok_idx = parse_select_tab_request(&json!({
        "window_title": "Ledger",
        "index": 1
    }))
    .unwrap();
    assert_eq!(ok_idx.window_title.as_deref(), Some("Ledger"));
    assert_eq!(ok_idx.tab_index, Some(1));

    let err_no_tab = parse_select_tab_request(&json!({"pid": 4242})).unwrap_err();
    assert!(err_no_tab.to_string().contains("select_tab requires"));

    let err_no_win = parse_select_tab_request(&json!({"tab": "Reconciliation"})).unwrap_err();
    assert!(err_no_win.to_string().contains("target window"));
}

#[test]
fn win_select_tab_ps_uses_tcm_setcurfocus_without_foreground_steal() {
    assert!(WIN_SELECT_TAB_PS.contains("TCM_SETCURFOCUS"));
    assert!(WIN_SELECT_TAB_PS.contains("0x1330"));
    assert!(WIN_SELECT_TAB_PS.contains("TCM_GETITEMW"));
    assert!(WIN_SELECT_TAB_PS.contains("0x133C"));
    assert!(WIN_SELECT_TAB_PS.contains("GetForegroundWindow"));
    assert!(WIN_SELECT_TAB_PS.contains("focus_stolen"));
    assert!(
        !WIN_SELECT_TAB_PS.contains("SetForegroundWindow"),
        "select_tab must never call SetForegroundWindow"
    );
}

#[test]
fn annotate_windows_result_marks_frontmost_and_multi_instance_pids() {
    let raw = json!({
        "content": [{
            "type": "text",
            "text": json!({
                "windows": [
                    {"pid": 1001, "window_id": 10, "app": "notepad", "title": "Draft 1", "active": false},
                    {"pid": 2002, "window_id": 20, "app": "notepad", "title": "Draft 2", "is_focused": true},
                    {"pid": 3003, "window_id": 30, "app": "calc", "title": "Calculator", "active": false}
                ]
            }).to_string()
        }],
        "isError": false
    });
    let annotated = annotate_windows_result(raw);
    let parsed: Value =
        serde_json::from_str(annotated["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["frontmost_window"]["pid"], json!(2002));
    assert_eq!(parsed["frontmost_window"]["title"], json!("Draft 2"));
    assert_eq!(
        parsed["multi_instance_apps"]["notepad"],
        json!([1001, 2002])
    );
    assert!(parsed["multi_instance_apps"].get("calc").is_none());
    let wins = parsed["windows"].as_array().unwrap();
    assert_eq!(wins[1]["frontmost"], json!(true));
    assert!(wins[0]["multi_instance_hint"]
        .as_str()
        .unwrap()
        .contains("pid=1001"));
    assert!(wins[1]["multi_instance_hint"]
        .as_str()
        .unwrap()
        .contains("pid=2002"));
    assert!(wins[2].get("multi_instance_hint").is_none());
}

#[tokio::test]
async fn unknown_desktop_action_and_advanced_op_list_supported_values() {
    let client = CuaClient::with_url("http://127.0.0.1:9/mcp".to_string());
    let err_act = client
        .act(&json!({"action": "bogus_action"}))
        .await
        .unwrap_err();
    let msg = err_act.to_string();
    assert!(msg.contains("unknown desktop action 'bogus_action'"));
    assert!(msg.contains("select_tab"));
    assert!(msg.contains("wait_ms"));

    let err_op = client
        .advanced(&json!({"op": "bogus_op"}))
        .await
        .unwrap_err();
    let op_msg = err_op.to_string();
    assert!(op_msg.contains("unsupported op 'bogus_op'"));
    assert!(op_msg.contains("run_script"));
    assert!(op_msg.contains("browser_prepare"));
}

#[tokio::test]
async fn steps_normalize_llm_aliases_before_forwarding_to_run_steps() {
    use axum::{
        extract::State,
        http::{HeaderMap, HeaderValue, StatusCode},
        response::IntoResponse,
        routing::post,
        Json, Router,
    };

    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let st = captured.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(log): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-norm"));
                        return (
                            StatusCode::OK,
                            h,
                            Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {}})),
                        )
                            .into_response();
                    }
                    if method == "notifications/initialized" {
                        return StatusCode::ACCEPTED.into_response();
                    }
                    log.lock().await.push(body["params"]["arguments"].clone());
                    (
                        StatusCode::OK,
                        Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {"ok": true}})),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = CuaClient::with_url(format!("http://{addr}/mcp"));
    let res = client
        .act(&json!({
            "steps": [
                {"op": "type", "args": {"text": "42.50"}, "delivery_mode": "background"}
            ]
        }))
        .await
        .unwrap();
    assert_eq!(res["ok"], json!(true));
    let calls = captured.lock().await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["steps"][0]["action"], json!("type_text"));
    assert_eq!(calls[0]["steps"][0]["text"], json!("42.50"));
    assert!(calls[0]["steps"][0].get("op").is_none());
    assert!(calls[0]["steps"][0].get("args").is_none());

    server.abort();
}

#[test]
fn normalize_step_handles_cmd_element_text_value_key_keys_and_hwnd() {
    // cmd + element_id + text -> set_value with element_token + value
    let s1 = normalize_step(&json!({
        "cmd": "set_value",
        "element_id": "tok-amount",
        "text": "125.00",
        "hwnd": 98765
    }));
    assert_eq!(s1["action"], json!("set_value"));
    assert_eq!(s1["element_token"], json!("tok-amount"));
    assert_eq!(s1["value"], json!("125.00"));
    assert_eq!(s1["window_id"], json!(98765));
    assert!(s1.get("cmd").is_none());
    assert!(s1.get("element_id").is_none());
    assert!(s1.get("text").is_none());
    assert!(s1.get("hwnd").is_none());

    // type_text with value -> text, target -> element_token
    let s2 = normalize_step(&json!({
        "op": "type",
        "target": "tok-notes",
        "value": "Reconciled"
    }));
    assert_eq!(s2["action"], json!("type_text"));
    assert_eq!(s2["element_token"], json!("tok-notes"));
    assert_eq!(s2["text"], json!("Reconciled"));
    assert!(s2.get("value").is_none());
    assert!(s2.get("target").is_none());

    // press_key with keys: ["Enter"] -> key: "Enter"
    let s3 = normalize_step(&json!({
        "type": "press",
        "keys": ["Enter"],
        "ref": "tok-btn"
    }));
    assert_eq!(s3["action"], json!("press_key"));
    assert_eq!(s3["key"], json!("Enter"));
    assert_eq!(s3["element_token"], json!("tok-btn"));
    assert!(s3.get("keys").is_none());

    // hotkey with key: "ctrl+s" -> keys: ["ctrl", "s"]
    let s4 = normalize_step(&json!({
        "action": "hotkey",
        "key": "ctrl + s",
        "element": "tok-editor"
    }));
    assert_eq!(s4["action"], json!("hotkey"));
    assert_eq!(s4["keys"], json!(["ctrl", "s"]));
    assert_eq!(s4["element_token"], json!("tok-editor"));
    assert!(s4.get("key").is_none());
}

#[test]
fn steps_validation_reports_precise_index_offending_value_and_supported_actions() {
    let err_bad = normalize_and_validate_steps(
        &json!({}),
        &[
            json!({"action": "click", "element_token": "ok"}),
            json!({"action": "bogus_op"}),
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(err_bad.contains("steps[1]"), "got: {err_bad}");
    assert!(err_bad.contains("bogus_op"), "got: {err_bad}");
    assert!(err_bad.contains("select_tab"), "got: {err_bad}");
    assert!(err_bad.contains("set_value"), "got: {err_bad}");

    let err_missing = normalize_and_validate_steps(&json!({}), &[json!({"x": 10, "y": 20})])
        .unwrap_err()
        .to_string();
    assert!(err_missing.contains("steps[0]"), "got: {err_missing}");
    assert!(
        err_missing.contains("missing 'action'"),
        "got: {err_missing}"
    );
    assert!(err_missing.contains("wait_ms"), "got: {err_missing}");

    let err_non_obj = normalize_and_validate_steps(
        &json!({}),
        &[
            json!({"action": "click"}),
            json!({"action": "click"}),
            json!("oops"),
        ],
    )
    .unwrap_err()
    .to_string();
    assert!(err_non_obj.contains("steps[2]"), "got: {err_non_obj}");
    assert!(err_non_obj.contains("oops"), "got: {err_non_obj}");
}

#[tokio::test]
async fn steps_batch_accepts_action_aliases_and_inherits_top_level_context() {
    use axum::{
        extract::State,
        http::{HeaderMap, HeaderValue, StatusCode},
        response::IntoResponse,
        routing::post,
        Json, Router,
    };

    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let st = captured.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(log): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-batch"));
                        return (
                            StatusCode::OK,
                            h,
                            Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {}})),
                        )
                            .into_response();
                    }
                    if method == "notifications/initialized" {
                        return StatusCode::ACCEPTED.into_response();
                    }
                    log.lock().await.push(body["params"]["arguments"].clone());
                    (
                        StatusCode::OK,
                        Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {"ok": true}})),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = CuaClient::with_url(format!("http://{addr}/mcp"));

    for top_action in [
        None,
        Some(""),
        Some("batch"),
        Some("steps"),
        Some("sequence"),
    ] {
        let mut payload = json!({
            "pid": 4321,
            "hwnd": 99999,
            "window": "Mini Ledger",
            "app": "MiniLedger.exe",
            "steps": [
                {"cmd": "click", "element_id": "btn-add"},
                {"op": "set_value", "ref": "txt-amt", "text": "88.00", "pid": 5555}
            ]
        });
        if let Some(act) = top_action {
            payload["action"] = json!(act);
        }
        let res = client.act(&payload).await.unwrap();
        assert_eq!(res["ok"], json!(true));
    }

    let calls = captured.lock().await;
    assert_eq!(calls.len(), 5);
    for call in calls.iter() {
        assert!(
            call.get("action").is_none(),
            "top-level action must be stripped"
        );
        assert!(
            call.get("hwnd").is_none(),
            "top-level hwnd must be normalized"
        );
        assert!(
            call.get("window").is_none(),
            "top-level window must be stripped"
        );
        assert_eq!(call["window_id"], json!(99999));
        let s0 = &call["steps"][0];
        assert_eq!(s0["action"], json!("click"));
        assert_eq!(s0["element_token"], json!("btn-add"));
        assert_eq!(s0["pid"], json!(4321));
        assert_eq!(s0["window_id"], json!(99999));
        assert_eq!(s0["window_title"], json!("Mini Ledger"));
        assert_eq!(s0["app"], json!("MiniLedger.exe"));

        // Step-level pid override must be preserved
        let s1 = &call["steps"][1];
        assert_eq!(s1["action"], json!("set_value"));
        assert_eq!(s1["element_token"], json!("txt-amt"));
        assert_eq!(s1["value"], json!("88.00"));
        assert_eq!(s1["pid"], json!(5555));
        assert_eq!(s1["window_id"], json!(99999));
    }

    server.abort();
}

#[tokio::test]
async fn cua_client_retries_transient_503_and_succeeds() {
    use axum::{
        extract::State,
        http::{HeaderMap, HeaderValue, StatusCode},
        response::IntoResponse,
        routing::post,
        Json, Router,
    };

    assert_eq!(TRANSIENT_RETRY_DELAYS_MS, &[150, 350]);

    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let st = attempts.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(counter): State<Arc<std::sync::atomic::AtomicUsize>>,
                 Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-retry"));
                        return (
                            StatusCode::OK,
                            h,
                            Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {}})),
                        )
                            .into_response();
                    }
                    if method == "notifications/initialized" {
                        return StatusCode::ACCEPTED.into_response();
                    }
                    let n = counter.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        return (StatusCode::SERVICE_UNAVAILABLE, "modal dialog busy")
                            .into_response();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {"ok": true, "attempt": n + 1}
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = CuaClient::with_url(format!("http://{addr}/mcp"));
    let res = client
        .act(&json!({"action": "click", "x": 5, "y": 5}))
        .await
        .unwrap();
    assert_eq!(res["ok"], json!(true));
    assert_eq!(res["attempt"], json!(3));
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    server.abort();
}

#[test]
fn win_dialog_ps_uses_wm_command_bm_click_postmessage_without_focus_steal() {
    assert!(WIN_DIALOG_ACT_PS.contains("#32770"));
    assert!(WIN_DIALOG_ACT_PS.contains("WM_COMMAND"));
    assert!(WIN_DIALOG_ACT_PS.contains("BM_CLICK"));
    assert!(WIN_DIALOG_ACT_PS.contains("PostMessage"));
    assert!(WIN_DIALOG_ACT_PS.contains("WM_KEYDOWN"));
    assert!(WIN_DIALOG_ACT_PS.contains("VK_RETURN"));
    assert!(WIN_DIALOG_ACT_PS.contains("VK_ESCAPE"));
    assert!(WIN_DIALOG_ACT_PS.contains("GetForegroundWindow"));
    assert!(WIN_DIALOG_ACT_PS.contains("focus_stolen"));
    assert!(
        !WIN_DIALOG_ACT_PS.contains("SetForegroundWindow"),
        "win_dialog helper must never call SetForegroundWindow"
    );
    assert!(
        !WIN_DIALOG_ACT_PS.contains("SetActiveWindow"),
        "win_dialog helper must never call SetActiveWindow"
    );
}

#[test]
fn win_dialog_request_extraction_and_fallback_trigger() {
    assert!(is_explicit_win32_dialog_target(
        &json!({"window_class": "#32770"})
    ));
    assert!(is_explicit_win32_dialog_target(&json!({"dialog": true})));
    assert!(!is_explicit_win32_dialog_target(&json!({"pid": 1234})));

    let click_req = extract_win_dialog_request(
        "click",
        &json!({"pid": 4242, "button": "Yes", "window_class": "#32770"}),
    )
    .unwrap();
    assert_eq!(click_req.pid, Some(4242));
    assert_eq!(click_req.button_name.as_deref(), Some("Yes"));
    assert_eq!(click_req.key, None);

    let key_req =
        extract_win_dialog_request("press_key", &json!({"pid": 4242, "key": "Enter"})).unwrap();
    assert_eq!(key_req.key.as_deref(), Some("return"));

    assert!(should_try_win_dialog_fallback(
        "click",
        &json!({"pid": 4242, "name": "OK"}),
        "UIA request timed out waiting for modal dialog"
    ));
    assert!(should_try_win_dialog_fallback(
        "press_key",
        &json!({"pid": 4242, "key": "Escape"}),
        "timeout on #32770"
    ));
    assert!(!should_try_win_dialog_fallback(
        "type_text",
        &json!({"pid": 4242, "text": "hello"}),
        "timeout"
    ));
}

#[tokio::test]
async fn set_value_unverified_triggers_readback_and_returns_verified_true() {
    use axum::{
        extract::State,
        http::{HeaderMap, HeaderValue, StatusCode},
        response::IntoResponse,
        routing::post,
        Json, Router,
    };

    type ToolCallLog = Arc<Mutex<Vec<(String, Value)>>>;
    let calls: ToolCallLog = Arc::new(Mutex::new(Vec::new()));
    let st = calls.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(log): State<ToolCallLog>, Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-sv"));
                        return (
                            StatusCode::OK,
                            h,
                            Json(json!({"jsonrpc": "2.0", "id": body["id"], "result": {}})),
                        )
                            .into_response();
                    }
                    if method == "notifications/initialized" {
                        return StatusCode::ACCEPTED.into_response();
                    }
                    let tool = body["params"]["name"].as_str().unwrap_or("").to_string();
                    let args = body["params"]["arguments"].clone();
                    log.lock().await.push((tool.clone(), args));
                    if tool == "set_value" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "content": [{"type": "text", "text": "Sent, effect not verified"}],
                                    "isError": false
                                }
                            })),
                        )
                            .into_response();
                    }
                    if tool == "get_window_state" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "content": [{
                                        "type": "text",
                                        "text": "Window: Mini Ledger\n  [tok-amt] Edit \"Amount\" value=\"125.00\""
                                    }],
                                    "isError": false
                                }
                            })),
                        )
                            .into_response();
                    }
                    StatusCode::NOT_FOUND.into_response()
                },
            ),
        )
        .with_state(st);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = CuaClient::with_url(format!("http://{addr}/mcp"));
    let res = client
        .act(&json!({
            "action": "set_value",
            "pid": 4242,
            "element_id": "tok-amt",
            "value": "125.00"
        }))
        .await
        .unwrap();

    assert_eq!(res["verified"], json!(true));
    assert_eq!(res["observed_value"], json!("125.00"));
    let text_json: Value =
        serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text_json["verified"], json!(true));
    assert_eq!(text_json["observed_value"], json!("125.00"));

    let log = calls.lock().await;
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].0, "set_value");
    assert_eq!(log[1].0, "get_window_state");
    assert_eq!(log[1].1["include_screenshot"], json!(false));
    assert_eq!(log[1].1["include_accessibility_tree"], json!(true));

    server.abort();
}

#[test]
fn set_value_helpers_handle_unavailable_and_mismatched_readback() {
    assert!(is_unverified_set_value_response(&json!({
        "content": [{"type": "text", "text": "Sent, effect not verified"}],
        "isError": false
    })));
    assert!(!is_unverified_set_value_response(&json!({
        "content": [{"type": "text", "text": "Sent, effect not verified"}],
        "isError": true
    })));

    let observed_json = extract_observed_element_value(
        &json!({
            "content": [{
                "type": "text",
                "text": json!({"elements": [{"element_token": "e-1", "value": "99.50"}]}).to_string()
            }]
        }),
        Some("e-1"),
        "99.50",
    );
    assert_eq!(observed_json.as_deref(), Some("99.50"));

    let unavail = enrich_set_value_response(
        json!({"content": [{"type": "text", "text": "Sent, effect not verified"}]}),
        "99.50",
        None,
        Some("read-back timed out"),
    );
    assert_eq!(unavail["verified"], json!(false));
    let parsed_unavail: Value =
        serde_json::from_str(unavail["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(parsed_unavail["verification_note"]
        .as_str()
        .unwrap()
        .contains("read-back unavailable"));

    let mismatch = enrich_set_value_response(
        json!({"content": [{"type": "text", "text": "Sent, effect not verified"}]}),
        "99.50",
        Some("0.00".to_string()),
        None,
    );
    assert_eq!(mismatch["verified"], json!(false));
    assert_eq!(mismatch["observed_value"], json!("0.00"));
}

#[test]
fn annotate_windows_result_marks_frontmost_and_multi_instance_hint_in_plain_text() {
    // Key-value plain-text format
    let raw_kv = json!({
        "content": [{
            "type": "text",
            "text": "pid=4100 window_id=101 app=\"MiniLedger.exe\" title=\"Ledger A\" active=false\npid=4200 window_id=102 app=\"MiniLedger.exe\" title=\"Ledger B\" active=true\npid=5000 window_id=103 app=\"calc.exe\" title=\"Calculator\" active=false"
        }],
        "isError": false
    });
    let annotated = annotate_windows_result(raw_kv);
    let text = annotated["content"][0]["text"].as_str().unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(!lines[0].contains("[FRONTMOST]"));
    assert!(
        lines[1].contains("[FRONTMOST]"),
        "active line must have [FRONTMOST]: {}",
        lines[1]
    );
    assert!(!lines[2].contains("[FRONTMOST]"));
    let hint_line = lines.last().unwrap();
    assert!(
        hint_line.starts_with("multi_instance_hint:"),
        "got: {hint_line}"
    );
    assert!(hint_line.contains("MiniLedger.exe"), "got: {hint_line}");
    assert!(
        hint_line.contains("4100") && hint_line.contains("4200"),
        "got: {hint_line}"
    );
    assert!(
        hint_line.contains("pid") && hint_line.contains("window_id"),
        "got: {hint_line}"
    );
    assert!(
        !text.contains("calc.exe' (pids:"),
        "single-instance app must not trigger hint"
    );

    // Pipe/bullet plain-text format assisted by structuredContent
    let raw_pipe = json!({
        "content": [{
            "type": "text",
            "text": "1001 | notepad.exe | Draft 1\n2002 | notepad.exe | Draft 2"
        }],
        "structuredContent": {
            "windows": [
                {"pid": 1001, "app": "notepad.exe", "active": false},
                {"pid": 2002, "app": "notepad.exe", "is_focused": true}
            ]
        },
        "isError": false
    });
    let annotated_pipe = annotate_windows_result(raw_pipe);
    let pipe_text = annotated_pipe["content"][0]["text"].as_str().unwrap();
    let pipe_lines: Vec<&str> = pipe_text.lines().collect();
    assert!(!pipe_lines[0].contains("[FRONTMOST]"));
    assert!(pipe_lines[1].contains("[FRONTMOST]"));
    assert!(pipe_lines[2].starts_with("multi_instance_hint:"));
    assert!(pipe_lines[2].contains("1001") && pipe_lines[2].contains("2002"));
}
