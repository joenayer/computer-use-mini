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
