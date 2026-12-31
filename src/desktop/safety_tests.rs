use super::CuaClient;
use axum::{http::HeaderMap, routing::post, Json, Router};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockDriverState {
    calls: Vec<(String, Value)>,
    window_x: i64,
    window_y: i64,
    cursor_x: f64,
    cursor_y: f64,
    inject_interrupt_on_click: bool,
}

async fn start_mock_cua_driver(state: Arc<Mutex<MockDriverState>>) -> String {
    let app = Router::new().route(
        "/mcp",
        post(move |Json(body): Json<Value>| {
            let state = Arc::clone(&state);
            async move {
                let id = body.get("id").cloned().unwrap_or(json!(1));
                let method = body.get("method").and_then(Value::as_str).unwrap_or("");
                let mut headers = HeaderMap::new();
                if method == "initialize" {
                    if let Ok(v) = "mock-sid-1".parse() {
                        headers.insert("mcp-session-id", v);
                    }
                    return (
                        headers,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {"protocolVersion": "2025-03-26"}
                        })),
                    );
                }
                if method == "notifications/initialized" {
                    return (headers, Json(json!({"jsonrpc": "2.0", "result": {}})));
                }
                let name = body
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let args = body
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
                st.calls.push((name.clone(), args.clone()));

                let result = match name.as_str() {
                    "list_windows" => {
                        let wins = json!({
                            "windows": [{
                                "pid": 4242,
                                "window_id": 9001,
                                "app": "Editor",
                                "title": "Main Document",
                                "active": true,
                                "bounds": {"x": st.window_x, "y": st.window_y, "width": 800, "height": 600}
                            }]
                        });
                        json!({
                            "content": [{"type": "text", "text": wins.to_string()}],
                            "isError": false
                        })
                    }
                    "get_window_state" => {
                        let line = format!(
                            "window_id=9001 pid=4242 \"Main Document\" 800x600+{}+{}",
                            st.window_x, st.window_y
                        );
                        json!({
                            "content": [{"type": "text", "text": line}],
                            "isError": false
                        })
                    }
                    "get_cursor_position" => json!({
                        "content": [{"type": "text", "text": json!({"x": st.cursor_x, "y": st.cursor_y}).to_string()}],
                        "isError": false
                    }),
                    "click" if st.inject_interrupt_on_click => json!({
                        "content": [{"type": "text", "text": "input interrupted: focus moved away by user"}],
                        "isError": true
                    }),
                    _ => json!({
                        "content": [{"type": "text", "text": format!("{{\"ok\": true, \"tool\": \"{name}\"}}")}],
                        "isError": false
                    }),
                };
                (
                    headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result
                    })),
                )
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/mcp")
}

#[tokio::test]
async fn observe_emits_frame_id_and_act_enforces_stale_frame_fence_end_to_end() {
    let state = Arc::new(Mutex::new(MockDriverState {
        window_x: 10,
        window_y: 20,
        ..Default::default()
    }));
    let url = start_mock_cua_driver(Arc::clone(&state)).await;
    let client = CuaClient::with_url(url);

    let obs = client
        .observe(&json!({"mode": "hybrid", "pid": 4242, "window_id": 9001}))
        .await
        .expect("observe");
    let frame_id = obs["frame_id"]
        .as_str()
        .expect("frame_id emitted")
        .to_string();
    assert!(frame_id.starts_with("frm_"));
    assert!(obs["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains(&format!("[frame_id: {frame_id}]")));

    // Unchanged window -> click proceeds and expected_frame_id is stripped before driver call
    let ok_res = client
        .act(&json!({
            "action": "click",
            "pid": 4242,
            "window_id": 9001,
            "x": 50,
            "y": 60,
            "expected_frame_id": frame_id
        }))
        .await
        .expect("act ok");
    assert_ne!(ok_res.get("stale_frame"), Some(&json!(true)));
    {
        let st = state.lock().expect("lock");
        let click_call = st
            .calls
            .iter()
            .find(|(n, _)| n == "click")
            .expect("click forwarded");
        assert!(
            click_call.1.get("expected_frame_id").is_none(),
            "expected_frame_id must be stripped before forwarding to driver"
        );
    }

    // Move window -> click MUST be rejected with stale_frame: true and NOT forwarded
    {
        let mut st = state.lock().expect("lock");
        st.window_x = 240;
        st.window_y = 90;
        st.calls.clear();
    }
    let stale_res = client
        .act(&json!({
            "action": "click",
            "pid": 4242,
            "window_id": 9001,
            "x": 50,
            "y": 60,
            "expected_frame_id": frame_id
        }))
        .await
        .expect("stale response");
    assert_eq!(stale_res["ok"], json!(false));
    assert_eq!(stale_res["stale_frame"], json!(true));
    assert_eq!(stale_res["expected_geometry"], json!("800x600+10+20"));
    assert_eq!(stale_res["current_geometry"], json!("800x600+240+90"));
    {
        let st = state.lock().expect("lock");
        assert!(
            !st.calls.iter().any(|(n, _)| n == "click"),
            "stale click must never reach driver"
        );
    }
}

#[tokio::test]
async fn physical_mouse_takeover_releases_held_button_pauses_and_resumes() {
    let state = Arc::new(Mutex::new(MockDriverState {
        cursor_x: 100.0,
        cursor_y: 100.0,
        ..Default::default()
    }));
    let url = start_mock_cua_driver(Arc::clone(&state)).await;
    let client = CuaClient::with_url(url);

    // Agent holds mouse down at (100, 100)
    let _ = client
        .act(&json!({
            "action": "mouse_down",
            "x": 100,
            "y": 100,
            "delivery_mode": "foreground"
        }))
        .await
        .expect("mouse_down");

    // User physically moves mouse to (260, 100) (>12px deadband)
    {
        let mut st = state.lock().expect("lock");
        st.cursor_x = 260.0;
        st.cursor_y = 100.0;
        st.calls.clear();
    }

    let paused = client
        .act(&json!({
            "action": "click",
            "x": 120,
            "y": 120,
            "delivery_mode": "foreground"
        }))
        .await
        .expect("paused");
    assert_eq!(paused["ok"], json!(false));
    assert_eq!(paused["paused_by_user"], json!(true));
    assert_eq!(paused["kill_switch"], json!(false));
    assert!(paused["modifiers_released"]
        .as_array()
        .expect("released")
        .iter()
        .any(|v| v == "mouse_button"));
    {
        let st = state.lock().expect("lock");
        assert!(
            st.calls.iter().any(|(n, _)| n == "mouse_button_up"),
            "held mouse button must be released on takeover"
        );
        assert!(
            !st.calls.iter().any(|(n, _)| n == "click"),
            "click must be blocked on takeover"
        );
    }

    // Subsequent action remains paused until explicit resume
    let still_paused = client
        .act(&json!({"action": "type_text", "text": "hello"}))
        .await
        .expect("still paused");
    assert_eq!(still_paused["paused_by_user"], json!(true));

    // Resume via desktop_act(action="resume")
    let resumed = client
        .act(&json!({"action": "resume"}))
        .await
        .expect("resume");
    assert_eq!(resumed["ok"], json!(true));
    assert_eq!(resumed["resumed"], json!(true));
    assert_eq!(resumed["was_paused"], json!(true));
}

#[tokio::test]
async fn double_escape_kill_switch_and_driver_interrupt_both_latch_paused_by_user() {
    let state = Arc::new(Mutex::new(MockDriverState {
        inject_interrupt_on_click: true,
        ..Default::default()
    }));
    let url = start_mock_cua_driver(Arc::clone(&state)).await;
    let client = CuaClient::with_url(url);

    // Double-tap Escape via desktop_advanced
    let first = client
        .advanced(&json!({"op": "trigger_takeover_stop", "params": {"key": "Escape"}}))
        .await
        .expect("first esc");
    assert_eq!(first["paused_by_user"], json!(true));
    assert_eq!(first["kill_switch"], json!(false));

    let second = client
        .advanced(&json!({"op": "trigger_takeover_stop", "params": {"key": "Escape"}}))
        .await
        .expect("second esc");
    assert_eq!(second["paused_by_user"], json!(true));
    assert_eq!(second["kill_switch"], json!(true));

    let status = client
        .advanced(&json!({"op": "takeover_status"}))
        .await
        .expect("status");
    assert_eq!(status["paused_by_user"], json!(true));
    assert_eq!(status["kill_switch"], json!(true));

    let _ = client
        .advanced(&json!({"op": "resume_takeover"}))
        .await
        .expect("resume");

    // Driver-reported input interruption also latches paused_by_user
    let interrupted = client
        .act(&json!({"action": "click", "x": 10, "y": 10}))
        .await
        .expect("interrupted");
    assert_eq!(interrupted["ok"], json!(false));
    assert_eq!(interrupted["paused_by_user"], json!(true));
}

#[tokio::test]
async fn malformed_or_empty_expected_frame_id_fails_closed() {
    let state = Arc::new(Mutex::new(MockDriverState {
        window_x: 10,
        window_y: 20,
        ..Default::default()
    }));
    let url = start_mock_cua_driver(Arc::clone(&state)).await;
    let client = CuaClient::with_url(url);

    for bad in [
        json!(""),
        json!("   "),
        json!(12345),
        json!("frm_not_hex_zz"),
    ] {
        let res = client
            .act(&json!({
                "action": "click",
                "x": 15,
                "y": 25,
                "expected_frame_id": bad
            }))
            .await
            .expect("malformed expected_frame_id returns structured stale_frame");
        assert_eq!(res["ok"], json!(false));
        assert_eq!(res["stale_frame"], json!(true));
    }

    // No click must have been dispatched to the driver
    let clicks = state
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .calls
        .iter()
        .filter(|(n, _)| n == "click")
        .count();
    assert_eq!(clicks, 0);

    // Explicit null skips the fence cleanly
    let ok = client
        .act(&json!({
            "action": "click",
            "x": 15,
            "y": 25,
            "expected_frame_id": null
        }))
        .await
        .expect("null expected_frame_id allowed");
    assert!(ok.get("stale_frame").is_none());
}

#[tokio::test]
async fn mixed_steps_enforces_frame_fence_strips_wrapper_fields_and_handles_interrupts() {
    let state = Arc::new(Mutex::new(MockDriverState {
        window_x: 10,
        window_y: 20,
        ..Default::default()
    }));
    let url = start_mock_cua_driver(Arc::clone(&state)).await;
    let client = CuaClient::with_url(url);

    let obs = client
        .observe(&json!({"mode": "window", "pid": 4242}))
        .await
        .expect("observe");
    let frame_id = obs["frame_id"].as_str().expect("frame_id").to_string();

    // Mixed wait_ms + click with matching expected_frame_id succeeds and strips expected_frame_id
    let ok_steps = client
        .act(&json!({
            "pid": 4242,
            "expected_frame_id": frame_id,
            "steps": [
                {"action": "wait_ms", "ms": 1},
                {"action": "click", "x": 50, "y": 60, "expected_frame_id": frame_id}
            ]
        }))
        .await
        .expect("mixed steps succeed");
    assert!(ok_steps.get("stale_frame").is_none());
    {
        let st = state.lock().unwrap_or_else(|p| p.into_inner());
        let batch_args = st
            .calls
            .iter()
            .find(|(n, _)| n == "run_steps")
            .map(|(_, a)| a)
            .expect("run_steps called");
        let serialized = batch_args.to_string();
        assert!(
            !serialized.contains("expected_frame_id"),
            "wrapper field leaked into driver args: {serialized}"
        );
    }

    // Window moves -> stale_frame blocks the second chunk after wait_ms
    state.lock().unwrap_or_else(|p| p.into_inner()).window_x = 900;
    let stale_steps = client
        .act(&json!({
            "pid": 4242,
            "steps": [
                {"action": "wait_ms", "ms": 1},
                {"action": "click", "x": 50, "y": 60, "expected_frame_id": frame_id}
            ]
        }))
        .await
        .expect("stale step blocked");
    assert_eq!(stale_steps["ok"], json!(false));
    assert_eq!(stale_steps["stale_frame"], json!(true));
}

#[tokio::test]
async fn paused_by_user_blocks_clipboard_write_and_mutating_advanced_ops_until_resumed() {
    let state = Arc::new(Mutex::new(MockDriverState::default()));
    let url = start_mock_cua_driver(Arc::clone(&state)).await;
    let client = CuaClient::with_url(url);

    // Pause via takeover stop
    let paused = client
        .advanced(&json!({"op": "trigger_takeover_stop", "params": {"key": "Escape"}}))
        .await
        .expect("pause");
    assert_eq!(paused["paused_by_user"], json!(true));

    // clipboard write and mutating advanced op are blocked
    let clip_write = client
        .clipboard(&json!({"action": "write", "text": "blocked"}))
        .await
        .expect("clipboard write blocked");
    assert_eq!(clip_write["ok"], json!(false));
    assert_eq!(clip_write["paused_by_user"], json!(true));

    let adv_mut = client
        .advanced(&json!({"op": "run_script", "params": {"script": "echo hi"}}))
        .await
        .expect("advanced run_script blocked");
    assert_eq!(adv_mut["ok"], json!(false));
    assert_eq!(adv_mut["paused_by_user"], json!(true));

    // Read-only clipboard read and takeover_status remain accessible
    let clip_read = client
        .clipboard(&json!({"action": "read"}))
        .await
        .expect("clipboard read allowed");
    assert!(clip_read.get("paused_by_user").is_none());

    let status = client
        .advanced(&json!({"op": "takeover_status"}))
        .await
        .expect("takeover_status allowed");
    assert_eq!(status["paused_by_user"], json!(true));

    // Resume unblocks both
    let resumed = client
        .act(&json!({"action": "resume", "steps": []}))
        .await
        .expect("resume");
    assert_eq!(resumed["resumed"], json!(true));

    let clip_after = client
        .clipboard(&json!({"action": "write", "text": "allowed"}))
        .await
        .expect("clipboard write unblocked");
    assert!(clip_after.get("paused_by_user").is_none());
}

#[test]
fn plain_text_windows_fallback_matches_wid_plus_pid_and_prefers_active_for_pid() {
    let payload = json!({
        "content": [{
            "type": "text",
            "text": "Found 3 windows:\nwindow_id=101 pid=4242 title=\"Background\" (0, 0, 800, 600)\nwindow_id=102 pid=4242 title=\"Focused Editor\" [active] (10, 20, 900, 700)\nwindow_id=101 pid=9999 title=\"Other Proc\" (0, 0, 500, 500)"
        }]
    });

    // Both window_id + pid given: must match BOTH (rejects wid=101 with wrong pid=7777).
    let mismatch = super::frame_fence::extract_frame_signature(
        "windows",
        &json!({"window_id": 101, "pid": 7777}),
        &payload,
    );
    assert!(
        mismatch.is_none(),
        "expected None when wid matches but pid does not"
    );

    let exact = super::frame_fence::extract_frame_signature(
        "windows",
        &json!({"window_id": 101, "pid": 9999}),
        &payload,
    )
    .expect("exact wid+pid match");
    assert_eq!(exact.window_id, Some(101));
    assert_eq!(exact.pid, Some(9999));

    // pid-only lookup: prefers the active/frontmost/focused line for that pid.
    let pid_only =
        super::frame_fence::extract_frame_signature("windows", &json!({"pid": 4242}), &payload)
            .expect("pid-only match");
    assert_eq!(pid_only.window_id, Some(102));
    assert_eq!(pid_only.pid, Some(4242));
}

#[test]
fn read_cua_env_token_from_file_bounded_and_rejects_oversize_symlink_dir_and_fifo() {
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "mini_mcp_cua_env_178_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();

    let valid = dir.0.join("cua.env");
    std::fs::write(&valid, "CUA_DRIVER_RS_MCP_HTTP_TOKEN=tok-slice-178\n").unwrap();
    assert_eq!(
        super::read_cua_env_token_from_file(&valid).as_deref(),
        Some("tok-slice-178")
    );

    let oversize = dir.0.join("oversize.env");
    let mut big = String::from("CUA_DRIVER_RS_MCP_HTTP_TOKEN=tok-big\n#");
    big.push_str(&"x".repeat((super::MAX_CUA_ENV_BYTES as usize) + 64));
    std::fs::write(&oversize, big).unwrap();
    assert_eq!(
        super::read_cua_env_token_from_file(&oversize),
        None,
        "oversize cua.env exceeding MAX_CUA_ENV_BYTES must fail closed"
    );

    let sub = dir.0.join("subdir");
    std::fs::create_dir_all(&sub).unwrap();
    assert_eq!(super::read_cua_env_token_from_file(&sub), None);

    #[cfg(unix)]
    {
        let link = dir.0.join("cua_link.env");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert_eq!(
            super::read_cua_env_token_from_file(&link),
            None,
            "symlink cua.env must fail closed"
        );

        let fifo = dir.0.join("cua.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success(), "mkfifo must succeed");
        let fifo_clone = fifo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = super::read_cua_env_token_from_file(&fifo_clone);
            let _ = tx.send(res);
        });
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("read_cua_env_token_from_file must not block on a Unix FIFO");
        assert_eq!(res, None, "Unix FIFO cua.env must fail closed");
    }
}
