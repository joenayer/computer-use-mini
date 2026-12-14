use super::*;
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};

#[test]
fn parses_cua_env_with_comments_and_blank_lines() {
    let env_text = "\n# CUA driver secret\n\nOTHER_VAR=ignored\nCUA_TOKEN=my-secret-token\n";
    assert_eq!(
        parse_cua_env_token(env_text).as_deref(),
        Some("my-secret-token")
    );

    let auth_env = "# comment\nexport AUTH_TOKEN=\"quoted-token-123\"\n";
    assert_eq!(
        parse_cua_env_token(auth_env).as_deref(),
        Some("quoted-token-123")
    );

    let single_quoted = "CUA_TOKEN='single-quoted'\n";
    assert_eq!(
        parse_cua_env_token(single_quoted).as_deref(),
        Some("single-quoted")
    );

    let cua_driver_key = "CUA_DRIVER_RS_MCP_HTTP_TOKEN=live-cua-token\n";
    assert_eq!(
        parse_cua_env_token(cua_driver_key).as_deref(),
        Some("live-cua-token")
    );

    let missing = "# only comments\n\nUNRELATED=abc\n";
    assert_eq!(parse_cua_env_token(missing), None);
}

#[test]
fn retry_session_only_on_404_or_session_400() {
    assert!(should_retry_session(404, ""));
    assert!(should_retry_session(404, "not found"));
    assert!(should_retry_session(400, "Missing mcp-session-id header"));
    assert!(should_retry_session(400, "Invalid Session ID"));
    assert!(should_retry_session(400, "session expired"));
    assert!(!should_retry_session(400, "invalid parameter 'session'"));
    assert!(!should_retry_session(400, "invalid coordinate x=-1"));
    assert!(!should_retry_session(400, "unknown argument 'foo'"));
    assert!(!should_retry_session(400, ""));
    assert!(!should_retry_session(500, "session expired"));
    assert!(!should_retry_session(200, "ok"));
}

#[test]
fn clamp_timeout_ms_bounds_extremes() {
    assert_eq!(clamp_timeout_ms(&json!(0)), Some(MIN_OBSERVE_TIMEOUT_MS));
    assert_eq!(clamp_timeout_ms(&json!(-50)), Some(MIN_OBSERVE_TIMEOUT_MS));
    assert_eq!(clamp_timeout_ms(&json!(50)), Some(MIN_OBSERVE_TIMEOUT_MS));
    assert_eq!(clamp_timeout_ms(&json!(2500)), Some(2500));
    assert_eq!(
        clamp_timeout_ms(&json!(999_999)),
        Some(MAX_OBSERVE_TIMEOUT_MS)
    );
    assert_eq!(clamp_timeout_ms(&json!(null)), None);
    assert_eq!(clamp_timeout_ms(&json!("fast")), None);
}

#[test]
fn hybrid_fallback_decision_handles_omitted_null_and_disappeared_window() {
    assert!(should_fallback_hybrid_to_desktop(&json!({}), "any error"));
    assert!(should_fallback_hybrid_to_desktop(
        &json!({"pid": null, "window_id": null}),
        "any error"
    ));
    assert!(should_fallback_hybrid_to_desktop(
        &json!({"pid": 1234}),
        "Window not found for pid 1234"
    ));
    assert!(should_fallback_hybrid_to_desktop(
        &json!({"window_id": 42}),
        "target window closed mid-call"
    ));
    assert!(!should_fallback_hybrid_to_desktop(
        &json!({"pid": 1234}),
        "permission denied by compositor"
    ));
}

#[tokio::test]
async fn cua_client_retries_once_on_expired_session_and_not_on_bad_arg() {
    use std::sync::atomic::AtomicUsize;

    #[derive(Clone)]
    struct MockState {
        init_count: Arc<AtomicUsize>,
        call_count: Arc<AtomicUsize>,
    }

    let st = MockState {
        init_count: Arc::new(AtomicUsize::new(0)),
        call_count: Arc::new(AtomicUsize::new(0)),
    };

    let app =
        Router::new()
            .route(
                "/mcp",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        if method == "initialize" {
                            let n = st.init_count.fetch_add(1, Ordering::SeqCst) + 1;
                            let mut h = HeaderMap::new();
                            h.insert(
                                "mcp-session-id",
                                HeaderValue::from_str(&format!("sid-{n}")).unwrap(),
                            );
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
                        let sid = headers
                            .get("mcp-session-id")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let tool = body["params"]["name"].as_str().unwrap_or("");
                        let c = st.call_count.fetch_add(1, Ordering::SeqCst) + 1;
                        if tool == "bad_arg" {
                            return (StatusCode::BAD_REQUEST, "invalid parameter 'session'")
                                .into_response();
                        }
                        // Expire sid-1 on first call to force one re-init + retry
                        if sid == "sid-1" {
                            return (StatusCode::NOT_FOUND, "session not found")
                                .into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {"ok": true, "sid": sid, "call": c}
                            })),
                        )
                            .into_response()
                    },
                ),
            )
            .with_state(st.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = CuaClient::with_url(format!("http://{addr}/mcp"));
    let res = client.call_tool("ping", json!({})).await.unwrap();
    assert_eq!(res["sid"], json!("sid-2"));
    assert_eq!(st.init_count.load(Ordering::SeqCst), 2);
    assert_eq!(st.call_count.load(Ordering::SeqCst), 2);

    // Non-session 400 error must NOT tear down or re-initialize the session
    let err = client.call_tool("bad_arg", json!({})).await.unwrap_err();
    assert!(err.to_string().contains("invalid parameter 'session'"));
    assert_eq!(st.init_count.load(Ordering::SeqCst), 2);

    server.abort();
}

#[tokio::test]
async fn hybrid_observe_falls_back_to_desktop_on_tool_is_error_and_clamps_timeout() {
    let seen_timeout = Arc::new(Mutex::new(None::<u64>));
    let st = seen_timeout.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(seen): State<Arc<Mutex<Option<u64>>>>, Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-1"));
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
                    let tool = body["params"]["name"].as_str().unwrap_or("");
                    if tool == "get_window_state" {
                        *seen.lock().await =
                            body["params"]["arguments"]["timeout_ms"].as_u64();
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "isError": true,
                                    "content": [{"type": "text", "text": "Window not found"}]
                                }
                            })),
                        )
                            .into_response();
                    }
                    if tool == "get_desktop_state" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "fallback": "desktop",
                                    "max_image_dimension": body["params"]["arguments"]["max_image_dimension"]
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
        .observe(&json!({
            "mode": "hybrid",
            "pid": 99999,
            "timeout_ms": 999_999
        }))
        .await
        .unwrap();
    assert_eq!(res["fallback"], json!("desktop"));
    assert_eq!(res["max_image_dimension"], json!(1024));
    assert_eq!(*seen_timeout.lock().await, Some(MAX_OBSERVE_TIMEOUT_MS));

    server.abort();
}

#[test]
fn default_max_image_dimension_behavior() {
    assert_eq!(effective_max_image_dimension(&json!({})), Some(1440));
    assert_eq!(
        effective_max_image_dimension(&json!({"max_image_dimension": 800})),
        Some(800)
    );
    assert_eq!(
        effective_max_image_dimension(&json!({"max_image_dimension": 0})),
        None
    );
}

#[test]
fn filter_apps_result_filters_and_limits() {
    let raw = json!({
        "content": [{
            "type": "text",
            "text": json!({"apps": [
                {"name": "Firefox"},
                {"name": "Chromium"},
                {"name": "Chrome"},
                {"name": "Konsole"}
            ]}).to_string()
        }],
        "isError": false
    });
    let filtered = filter_apps_result(raw, Some("chrom"), 1);
    let parsed: Value =
        serde_json::from_str(filtered["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["total_matched"], json!(2));
    assert_eq!(parsed["returned"], json!(1));
    assert_eq!(parsed["truncated"], json!(true));
    assert_eq!(parsed["apps"][0]["name"], json!("Chromium"));
}

#[test]
fn select_auto_hybrid_window_prefers_active_focused_window() {
    let payload = json!({
        "content": [{
            "type": "text",
            "text": json!({
                "windows": [
                    {
                        "pid": 1001,
                        "window_id": 11,
                        "title": "Background Terminal",
                        "app": "konsole",
                        "active": false,
                        "width": 900,
                        "height": 600
                    },
                    {
                        "pid": 2002,
                        "window_id": 22,
                        "title": "Code - main.rs",
                        "app": "code",
                        "is_focused": true,
                        "bounds": {"x": 0, "y": 0, "width": 1440, "height": 900}
                    },
                    {
                        "pid": 3003,
                        "window_id": 33,
                        "title": "Firefox",
                        "app": "firefox",
                        "width": 1200,
                        "height": 800
                    }
                ]
            }).to_string()
        }],
        "isError": false
    });

    let selected = select_auto_hybrid_window(&payload).expect("should select focused window");
    assert_eq!(selected.pid, Some(2002));
    assert_eq!(selected.window_id, Some(json!(22)));
    assert_eq!(selected.title.as_deref(), Some("Code - main.rs"));
    assert_eq!(selected.app.as_deref(), Some("code"));
    assert!(selected.is_active);
}

#[test]
fn select_auto_hybrid_window_skips_shell_chrome_minimized_and_zero_size() {
    let payload = json!({
        "windows": [
            {
                "pid": 100,
                "window_id": 1,
                "title": "Desktop — Plasma",
                "app": "plasmashell",
                "active": true,
                "width": 2560,
                "height": 1440
            },
            {
                "pid": 101,
                "window_id": 2,
                "title": "Top Panel",
                "app": "waybar",
                "window_type": "dock",
                "focused": true,
                "width": 2560,
                "height": 40
            },
            {
                "pid": 102,
                "window_id": 3,
                "title": "krunner",
                "app": "krunner",
                "is_active": true,
                "width": 600,
                "height": 80
            },
            {
                "pid": 103,
                "window_id": 4,
                "title": "Minimized Editor",
                "app": "kate",
                "active": true,
                "minimized": true,
                "width": 1000,
                "height": 700
            },
            {
                "pid": 104,
                "window_id": 5,
                "title": "Zero Width Helper",
                "app": "helper",
                "active": true,
                "bounds": {"x": 0, "y": 0, "width": 0, "height": 500}
            },
            {
                "pid": 105,
                "window_id": 6,
                "title": "Hidden App",
                "app": "slack",
                "visible": false,
                "width": 1000,
                "height": 700
            },
            {
                "pid": 505,
                "window_id": "0x04000009",
                "title": "Docker Desktop",
                "app": "docker-desktop",
                "bounds": {"x": 100, "y": 100, "width": 1280, "height": 720}
            }
        ]
    });

    let selected = select_auto_hybrid_window(&payload).expect("should pick real app window");
    assert_eq!(selected.pid, Some(505));
    assert_eq!(selected.window_id, Some(json!("0x04000009")));
    assert_eq!(selected.title.as_deref(), Some("Docker Desktop"));
    assert!(!selected.is_active);
}

#[test]
fn select_auto_hybrid_window_falls_back_to_first_visible_app_window() {
    let payload = json!([
        {
            "pid": 700,
            "window_id": 70,
            "title": "Wallpaper",
            "window_type": "desktop",
            "width": 1920,
            "height": 1080
        },
        {
            "pid": 800,
            "window_id": 80,
            "title": "Firefox",
            "app": "firefox",
            "width": 1280,
            "height": 800
        },
        {
            "pid": 900,
            "window_id": 90,
            "title": "Konsole",
            "app": "konsole",
            "width": 800,
            "height": 600
        }
    ]);

    let selected =
        select_auto_hybrid_window(&payload).expect("should fall back to first visible app");
    assert_eq!(selected.pid, Some(800));
    assert_eq!(selected.window_id, Some(json!(80)));
    assert_eq!(selected.title.as_deref(), Some("Firefox"));
    assert!(!selected.is_active);
}

#[test]
fn select_auto_hybrid_window_returns_none_on_empty_or_malformed_payloads() {
    assert_eq!(select_auto_hybrid_window(&json!([])), None);
    assert_eq!(select_auto_hybrid_window(&json!({"windows": []})), None);
    assert_eq!(select_auto_hybrid_window(&json!(null)), None);
    assert_eq!(
        select_auto_hybrid_window(&json!({
            "content": [{"type": "text", "text": "not valid json"}]
        })),
        None
    );
    assert_eq!(
        select_auto_hybrid_window(&json!({
            "isError": true,
            "content": [{"type": "text", "text": "[{\"pid\": 1, \"window_id\": 2, \"width\": 800, \"height\": 600}]"}]
        })),
        None
    );
    assert_eq!(
        select_auto_hybrid_window(&json!({
            "windows": [
                {"title": "No IDs", "width": 800, "height": 600},
                {"pid": 1, "window_id": 2, "app": "plasmashell", "width": 1920, "height": 1080}
            ]
        })),
        None
    );
}

#[tokio::test]
async fn hybrid_observe_auto_resolves_active_window_and_injects_header() {
    type CallLog = Arc<Mutex<Vec<(String, Value)>>>;

    let captured: CallLog = Arc::new(Mutex::new(Vec::new()));
    let st = captured.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(log): State<CallLog>, Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-auto"));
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
                    if tool == "list_windows" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "content": [{
                                        "type": "text",
                                        "text": json!({
                                            "windows": [
                                                {"pid": 10, "window_id": 1, "title": "Desktop — Plasma", "app": "plasmashell", "active": true, "width": 1920, "height": 1080},
                                                {"pid": 4242, "window_id": 99, "title": "Chromium", "app": "chromium", "focused": true, "width": 1280, "height": 800}
                                            ]
                                        }).to_string()
                                    }]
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
                                    "content": [
                                        {"type": "text", "text": "button[1] Submit"},
                                        {"type": "image", "data": "ZmFrZQ==", "mimeType": "image/png"}
                                    ]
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
    let res = client.observe(&json!({"mode": "hybrid"})).await.unwrap();

    let calls = captured.lock().await;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "list_windows");
    assert_eq!(calls[0].1["on_screen_only"], json!(true));
    assert_eq!(calls[1].0, "get_window_state");
    assert_eq!(calls[1].1["pid"], json!(4242));
    assert_eq!(calls[1].1["window_id"], json!(99));
    assert_eq!(calls[1].1["max_image_dimension"], json!(1024));
    assert_eq!(calls[1].1["include_accessibility_tree"], json!(true));
    assert_eq!(calls[1].1["include_screenshot"], json!(true));

    let text = res["content"][0]["text"].as_str().unwrap();
    assert!(text.starts_with("[hybrid auto-target]"));
    assert!(text.contains("title=\"Chromium\""));
    assert!(text.contains("pid=4242"));
    assert!(text.contains("window_id=99"));
    assert!(text.contains("selection=active"));
    assert!(text.contains("button[1] Submit"));

    server.abort();
}

#[tokio::test]
async fn hybrid_observe_auto_resolve_falls_back_to_desktop_with_note_when_no_window() {
    type CallLog = Arc<Mutex<Vec<(String, Value)>>>;

    let captured: CallLog = Arc::new(Mutex::new(Vec::new()));
    let st = captured.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(log): State<CallLog>, Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-desk"));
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
                    if tool == "list_windows" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "content": [{"type": "text", "text": "{\"windows\": []}"}]
                                }
                            })),
                        )
                            .into_response();
                    }
                    if tool == "get_desktop_state" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {
                                    "content": [
                                        {"type": "image", "data": "ZGVza3RvcA==", "mimeType": "image/png"}
                                    ]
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
    let res = client.observe(&json!({"mode": "hybrid"})).await.unwrap();

    let calls = captured.lock().await;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "list_windows");
    assert_eq!(calls[1].0, "get_desktop_state");
    assert_eq!(calls[1].1["max_image_dimension"], json!(1024));

    assert_eq!(res["content"][0]["type"], json!("text"));
    let note = res["content"][0]["text"].as_str().unwrap();
    assert!(note.contains("[hybrid auto-target] Fell back to full desktop screenshot"));
    assert!(note.contains("no suitable visible application window found"));
    assert_eq!(res["content"][1]["type"], json!("image"));

    server.abort();
}

#[test]
fn detects_phantom_tiny_popup_only_responses() {
    let phantom = json!({
        "content": [{
            "type": "text",
            "text": "popup (window_id 29360256, bounds x=0 y=0 56x56) is open: call get_window_state(pid=2272242, window_id=29360256). popup (window_id 29360255, bounds x=0 y=0 3x3) is open: call get_window_state(pid=2272242, window_id=29360255)."
        }]
    });
    assert!(is_phantom_popup_only_response(&phantom));

    let real_dialog = json!({
        "content": [{
            "type": "text",
            "text": "popup (window_id 29361408, bounds x=1375 y=449 658x350) is open: call get_window_state(pid=2272434, window_id=29361408)."
        }]
    });
    assert!(!is_phantom_popup_only_response(&real_dialog));

    let with_image = json!({
        "content": [
            {"type": "text", "text": "popup (window_id 1, bounds x=0 y=0 3x3) is open"},
            {"type": "image", "data": "abc", "mimeType": "image/png"}
        ]
    });
    assert!(!is_phantom_popup_only_response(&with_image));
}

#[test]
fn clamp_step_wait_ms_enforces_single_and_cumulative_cap() {
    assert_eq!(clamp_step_wait_ms(&json!({"action": "wait_ms"}), 0), 250);
    assert_eq!(
        clamp_step_wait_ms(&json!({"action": "wait_ms", "ms": 99_999}), 0),
        MAX_SINGLE_WAIT_MS
    );
    assert_eq!(
        clamp_step_wait_ms(&json!({"action": "wait_ms", "ms": 10_000}), 25_000),
        MAX_TOTAL_STEPS_WAIT_MS - 25_000
    );
    assert_eq!(
        clamp_step_wait_ms(
            &json!({"action": "wait_ms", "ms": 500}),
            MAX_TOTAL_STEPS_WAIT_MS
        ),
        0
    );
    assert_eq!(
        clamp_step_wait_ms(
            &json!({"action": "wait_ms", "ms": 500}),
            MAX_TOTAL_STEPS_WAIT_MS + 5_000
        ),
        0
    );
    assert!(is_mcp_tool_error(&json!({"isError": true})));
    assert!(!is_mcp_tool_error(&json!({"isError": false})));
    assert!(!is_mcp_tool_error(&json!({"ok": true})));
}

#[tokio::test]
async fn desktop_act_steps_short_circuits_on_error_and_preserves_trailing_wait() {
    type CallLog = Arc<Mutex<Vec<(String, Value)>>>;

    let captured: CallLog = Arc::new(Mutex::new(Vec::new()));
    let st = captured.clone();

    let app = Router::new()
        .route(
            "/mcp",
            post(
                |State(log): State<CallLog>, Json(body): Json<Value>| async move {
                    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    if method == "initialize" {
                        let mut h = HeaderMap::new();
                        h.insert("mcp-session-id", HeaderValue::from_static("sid-act"));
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
                    log.lock().await.push((tool.clone(), args.clone()));
                    if tool == "run_steps" {
                        let first_tok = args["steps"][0]["element_token"].as_str().unwrap_or("");
                        if first_tok == "fail_here" {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": body["id"],
                                    "result": {
                                        "isError": true,
                                        "content": [{"type": "text", "text": "boom"}]
                                    }
                                })),
                            )
                                .into_response();
                        }
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {"ok": true, "steps_executed": 1}
                            })),
                        )
                            .into_response();
                    }
                    if tool == "get_desktop_state" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": body["id"],
                                "result": {"observed": "desktop"}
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

    // 1) Short-circuit on intermediate chunk isError without running later chunks
    let err_res = client
        .act(&json!({
            "steps": [
                {"action": "click", "element_token": "fail_here"},
                {"action": "wait_ms", "ms": 50},
                {"action": "click", "x": 10, "y": 10}
            ]
        }))
        .await
        .unwrap();
    assert_eq!(err_res["isError"], json!(true));
    assert_eq!(captured.lock().await.len(), 1);

    // 2) Trailing wait_ms without observe preserves prior chunk result + waited_ms
    captured.lock().await.clear();
    let trailing_res = client
        .act(&json!({
            "steps": [
                {"action": "click", "x": 10, "y": 10},
                {"action": "wait_ms", "ms": 5}
            ]
        }))
        .await
        .unwrap();
    assert_eq!(trailing_res["steps_executed"], json!(1));
    assert_eq!(trailing_res["waited_ms"], json!(5));

    // 3) Trailing wait_ms with observe runs observe after waiting
    captured.lock().await.clear();
    let obs_res = client
        .act(&json!({
            "steps": [
                {"action": "click", "x": 10, "y": 10},
                {"action": "wait_ms", "ms": 5}
            ],
            "observe": {"mode": "desktop"}
        }))
        .await
        .unwrap();
    assert_eq!(obs_res["observed"], json!("desktop"));
    assert_eq!(obs_res["waited_ms"], json!(5));
    let calls = captured.lock().await;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "run_steps");
    assert_eq!(calls[1].0, "get_desktop_state");

    server.abort();
}

#[tokio::test]
async fn blocked_later_kill_app_step_aborts_without_auditing_earlier_steps() {
    let client = CuaClient::with_url("http://127.0.0.1:9/mcp".to_string());
    let marker = format!("phantom-audit-marker-{}", uuid::Uuid::new_v4());
    let res = client
        .act(&json!({
            "steps": [
                {"action": "kill_app", "app": marker},
                {"action": "kill_app", "pid": std::process::id()}
            ]
        }))
        .await
        .unwrap();
    assert_eq!(res["blocked"], json!(true));
    assert!(res["reason"].as_str().is_some_and(|s| !s.is_empty()));

    crate::guard::flush_audit();
    let audit_path = crate::guard::audit_log_path();
    if let Ok(contents) = std::fs::read_to_string(&audit_path) {
        assert!(
            !contents.contains(&marker),
            "earlier kill_app step must not be audited when a later step is blocked"
        );
    }
}

#[test]
fn verify_expected_window_title_matches_and_fails_closed() {
    let payload = json!({
        "windows": [
            {"pid": 100, "window_id": 10, "title": "Terminal - bash", "active": false},
            {"pid": 200, "window_id": 20, "title": "Invoice #42 — LibreOffice Calc", "active": true},
            {"pid": 200, "window_id": 21, "title": "Settings Dialog", "active": false}
        ]
    });
    // (a) Case-insensitive match on active window when no pid/window_id given
    assert!(
        actions::verify_expected_window_title("libreoffice calc", &payload, None, None).is_ok()
    );
    // (b) Mismatched title fails closed with window_mismatch: true
    let err = actions::verify_expected_window_title("Firefox", &payload, None, None).unwrap_err();
    assert_eq!(err["ok"], json!(false));
    assert_eq!(err["window_mismatch"], json!(true));
    assert_eq!(err["expected_title"], json!("Firefox"));
    assert_eq!(err["actual_title"], json!("Invoice #42 — LibreOffice Calc"));
    let avail = err["available_windows"].as_array().unwrap();
    assert_eq!(avail.len(), 3);
    assert_eq!(
        avail[0],
        json!({"title": "Terminal - bash", "pid": 100, "window_id": 10})
    );
    assert!(err["hint"]
        .as_str()
        .is_some_and(|h| h.contains("desktop_observe")));
    // Cap available_windows to at most 5 entries
    let many = json!({"windows": (1..=8).map(|i| json!({"pid": i, "window_id": i * 10, "title": format!("Win {i}")})).collect::<Vec<_>>()});
    assert_eq!(
        actions::verify_expected_window_title("Missing", &many, None, None).unwrap_err()
            ["available_windows"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    // (c) Matching by target_pid and target_window_id across multiple windows
    assert!(actions::verify_expected_window_title("bash", &payload, Some(100), None).is_ok());
    assert!(
        actions::verify_expected_window_title("settings", &payload, Some(200), Some(21)).is_ok()
    );
    let wrong_wid =
        actions::verify_expected_window_title("bash", &payload, Some(200), Some(21)).unwrap_err();
    assert_eq!(wrong_wid["window_mismatch"], json!(true));
    assert_eq!(wrong_wid["actual_title"], json!("Settings Dialog"));
    // Plain-text fallback & MCP error fail-closed
    let plain = json!({"content": [{"type": "text", "text": "pid=100 wid=10 Terminal\npid=200 wid=20 [active] Calc"}]});
    assert!(actions::verify_expected_window_title("calc", &plain, None, None).is_ok());
    assert!(actions::verify_expected_window_title("terminal", &plain, Some(100), None).is_ok());
    let mcp_err = json!({"isError": true, "content": [{"type": "text", "text": "driver error"}]});
    assert_eq!(
        actions::verify_expected_window_title("Calc", &mcp_err, None, None).unwrap_err()
            ["window_mismatch"],
        json!(true)
    );
}

#[test]
fn step_aliases_key_normalization_and_unsupported_action_hints() {
    for (raw, want) in [
        ("dblclick", "double_click"),
        ("doubleclick", "double_click"),
        ("rightclick", "right_click"),
        ("context_click", "right_click"),
        ("focus", "bring_to_front"),
        ("activate", "bring_to_front"),
        ("focus_window", "bring_to_front"),
        ("shortcut", "hotkey"),
    ] {
        assert_eq!(
            normalize_step(&json!({"action": raw}))["action"],
            json!(want)
        );
    }
    let hk = normalize_step(&json!({"action": "shortcut", "key": "control + return"}));
    assert_eq!(hk["action"], json!("hotkey"));
    assert_eq!(hk["keys"], json!(["ctrl", "Enter"]));
    assert_eq!(
        normalize_step(&json!({"action": "press_key", "key": "esc"}))["key"],
        json!("Escape")
    );
    for bad in ["screenshot", "observe"] {
        let err = normalize_and_validate_steps(&json!({}), &[json!({"action": bad})])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("desktop_observe"),
            "missing hint for {bad}: {err}"
        );
    }
}
