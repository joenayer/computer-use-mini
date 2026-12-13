use super::handlers::{read_audit_entries, read_audit_entries_with_cap, summarize_browser_ua};
use super::tests::{call_admin, make_test_state};
use super::*;
use axum::http::Method;
use serde_json::{json, Value};

#[tokio::test]
async fn admin_state_includes_enriched_fields_and_audit_filter_works() {
    let (state, dir) = make_test_state();
    state
        .metrics
        .record_activity(None, "fs_read", true, 5, "/tmp/demo.txt");

    let (st, val) = call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["tool_defs"].as_array().unwrap().len(), 21);
    assert!(val["tool_defs"][0]["bytes"].as_u64().unwrap() > 0);
    assert!(val["metrics"]["uptime_secs"].is_u64());
    assert!(val["metrics"]["per_tool"].is_object());
    assert!(val["host"]["pid"].as_u64().unwrap() > 0);
    assert_eq!(val["recent_activity"].as_array().unwrap().len(), 1);
    assert!(!val["protected"]["paths"].as_array().unwrap().is_empty());
    assert!(!val["protected"]["services"].as_array().unwrap().is_empty());

    // Audit file reader newest-first + substring filter
    let audit_file = dir.join("audit.jsonl");
    std::fs::write(
        &audit_file,
        "{\"ts\":\"1\",\"action\":\"shell_exec\",\"details\":{\"cmd\":\"ls\"}}\n\
         {\"ts\":\"2\",\"action\":\"fs_delete\",\"details\":{\"path\":\"/tmp/a\"}}\n\
         {\"ts\":\"3\",\"action\":\"shell_exec_blocked\",\"details\":{\"cmd\":\"rm -rf /\"}}\n",
    )
    .unwrap();
    let all = read_audit_entries(&audit_file, 10, "");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0]["ts"], json!("3"));
    assert_eq!(all[2]["ts"], json!("1"));

    let filtered = read_audit_entries(&audit_file, 10, "SHELL_EXEC");
    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0]["action"], json!("shell_exec_blocked"));

    // Tail cap discards partial first line cleanly
    let capped = read_audit_entries_with_cap(&audit_file, 10, "", 120);
    assert_eq!(capped.len(), 1);
    assert_eq!(capped[0]["ts"], json!("3"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_favicon_returns_svg_with_cache_and_security_headers() {
    let (state, dir) = make_test_state();
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/favicon.ico")
        .header("host", "127.0.0.1:8790")
        .body(Body::empty())
        .unwrap();
    let resp = handle_admin_request(
        state.clone(),
        peer,
        req,
        "https://mini.example.com".to_string(),
        "https://mini.example.com/mcp-primary-test".to_string(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml; charset=utf-8")
    );
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=86400")
    );
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let svg = std::str::from_utf8(&bytes).unwrap();
    assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>"));
    assert!(!svg.contains("href=") && !svg.contains("url("));

    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri("/favicon.ico")
        .header("host", "127.0.0.1:8790")
        .body(Body::empty())
        .unwrap();
    let head_resp = handle_admin_request(
        state,
        peer,
        head_req,
        "https://mini.example.com".to_string(),
        "https://mini.example.com/mcp-primary-test".to_string(),
    )
    .await;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/svg+xml; charset=utf-8")
    );
    let head_bytes = axum::body::to_bytes(head_resp.into_body(), 1024)
        .await
        .unwrap();
    assert!(head_bytes.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn summarize_browser_ua_condenses_common_browsers_and_truncates_fallback() {
    assert_eq!(
        summarize_browser_ua(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
        ),
        "Chrome 156"
    );
    assert_eq!(
        summarize_browser_ua(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
        ),
        "Edge 131"
    );
    assert_eq!(
        summarize_browser_ua(
            "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
        ),
        "Firefox 133"
    );
    let fallback = summarize_browser_ua(
        "  CustomHeadlessBrowserEngine/9.9.9 (Extended Diagnostic Metadata String)  ",
    );
    assert!(fallback.chars().count() <= 32);
    assert_eq!(fallback, "CustomHeadlessBrowserEngine/9.9.");
    assert_eq!(summarize_browser_ua("   "), "Browser");
}

#[tokio::test]
async fn admin_guard_test_windows_path_returns_clean_normalized_resolved_path() {
    let (state, dir) = make_test_state();

    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "path", "value": r"C:\Windows\System32"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(false));
    #[cfg(not(windows))]
    {
        let resolved = val["resolved_path"].as_str().unwrap();
        assert_eq!(resolved, "c:/windows/system32");
        assert!(!resolved.starts_with('/'));
    }

    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "path", "value": r"C:\Users\alice"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(false));
    #[cfg(not(windows))]
    assert_eq!(val["resolved_path"], json!("c:/users/alice"));

    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "path", "value": r"C:\Temp\demo.txt"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(true));
    #[cfg(not(windows))]
    {
        let resolved = val["resolved_path"].as_str().unwrap();
        assert_eq!(resolved, "c:/temp/demo.txt");
        assert!(!resolved.starts_with('/'));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_reload_extension_returns_503_when_disconnected() {
    let (state, dir) = make_test_state();
    let (st, val) = call_admin(state, Method::POST, "/api/admin/reload-extension", None).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(val["error"], json!("extension not connected"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_handoff_resolve_unblocks_pending_request() {
    let (state, dir) = make_test_state();
    let hub = state.handoffs.clone();
    let waiter = tokio::spawn(async move {
        hub.request("gemini", None, None, "Enter 2FA code", Some(10_000), false)
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let (st, st_val) = call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
    assert_eq!(st, StatusCode::OK);
    let pending = st_val["pending_handoffs"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    let hid = pending[0]["id"].as_str().unwrap().to_string();

    let (st, r_val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/handoff/resolve",
        Some(json!({"id": hid, "approved": true, "reply": "424242"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r_val["resolved"], json!(true));

    let res = waiter.await.unwrap().unwrap();
    assert_eq!(res.status, "resolved");
    assert!(res.approved);
    assert_eq!(res.user_reply.as_deref(), Some("424242"));
    assert!(state.handoffs.list_pending().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mcp_prompts_list_and_get_over_jsonrpc() {
    let (state, dir) = make_test_state();
    let perms = state.policy.snapshot().global;

    let init = crate::mcp::handle_rpc_for_agent(
        &state,
        &perms,
        None,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    )
    .await
    .unwrap();
    assert!(init["result"]["capabilities"]["prompts"].is_object());

    let list = crate::mcp::handle_rpc_for_agent(
        &state,
        &perms,
        None,
        json!({"jsonrpc":"2.0","id":2,"method":"prompts/list","params":{}}),
    )
    .await
    .unwrap();
    assert_eq!(list["result"]["prompts"].as_array().unwrap().len(), 5);

    let got = crate::mcp::handle_rpc_for_agent(
        &state,
        &perms,
        None,
        json!({
            "jsonrpc":"2.0",
            "id":3,
            "method":"prompts/get",
            "params":{"name":"signed_in_browser_with_2fa","arguments":{"url":"https://billing.example.com","goal":"download invoice"}}
        }),
    )
    .await
    .unwrap();
    assert!(got["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("download invoice"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_uniform_json_errors_and_security_headers_across_routes() {
    let (state, dir) = make_test_state();
    let local: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let remote: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let base = "https://mini.example.com".to_string();
    let primary = "https://mini.example.com/mcp-primary-test".to_string();
    let check_hdrs = |resp: &Response, csp: bool| {
        let h = resp.headers();
        for (k, v) in [
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(h.get(k).unwrap(), v);
        }
        assert_eq!(h.contains_key("content-security-policy"), csp);
    };
    let send = |peer, m: Method, uri: &str, hdr: Option<(&str, &str)>, body: &'static str| {
        let mut b = Request::builder()
            .method(m)
            .uri(uri)
            .header("host", "127.0.0.1:8790");
        if let Some((k, v)) = hdr {
            b = b.header(k, v);
        }
        handle_admin_request(
            state.clone(),
            peer,
            b.body(Body::from(body)).unwrap(),
            base.clone(),
            primary.clone(),
        )
    };
    let ui = send(local, Method::GET, "/ui", None, "").await;
    assert_eq!(ui.status(), StatusCode::OK);
    check_hdrs(&ui, true);
    let (br, fb) = (StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN);
    for (peer, m, uri, hdr, body, want) in [
        (
            local,
            Method::GET,
            "/api/admin/no-such-route",
            None,
            "",
            StatusCode::NOT_FOUND,
        ),
        (
            local,
            Method::POST,
            "/api/admin/reload",
            Some(("origin", "https://evil.example")),
            "",
            fb,
        ),
        (remote, Method::GET, "/api/admin/state", None, "", fb),
        (
            local,
            Method::POST,
            "/api/admin/preset",
            Some(("content-length", "9999999")),
            "",
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (local, Method::POST, "/api/admin/preset", None, "{bad", br),
        (local, Method::PUT, "/api/admin/policy", None, "{bad", br),
        (local, Method::POST, "/api/admin/agents", None, "{bad", br),
        (
            local,
            Method::POST,
            "/api/admin/guard-test",
            None,
            "{bad",
            br,
        ),
        (
            local,
            Method::POST,
            "/api/admin/handoff/resolve",
            None,
            "{bad",
            br,
        ),
        (
            local,
            Method::POST,
            "/api/admin/test-link",
            None,
            "{bad",
            br,
        ),
        (
            local,
            Method::POST,
            "/api/admin/update/apply",
            None,
            "{bad",
            br,
        ),
        (
            local,
            Method::POST,
            "/api/admin/open-chrome-extensions",
            Some(("origin", "https://evil.com")),
            "{}",
            fb,
        ),
        (
            local,
            Method::POST,
            "/api/admin/open-extension-dir",
            Some(("origin", "https://evil.com")),
            "{}",
            fb,
        ),
    ] {
        let resp = send(peer, m, uri, hdr, body).await;
        assert_eq!(resp.status(), want, "uri={uri}");
        check_hdrs(&resp, false);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("application/json"), "uri={uri} ct={ct}");
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let val: Value =
            serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("uri={uri}: {e}"));
        assert_eq!(val["ok"], json!(false), "uri={uri} val={val}");
        assert!(
            val["error"].as_str().is_some_and(|s| !s.is_empty()),
            "uri={uri} val={val}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_open_extension_dir_rejects_missing_manifest() {
    let (state, dir) = make_test_state();
    let empty_dir = dir.join("empty-ext");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let mut cfg = state.policy.snapshot();
    cfg.auto_update.extension_dir = Some(empty_dir.to_string_lossy().into_owned());
    let (put_st, _) = call_admin(
        state.clone(),
        Method::PUT,
        "/api/admin/policy",
        Some(serde_json::to_value(&cfg).unwrap()),
    )
    .await;
    assert_eq!(put_st, StatusCode::OK);

    let (st, val) = call_admin(state, Method::POST, "/api/admin/open-extension-dir", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "val={val}");
    assert_eq!(val["ok"], json!(false));
    assert!(
        val["error"]
            .as_str()
            .is_some_and(|e| e.contains("manifest.json")),
        "val={val}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_dynamic_routes_percent_decode_and_reject_blank_ids() {
    let (state, dir) = make_test_state();

    // Create an agent with a space in its name and verify percent-encoded rotate works.
    let (st, created) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/agents",
        Some(json!({ "name": "Ops Runner" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "created={created}");
    let agent_id = created["agent"]["id"].as_str().unwrap().to_string();
    let old_url = created["url"].as_str().unwrap().to_string();
    let encoded_id: String =
        percent_encoding::utf8_percent_encode(&agent_id, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    assert_ne!(encoded_id, agent_id);
    let rotate_uri = format!("/api/admin/agents/{encoded_id}/rotate");
    let (rot_st, rot_val) = call_admin(state.clone(), Method::POST, &rotate_uri, None).await;
    assert_eq!(rot_st, StatusCode::OK, "rot_val={rot_val}");
    assert!(
        rot_val["url"]
            .as_str()
            .is_some_and(|u| !u.is_empty() && u != old_url),
        "rot_val={rot_val}"
    );

    // Blank percent-encoded IDs across all dynamic routes must return 400 Bad Request.
    for (method, uri) in [
        (Method::DELETE, "/api/admin/ptys/%20%20"),
        (Method::POST, "/api/admin/rollbacks/%20%20/restore"),
        (Method::POST, "/api/admin/agents/%20%20/rotate"),
        (Method::DELETE, "/api/admin/agents/%20%20"),
    ] {
        let (bad_st, bad_val) = call_admin(state.clone(), method, uri, None).await;
        assert_eq!(bad_st, StatusCode::BAD_REQUEST, "uri={uri} val={bad_val}");
        assert_eq!(bad_val["ok"], json!(false));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_state_honors_configured_extension_dir() {
    let (state, dir) = make_test_state();
    let custom_ext = dir.join("custom-ext");
    std::fs::create_dir_all(&custom_ext).unwrap();
    std::fs::write(
        custom_ext.join("manifest.json"),
        r#"{"manifest_version":3}"#,
    )
    .unwrap();

    let mut cfg = state.policy.snapshot();
    cfg.auto_update.extension_dir = Some(custom_ext.to_string_lossy().into_owned());
    let (put_st, _) = call_admin(
        state.clone(),
        Method::PUT,
        "/api/admin/policy",
        Some(serde_json::to_value(&cfg).unwrap()),
    )
    .await;
    assert_eq!(put_st, StatusCode::OK);

    let (st, val) = call_admin(state, Method::GET, "/api/admin/state", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        val["extension_dir"].as_str(),
        Some(custom_ext.to_string_lossy().as_ref())
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_handoff_resolve_returns_400_on_malformed_json_and_404_on_unknown_id() {
    let (state, dir) = make_test_state();
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();

    // Malformed JSON -> 400 {"error":"Invalid JSON","ok":false}
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/handoff/resolve")
        .header("host", "127.0.0.1:8790")
        .header("origin", "http://127.0.0.1:8790")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from("{not-json"))
        .unwrap();
    let bad_resp = handle_admin_request(
        state.clone(),
        peer,
        bad_req,
        "https://mini.example.com".to_string(),
        "https://mini.example.com/mcp-primary-test".to_string(),
    )
    .await;
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    let bad_bytes = axum::body::to_bytes(bad_resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let bad_val: Value = serde_json::from_slice(&bad_bytes).unwrap();
    assert_eq!(bad_val, json!({"error": "Invalid JSON", "ok": false}));

    // Unknown ID -> 404 {"error":"not found","ok":false}
    let (st, val) = call_admin(
        state,
        Method::POST,
        "/api/admin/handoff/resolve",
        Some(json!({"id": "nonexistent-handoff-id", "approved": true})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(val, json!({"error": "not found", "ok": false}));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn spawn_detached_and_reap_reaps_exited_child_cleanly() {
    #[cfg(unix)]
    let cmd = {
        let mut c = tokio::process::Command::new("true");
        let _ = &mut c; // unix-only: no CREATE_NO_WINDOW needed
        c
    };
    #[cfg(windows)]
    let cmd = {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/C", "exit", "0"]);
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        c
    };
    super::handlers::spawn_detached_and_reap(cmd).expect("detached spawn must succeed");
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
}

#[tokio::test]
async fn admin_mcp_config_local_param_and_state_local_and_cws_urls() {
    let (state, dir) = make_test_state();
    let agent = state
        .policy
        .create_agent(
            "LocalCoder".into(),
            "coder".into(),
            false,
            false,
            1920,
            1080,
            None,
        )
        .unwrap();
    let mut cfg = state.policy.snapshot();
    cfg.public_base_url = Some("https://mini.example.com".into());
    state.policy.save_config(cfg).unwrap();

    let (expected_local_base, _) = crate::resolve_local_bind_url();

    // /api/admin/state exposes local_url and cws_url
    let (st, state_val) = call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(state_val["local_url"], json!(expected_local_base));
    assert!(state_val.get("cws_url").is_some());
    let expected_cws =
        resolve_cws_url_from_id(std::env::var("MINI_MCP_CWS_EXTENSION_ID").ok().as_deref());
    assert_eq!(state_val["cws_url"], json!(expected_cws));

    // /api/admin/mcp-config?client=claude&local=1 returns loopback URL even when public_base_url is set
    let (st, val) = call_admin(
        state.clone(),
        Method::GET,
        "/api/admin/mcp-config?client=claude&local=1",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let expected_primary_local = format!("{expected_local_base}/mcp-primary-test");
    assert_eq!(val["url"], json!(expected_primary_local));
    assert_eq!(
        val["config_json"]["mcpServers"]["computer-use-mini"]["url"],
        json!(expected_primary_local)
    );

    // local=true also works for named agents
    let (st, val) = call_admin(
        state.clone(),
        Method::GET,
        &format!(
            "/api/admin/mcp-config?client=cursor&target={}&local=true",
            agent.id
        ),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let expected_agent_local = format!("{expected_local_base}{}", agent.secret_path);
    assert_eq!(val["url"], json!(expected_agent_local));

    // local=0 keeps public URL
    let (st, val) = call_admin(
        state.clone(),
        Method::GET,
        "/api/admin/mcp-config?client=claude&local=0",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        val["url"],
        json!("https://mini.example.com/mcp-primary-test")
    );

    let _ = std::fs::remove_dir_all(&dir);
}
