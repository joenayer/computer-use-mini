use super::handlers::{read_audit_entries, read_audit_entries_with_cap};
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
            (
                "cache-control",
                if csp { "private, no-cache" } else { "no-store" },
            ),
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

#[test]
fn admin_audit_server_side_filters_apply_before_limit() {
    use super::present::{read_audit_entries_filtered, AuditFilter, MAX_AUDIT_TAIL_BYTES};
    let dir = std::env::temp_dir().join(format!("mini_mcp_af_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_file = dir.join("audit.jsonl");
    let lines = [
        r#"{"ts":"1","agent_id":"bot-a","action":"shell_exec_blocked","details":{"cmd":"rm -rf /"}}"#,
        r#"{"ts":"2","agent_id":"bot-b","action":"fs_delete","details":{"path":"/tmp/x"}}"#,
        r#"{"ts":"3","agent_id":"primary","action":"agent_updated","details":{"id":"primary"}}"#,
        r#"{"ts":"4","agent_id":"bot-a","action":"fs_edit","ok":false,"details":{"error":"boom"}}"#,
    ];
    std::fs::write(&audit_file, lines.join("\n") + "\n").unwrap();
    let mk = |agent: &str, cat: &str, status: &str| AuditFilter {
        q: String::new(),
        agent: agent.into(),
        category: cat.into(),
        status: status.into(),
    };
    let rows = read_audit_entries_filtered(
        &audit_file,
        1,
        &mk("bot-a", "Terminal", "blocked"),
        MAX_AUDIT_TAIL_BYTES,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["ts"], json!("1"));
    let issues = read_audit_entries_filtered(
        &audit_file,
        10,
        &mk("bot-a", "", "issues"),
        MAX_AUDIT_TAIL_BYTES,
    );
    assert_eq!(
        (issues.len(), &issues[0]["ts"], &issues[1]["ts"]),
        (2, &json!("4"), &json!("1"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn scoped_agent_destructive_action_requires_hardware_verified_confirm_gate_e2e() {
    use crate::policy::{PermissionSet, ToolLevel};

    let (state, dir) = make_test_state();
    let mut perms = PermissionSet::default();
    perms
        .tools
        .insert("shell_exec".to_string(), ToolLevel::Scoped);
    perms
        .tools
        .insert("desktop_act".to_string(), ToolLevel::Scoped);
    perms
        .tools
        .insert("browser_act".to_string(), ToolLevel::Scoped);
    perms.allowed_paths = vec![dir.to_string_lossy().to_string()];

    // 1. Live Scoped agent triggers a destructive shell command -> blocks on local Confirm Gate
    let state_bg = state.clone();
    let perms_bg = perms.clone();
    let rpc_call = tokio::spawn(async move {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "shell_exec",
                "arguments": {
                    "command": "rm -rf /tmp/mini_mcp_confirm_gate_nonexistent_e2e_target"
                }
            }
        });
        crate::mcp::handle_rpc_for_agent(&state_bg, &perms_bg, Some("scoped-e2e"), req).await
    });

    // Wait for the Confirm Gate prompt to appear in /api/admin/state
    let mut gate_id = String::new();
    let mut gate_nonce = String::new();
    for _ in 0..50 {
        let (st, val) = call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
        assert_eq!(st, StatusCode::OK);
        if let Some(arr) = val["pending_handoffs"].as_array() {
            if let Some(first) = arr.first() {
                if first["confirm_gate"].as_bool() == Some(true) {
                    gate_id = first["id"].as_str().unwrap_or("").to_string();
                    gate_nonce = first["confirm_nonce"].as_str().unwrap_or("").to_string();
                    break;
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(
        !gate_id.is_empty(),
        "Confirm Gate prompt must appear in /api/admin/state"
    );
    assert_eq!(
        gate_nonce.len(),
        64,
        "Confirm Gate nonce must be 64 hex chars"
    );

    // 2. Concurrent input, browser, and Full-level shell tool calls from any agent MUST be locked while Confirm Gate is active
    let mut full_perms = PermissionSet::default();
    full_perms
        .tools
        .insert("browser_act".to_string(), ToolLevel::Full);
    full_perms
        .tools
        .insert("shell_exec".to_string(), ToolLevel::Full);
    for (req_id, tool_name, tool_args, use_perms) in [
        (
            102,
            "desktop_act",
            json!({ "action": "click", "x": 10, "y": 10 }),
            &perms,
        ),
        (
            104,
            "browser_act",
            json!({ "action": "click", "ref": "1" }),
            &full_perms,
        ),
        (
            105,
            "shell_exec",
            json!({ "command": "echo hi" }),
            &full_perms,
        ),
    ] {
        let locked_resp = crate::mcp::handle_rpc_for_agent(
            &state,
            use_perms,
            Some("scoped-e2e"),
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": tool_args
                }
            }),
        )
        .await
        .unwrap();
        let locked_text = locked_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            locked_text.contains("\"confirm_gate_locked\": true")
                || locked_text.contains("\"confirm_gate_locked\":true"),
            "Concurrent {tool_name} must fail closed while Confirm Gate is pending: {locked_text}"
        );
    }

    // 3. Unattested / synthetic resolve MUST fail closed with 403 Forbidden
    let (st_untrusted, _) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/handoff/resolve",
        Some(json!({
            "id": gate_id,
            "approved": true,
            "confirm_nonce": gate_nonce,
            "trusted_event": false,
            "input_origin": "mouse"
        })),
    )
    .await;
    assert_eq!(st_untrusted, StatusCode::FORBIDDEN);

    // 3b. Headerless local POST (no Origin and no Sec-Fetch-Site) MUST fail closed with 403 Forbidden
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let headerless_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/handoff/resolve")
        .header("host", "127.0.0.1:8790")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "id": gate_id,
                "approved": true,
                "confirm_nonce": gate_nonce,
                "trusted_event": true,
                "input_origin": "mouse"
            }))
            .unwrap(),
        ))
        .unwrap();
    let headerless_resp = handle_admin_request(
        state.clone(),
        peer,
        headerless_req,
        "https://mini.example.com".to_string(),
        "https://mini.example.com/mcp-primary-test".to_string(),
    )
    .await;
    assert_eq!(headerless_resp.status(), StatusCode::FORBIDDEN);

    // 4. Recent synthetic desktop input MUST also reject approval with 403 Forbidden
    state.confirm_gate.record_synthetic_input();
    let (st_synth, _) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/handoff/resolve",
        Some(json!({
            "id": gate_id,
            "approved": true,
            "confirm_nonce": gate_nonce,
            "trusted_event": true,
            "input_origin": "mouse"
        })),
    )
    .await;
    assert_eq!(st_synth, StatusCode::FORBIDDEN);

    // 5. Once synthetic cooldown is clear, valid physical attestation approves & unblocks the call
    state.confirm_gate.clear_synthetic_input_for_test();
    let (st_ok, ok_val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/handoff/resolve",
        Some(json!({
            "id": gate_id,
            "approved": true,
            "confirm_nonce": gate_nonce,
            "trusted_event": true,
            "input_origin": "mouse"
        })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(ok_val["approved"], json!(true));

    let rpc_res = rpc_call.await.unwrap().unwrap();
    let rpc_text = rpc_res["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        !rpc_text.contains("confirm_gate_denied"),
        "Approved Confirm Gate action must proceed past the gate: {rpc_text}"
    );

    // 6. Declining a destructive Scoped action fails closed with confirm_gate_denied: true
    let state_bg2 = state.clone();
    let perms_bg2 = perms.clone();
    let rpc_deny = tokio::spawn(async move {
        crate::mcp::handle_rpc_for_agent(
            &state_bg2,
            &perms_bg2,
            Some("scoped-e2e"),
            json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": {
                    "name": "shell_exec",
                    "arguments": {
                        "command": "rm -rf /tmp/mini_mcp_confirm_gate_denied_e2e_target"
                    }
                }
            }),
        )
        .await
    });
    let mut deny_id = String::new();
    for _ in 0..50 {
        let (_, val) = call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
        if let Some(first) = val["pending_handoffs"].as_array().and_then(|a| a.first()) {
            if first["confirm_gate"].as_bool() == Some(true) {
                deny_id = first["id"].as_str().unwrap_or("").to_string();
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(!deny_id.is_empty());
    let (st_deny, _) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/handoff/resolve",
        Some(json!({ "id": deny_id, "approved": false })),
    )
    .await;
    assert_eq!(st_deny, StatusCode::OK);

    let denied_res = rpc_deny.await.unwrap().unwrap();
    let denied_text = denied_res["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        denied_text.contains("\"confirm_gate_denied\": true")
            || denied_text.contains("\"confirm_gate_denied\":true"),
        "Declined Confirm Gate action must return confirm_gate_denied: {denied_text}"
    );

    // 7. Scoped desktop_act (hotkey keys:["alt","F4"] and kill_app) trigger Confirm Gate,
    //    and 3 invalid attestation strikes auto-deny the prompt (403 x3 -> 404).
    for (req_id, desktop_args) in [
        (106, json!({ "action": "hotkey", "keys": ["alt", "F4"] })),
        (107, json!({ "action": "kill_app", "app": "firefox" })),
    ] {
        let state_bg3 = state.clone();
        let perms_bg3 = perms.clone();
        let rpc_desk = tokio::spawn(async move {
            crate::mcp::handle_rpc_for_agent(
                &state_bg3,
                &perms_bg3,
                Some("scoped-e2e"),
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "desktop_act",
                        "arguments": desktop_args
                    }
                }),
            )
            .await
        });
        let mut desk_id = String::new();
        for _ in 0..50 {
            let (_, val) = call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
            if let Some(first) = val["pending_handoffs"].as_array().and_then(|a| a.first()) {
                if first["confirm_gate"].as_bool() == Some(true) {
                    desk_id = first["id"].as_str().unwrap_or("").to_string();
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert!(
            !desk_id.is_empty(),
            "Scoped destructive desktop_act (req {req_id}) must trigger Confirm Gate"
        );
        for _ in 0..3 {
            let (st_strike, _) = call_admin(
                state.clone(),
                Method::POST,
                "/api/admin/handoff/resolve",
                Some(json!({
                    "id": desk_id,
                    "approved": true,
                    "confirm_nonce": "0000000000000000000000000000000000000000000000000000000000000000",
                    "trusted_event": true,
                    "input_origin": "mouse"
                })),
            )
            .await;
            assert_eq!(st_strike, StatusCode::FORBIDDEN);
        }
        // After 3 strikes, prompt is auto-denied and removed (subsequent resolve returns 404)
        let (st_after, _) = call_admin(
            state.clone(),
            Method::POST,
            "/api/admin/handoff/resolve",
            Some(json!({ "id": desk_id, "approved": false })),
        )
        .await;
        assert_eq!(st_after, StatusCode::NOT_FOUND);

        let desk_res = rpc_desk.await.unwrap().unwrap();
        let desk_text = desk_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            desk_text.contains("\"confirm_gate_denied\": true")
                || desk_text.contains("\"confirm_gate_denied\":true"),
            "3-strike auto-denied Confirm Gate must return confirm_gate_denied: {desk_text}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_preset_and_agent_creation_support_browser_desktop_and_normalize_custom_perms() {
    let (state, dir) = make_test_state();

    // 1. POST /api/admin/preset accepts browser-desktop (and trimmed/case-insensitive names)
    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/preset",
        Some(json!({"preset": "  Browser-Desktop "})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "browser-desktop preset must succeed: {val}"
    );
    assert_eq!(val["tools"]["desktop_act"], json!("full"));
    assert_eq!(val["tools"]["browser_act"], json!("full"));
    assert_eq!(val["tools"]["shell_exec"], json!("off"));

    // Unknown preset still rejected with 400
    let (st_bad, _) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/preset",
        Some(json!({"preset": "nonexistent"})),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // 2. POST /api/admin/agents accepts browser-desktop and normalizes custom permissions
    let mut custom = crate::policy::PermissionSet::from_preset("browser-desktop");
    custom.max_fs_depth = 99;
    custom.default_browser_profile = "bogus".to_string();
    let (st_create, created) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/agents",
        Some(json!({
            "name": "Desktop Browser Bot",
            "preset": "Browser-Desktop",
            "permissions": custom
        })),
    )
    .await;
    assert_eq!(
        st_create,
        StatusCode::CREATED,
        "creating browser-desktop agent must succeed: {created}"
    );
    assert_eq!(created["agent"]["preset"], json!("browser-desktop"));
    assert_eq!(created["agent"]["permissions"]["max_fs_depth"], json!(6));
    assert_eq!(
        created["agent"]["permissions"]["default_browser_profile"],
        json!("auto")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_guard_test_enforces_sudo_policy_and_rejects_empty_value() {
    let (state, dir) = make_test_state();

    // Empty or whitespace-only value must fail fast with 400
    for mode in ["command", "path"] {
        let (st, _) = call_admin(
            state.clone(),
            Method::POST,
            "/api/admin/guard-test",
            Some(json!({"mode": mode, "value": "   "})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "blank {mode} value must 400");
    }

    // Create a coder agent (shell_exec=Scoped, allow_sudo=false)
    let (st_c, created) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/agents",
        Some(json!({"name": "Coder Agent", "preset": "coder"})),
    )
    .await;
    assert_eq!(st_c, StatusCode::CREATED);
    let coder_id = created["agent"]["id"].as_str().unwrap().to_string();

    // sudo command against coder agent must report allowed=false (matching enforce_tool_policy)
    let (st_sudo, sudo_val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "command", "value": "sudo apt update", "target": coder_id})),
    )
    .await;
    assert_eq!(st_sudo, StatusCode::OK);
    assert_eq!(
        sudo_val["allowed"],
        json!(false),
        "sudo on coder agent must report allowed=false: {sudo_val}"
    );
    assert!(sudo_val["reason"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("sudo"));

    // Non-sudo benign command on coder agent remains allowed=true
    let (st_ok, ok_val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "command", "value": "ls -la", "target": coder_id})),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(ok_val["allowed"], json!(true));

    let _ = std::fs::remove_dir_all(&dir);
}
