use super::handlers::{read_audit_entries, read_audit_entries_with_cap, summarize_browser_ua};
use super::*;
use crate::policy::{AgentProfile, InputSeatConfig, PermissionSet, VirtualMonitorConfig};
use axum::http::header::{HeaderName, HOST, ORIGIN};

fn hdrs(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut m = HeaderMap::new();
    for (k, v) in pairs {
        m.append(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    m
}

#[test]
fn localhost_enforcement_blocks_remote_hosts_proxies_and_duplicate_host() {
    assert!(is_local_admin_request(&hdrs(&[(
        "host",
        "127.0.0.1:18960"
    )])));
    assert!(is_local_admin_request(&hdrs(&[("host", "localhost:8790")])));
    assert!(is_local_admin_request(&hdrs(&[("host", "[::1]:8790")])));
    assert!(is_local_admin_request(&hdrs(&[("host", "localhost")])));

    // Non-local hosts & invalid ports rejected
    assert!(!is_local_admin_request(&hdrs(&[("host", "evil.com")])));
    assert!(!is_local_admin_request(&hdrs(&[(
        "host",
        "localhost.evil.com"
    )])));
    assert!(!is_local_admin_request(&hdrs(&[("host", "127.0.0.1:0")])));
    assert!(!is_local_admin_request(&hdrs(&[(
        "host",
        "127.0.0.1:99999"
    )])));
    assert!(!is_local_admin_request(&hdrs(&[])));

    // Duplicate Host headers rejected
    let mut dup = HeaderMap::new();
    dup.append(HOST, HeaderValue::from_static("127.0.0.1:18960"));
    dup.append(HOST, HeaderValue::from_static("evil.com"));
    assert!(!is_local_admin_request(&dup));

    // Reverse-proxy & tunnel headers rejected
    for proxy_hdr in [
        "x-forwarded-for",
        "forwarded",
        "cf-connecting-ip",
        "cf-ray",
        "x-real-ip",
        "x-forwarded-host",
        "x-forwarded-proto",
        "true-client-ip",
    ] {
        assert!(
            !is_local_admin_request(&hdrs(&[
                ("host", "127.0.0.1:18960"),
                (proxy_hdr, "1.2.3.4"),
            ])),
            "proxy header {proxy_hdr} must be rejected"
        );
    }
}

#[test]
fn peer_and_headers_enforces_tcp_loopback_peer() {
    let local_hdrs = hdrs(&[("host", "127.0.0.1:8790")]);
    let v4_loopback: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let v6_loopback: SocketAddr = "[::1]:54321".parse().unwrap();
    let lan_peer: SocketAddr = "192.168.1.50:54321".parse().unwrap();
    let public_peer: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let v6_remote: SocketAddr = "[2001:db8::1]:54321".parse().unwrap();

    assert!(is_local_admin_peer_and_headers(v4_loopback, &local_hdrs));
    assert!(is_local_admin_peer_and_headers(v6_loopback, &local_hdrs));
    assert!(!is_local_admin_peer_and_headers(lan_peer, &local_hdrs));
    assert!(!is_local_admin_peer_and_headers(public_peer, &local_hdrs));
    assert!(!is_local_admin_peer_and_headers(v6_remote, &local_hdrs));

    // Loopback peer with non-local Host header still rejected
    let bad_host = hdrs(&[("host", "evil.com")]);
    assert!(!is_local_admin_peer_and_headers(v4_loopback, &bad_host));
}

#[test]
fn test_link_allowlist_blocks_ssrf_host_suffix_userinfo_and_foreign_ports() {
    let base = "https://mini.example.com";
    let primary = "https://mini.example.com/mcp-primary123";
    let mut cfg = PolicyConfig::default();
    cfg.agents.push(AgentProfile {
        id: "research".into(),
        name: "Research".into(),
        enabled: true,
        secret_path: "/mcp-agent-active".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        preset: "browser".into(),
        color: "#10b981".into(),
        permissions: PermissionSet::default(),
        input_seat: InputSeatConfig::default(),
        virtual_monitor: VirtualMonitorConfig::default(),
    });
    cfg.agents.push(AgentProfile {
        id: "paused".into(),
        name: "Paused".into(),
        enabled: false,
        secret_path: "/mcp-agent-paused".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        preset: "readonly".into(),
        color: "#f59e0b".into(),
        permissions: PermissionSet::default(),
        input_seat: InputSeatConfig::default(),
        virtual_monitor: VirtualMonitorConfig::default(),
    });

    // Allowed exact targets
    assert!(is_allowed_test_link(primary, primary, base, 8790, &cfg));
    assert!(is_allowed_test_link(
        "https://mini.example.com/mcp-agent-active",
        primary,
        base,
        8790,
        &cfg
    ));
    assert!(is_allowed_test_link(
        "http://127.0.0.1:8790/mcp-primary123",
        primary,
        base,
        8790,
        &cfg
    ));
    assert!(is_allowed_test_link(
        "http://localhost:8790/mcp-primary123",
        primary,
        base,
        8790,
        &cfg
    ));
    assert!(is_allowed_test_link(
        "http://127.0.0.1:8790/mcp-agent-active",
        primary,
        base,
        8790,
        &cfg
    ));
    assert!(is_allowed_test_link(
        "http://localhost:8790/mcp-agent-active",
        primary,
        base,
        8790,
        &cfg
    ));

    // Rejected SSRF & bypass vectors
    for bad in [
        "https://mini.example.com.evil.com/mcp-primary123",
        "https://mini.example.com@169.254.169.254/latest/meta-data",
        "http://127.0.0.1:6379/mcp-primary123",
        "http://localhost:6379/mcp-primary123",
        "http://127.0.0.1:8790/api/admin/state",
        "https://mini.example.com/mcp-agent-paused",
        "http://127.0.0.1:8790/mcp-agent-paused",
        "https://mini.example.com/mcp-primary123?x=1",
        "https://mini.example.com/mcp-primary123/extra",
        "",
    ] {
        assert!(
            !is_allowed_test_link(bad, primary, base, 8790, &cfg),
            "target '{bad}' must be rejected"
        );
    }
}

#[test]
fn csrf_blocks_cross_origin_cross_port_and_bad_sec_fetch_site() {
    // Same-origin valid
    assert!(is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("origin", "http://127.0.0.1:18960"),
        ("sec-fetch-site", "same-origin"),
    ])));
    // CLI curl without Origin or Sec-Fetch-Site is allowed
    assert!(is_allowed_csrf(&hdrs(&[("host", "127.0.0.1:18960")])));
    assert!(is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("sec-fetch-site", "none"),
    ])));

    // Cross-site Origin & https Origin & null Origin rejected
    assert!(!is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("origin", "https://evil.com"),
    ])));
    assert!(!is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("origin", "https://127.0.0.1:18960"),
    ])));
    assert!(!is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("origin", "null"),
    ])));

    // Cross-port localhost CSRF rejected
    assert!(!is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("origin", "http://127.0.0.1:3000"),
    ])));
    assert!(!is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("origin", "http://localhost:18960"),
    ])));

    // Duplicate Origin headers rejected
    let mut dup = hdrs(&[("host", "127.0.0.1:18960")]);
    dup.append(ORIGIN, HeaderValue::from_static("http://127.0.0.1:18960"));
    dup.append(ORIGIN, HeaderValue::from_static("https://evil.com"));
    assert!(!is_allowed_csrf(&dup));

    // Sec-Fetch-Site cross-site and same-site rejected
    assert!(!is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("sec-fetch-site", "cross-site"),
    ])));
    assert!(!is_allowed_csrf(&hdrs(&[
        ("host", "127.0.0.1:18960"),
        ("sec-fetch-site", "same-site"),
    ])));
}

#[tokio::test]
async fn body_size_limit_returns_413_payload_too_large() {
    let oversized = vec![b'a'; 128];
    let res = read_body_with_limit(&HeaderMap::new(), Body::from(oversized), 64).await;
    let resp = res.expect_err("oversized body must be rejected");
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let cl_hdrs = hdrs(&[("content-length", "9999999")]);
    let res2 = read_body_with_limit(&cl_hdrs, Body::empty(), 64).await;
    let resp2 = res2.expect_err("oversized content-length must be rejected");
    assert_eq!(resp2.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[test]
fn admin_ui_sets_security_headers_and_escapes_html() {
    let resp = with_admin_security_headers((StatusCode::OK, ADMIN_HTML).into_response(), true);
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    assert!(resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));

    // Verify XSS helper is present and dynamic agent fields are HTML-escaped
    let rendered = render_admin_html();
    assert!(rendered.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
    assert!(!rendered.contains("__MINI_MCP_VERSION__"));
    assert!(
        ADMIN_HTML.contains("const X=s=>") || ADMIN_HTML.contains("function esc(s)"),
        "HTML escape helper must be present in ui.html"
    );
    assert!(
        ADMIN_HTML.contains("X(e.name)")
            || ADMIN_HTML.contains("X(a.name)")
            || ADMIN_HTML.contains("esc(e.name)")
            || ADMIN_HTML.contains("esc(a.name)"),
        "dynamic agent name must be HTML-escaped"
    );
    assert!(
        ADMIN_HTML.contains("X(e.id)")
            || ADMIN_HTML.contains("X(a.id)")
            || ADMIN_HTML.contains("esc(e.id)")
            || ADMIN_HTML.contains("esc(a.id)"),
        "dynamic agent id must be HTML-escaped"
    );
    assert!(
        ADMIN_HTML.contains("X(e.url)")
            || ADMIN_HTML.contains("X(url)")
            || ADMIN_HTML.contains("esc(e.url)")
            || ADMIN_HTML.contains("esc(url)"),
        "dynamic agent url must be HTML-escaped"
    );
}

fn make_test_state() -> (Arc<AppState>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "mini_mcp_admin_test_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.json");
    let ext_bridge = crate::ext_bridge::ExtensionBridge::new();
    let state = Arc::new(AppState {
        pty: crate::shell::PtyManager::new(),
        rollbacks: crate::fs_ops::RollbackStore::new(),
        browser: crate::browser::BrowserEngine::with_extension(ext_bridge.clone()),
        ext_bridge,
        handoffs: crate::handoff::HandoffHub::new(),
        desktop: crate::desktop::CuaClient::new(),
        sysmon: crate::sysinfo_mod::SysMonitor::new(),
        metrics: crate::metrics::Metrics::new(),
        policy: crate::policy::PolicyStore::load_from(policy_path),
        secret_path: "/mcp-primary-test".to_string(),
        oauth_upstream: None,
        http_client: reqwest::Client::new(),
    });
    (state, dir)
}

async fn call_admin(
    state: Arc<AppState>,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:8790")
        .header("origin", "http://127.0.0.1:8790")
        .header("sec-fetch-site", "same-origin");
    let req_body = if let Some(v) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&v).unwrap())
    } else {
        Body::empty()
    };
    let req = builder.body(req_body).unwrap();
    let resp = handle_admin_request(
        state,
        peer,
        req,
        "https://mini.example.com".to_string(),
        "https://mini.example.com/mcp-primary-test".to_string(),
    )
    .await;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn admin_guard_test_endpoint_checks_command_and_path_against_target() {
    let (state, dir) = make_test_state();
    let agent = state
        .policy
        .create_agent("Scoped".into(), "readonly".into(), false, false, 1920, 1080)
        .unwrap();

    // Dangerous command blocked on primary
    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "command", "value": "rm -rf /etc", "target": "primary"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(false));

    // Safe command allowed on primary, blocked on readonly agent
    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "command", "value": "ls -la", "target": "primary"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(true));

    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "command", "value": "ls -la", "target": agent.id})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(false));

    // Protected path blocked
    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "path", "value": "/etc/passwd"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(false));
    assert!(val.get("resolved_path").is_some());

    // Safe temp path allowed
    let safe_path = dir.join("ok.txt").to_string_lossy().to_string();
    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "path", "value": safe_path})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["allowed"], json!(true));

    // Invalid mode returns 400
    let (st, _) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/guard-test",
        Some(json!({"mode": "bogus", "value": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_mcp_config_and_doctor_endpoints() {
    let (state, dir) = make_test_state();
    let agent = state
        .policy
        .create_agent("Coder".into(), "coder".into(), false, false, 1920, 1080)
        .unwrap();

    let (st, val) = call_admin(
        state.clone(),
        Method::GET,
        "/api/admin/mcp-config?client=vscode&target=primary",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["client"], json!("vscode"));
    assert_eq!(
        val["url"],
        json!("https://mini.example.com/mcp-primary-test")
    );
    assert_eq!(
        val["config_json"]["servers"]["computer-use-mini"]["url"],
        json!("https://mini.example.com/mcp-primary-test")
    );

    let (st, val) = call_admin(
        state.clone(),
        Method::GET,
        &format!("/api/admin/mcp-config?client=cursor&target={}", agent.id),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["client"], json!("cursor"));
    let expected_agent_url = format!("https://mini.example.com{}", agent.secret_path);
    assert_eq!(val["url"], json!(expected_agent_url));

    let (st, _) = call_admin(
        state.clone(),
        Method::GET,
        "/api/admin/mcp-config?client=invalid&target=primary",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = call_admin(
        state.clone(),
        Method::GET,
        "/api/admin/mcp-config?client=claude&target=does-not-exist",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Doctor check
    let (st, val) = call_admin(state.clone(), Method::GET, "/api/admin/doctor", None).await;
    assert_eq!(st, StatusCode::OK);
    let checks = val["checks"].as_array().unwrap();
    let names: Vec<&str> = checks
        .iter()
        .filter_map(|c| c.get("name").and_then(|n| n.as_str()))
        .collect();
    for expected in [
        "policy",
        "extension",
        "browser",
        "oauth",
        "ext_token",
        "tunnel",
        "port",
    ] {
        assert!(names.contains(&expected), "missing doctor check {expected}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_agent_patch_and_rotate_persist_changes() {
    let (state, dir) = make_test_state();
    let agent = state
        .policy
        .create_agent("Alpha".into(), "coder".into(), false, false, 1920, 1080)
        .unwrap();
    let old_secret = agent.secret_path.clone();

    // PATCH metadata
    let (st, val) = call_admin(
        state.clone(),
        Method::PATCH,
        &format!("/api/admin/agents/{}", agent.id),
        Some(json!({"name": "Alpha Renamed", "color": "#f43f5e", "enabled": false})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["agent"]["name"], json!("Alpha Renamed"));
    assert_eq!(val["agent"]["color"], json!("#f43f5e"));
    assert_eq!(val["agent"]["enabled"], json!(false));

    // Rotate secret
    let (st, val) = call_admin(
        state.clone(),
        Method::POST,
        &format!("/api/admin/agents/{}/rotate", agent.id),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let new_secret = val["agent"]["secret_path"].as_str().unwrap().to_string();
    assert!(new_secret.starts_with("/mcp-"));
    assert_ne!(new_secret, old_secret);
    assert_eq!(
        val["url"],
        json!(format!("https://mini.example.com{new_secret}"))
    );

    // Reload from disk confirms persistence
    let reloaded = state.policy.reload().unwrap();
    let persisted = reloaded.agents.iter().find(|a| a.id == agent.id).unwrap();
    assert_eq!(persisted.name, "Alpha Renamed");
    assert_eq!(persisted.secret_path, new_secret);
    assert!(!persisted.enabled);

    // Unknown agent returns 404
    let (st, _) = call_admin(
        state.clone(),
        Method::PATCH,
        "/api/admin/agents/missing-id",
        Some(json!({"name": "X"})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/agents/missing-id/rotate",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&dir);
}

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
async fn admin_invalid_json_returns_structured_json_errors() {
    let (state, dir) = make_test_state();
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    for (method, path) in [
        (Method::POST, "/api/admin/preset"),
        (Method::PUT, "/api/admin/policy"),
        (Method::POST, "/api/admin/agents"),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "127.0.0.1:8790")
            .header("origin", "http://127.0.0.1:8790")
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .body(Body::from("{bad-json"))
            .unwrap();
        let resp = handle_admin_request(
            state.clone(),
            peer,
            req,
            "https://mini.example.com".to_string(),
            "https://mini.example.com/mcp-primary-test".to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "path={path}");
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("expected JSON error for {path}: {e}"));
        assert!(
            body.get("error").and_then(|v| v.as_str()).is_some(),
            "expected JSON error object for {path}, got {body}"
        );
    }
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
        assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(h.get("cache-control").unwrap(), "no-store");
        assert_eq!(h.contains_key("content-security-policy"), csp);
    };
    let mk = |m: Method, uri: &str, hdrs: &[(&str, &str)], body: &'static str| {
        let mut b = Request::builder().method(m).uri(uri).header("host", "127.0.0.1:8790");
        for (k, v) in hdrs {
            b = b.header(*k, *v);
        }
        b.body(Body::from(body)).unwrap()
    };

    let ui = handle_admin_request(state.clone(), local, mk(Method::GET, "/ui", &[], ""), base.clone(), primary.clone()).await;
    assert_eq!(ui.status(), StatusCode::OK);
    check_hdrs(&ui, true);

    for (peer, req, want) in [
        (local, mk(Method::GET, "/api/admin/no-such-route", &[], ""), StatusCode::NOT_FOUND),
        (local, mk(Method::POST, "/api/admin/reload", &[("origin", "https://evil.example")], ""), StatusCode::FORBIDDEN),
        (remote, mk(Method::GET, "/api/admin/state", &[], ""), StatusCode::FORBIDDEN),
        (local, mk(Method::POST, "/api/admin/preset", &[("content-length", "9999999")], ""), StatusCode::PAYLOAD_TOO_LARGE),
        (local, mk(Method::POST, "/api/admin/guard-test", &[], "{bad"), StatusCode::BAD_REQUEST),
        (local, mk(Method::POST, "/api/admin/handoff/resolve", &[], "{bad"), StatusCode::BAD_REQUEST),
        (local, mk(Method::POST, "/api/admin/test-link", &[], "{bad"), StatusCode::BAD_REQUEST),
    ] {
        let uri = req.uri().to_string();
        let resp = handle_admin_request(state.clone(), peer, req, base.clone(), primary.clone()).await;
        assert_eq!(resp.status(), want, "uri={uri}");
        check_hdrs(&resp, false);
        let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(ct.starts_with("application/json"), "uri={uri} ct={ct}");
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("uri={uri}: {e}"));
        assert_eq!(body["ok"], json!(false), "uri={uri} body={body}");
        assert!(body["error"].as_str().is_some_and(|s| !s.is_empty()), "uri={uri} body={body}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
