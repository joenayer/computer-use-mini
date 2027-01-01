use super::*;
use crate::policy::AgentProfile;
use axum::http::header::{HeaderName, HOST, ORIGIN};
use axum::http::HeaderValue;
use axum::response::IntoResponse;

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
        "via",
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
    cfg.agents.push(AgentProfile::test_fixture(
        "research",
        "Research",
        "/mcp-agent-active",
        true,
    ));
    cfg.agents.push(AgentProfile::test_fixture(
        "paused",
        "Paused",
        "/mcp-agent-paused",
        false,
    ));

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
    let prefixed_base = "https://mini.example.com/computer";
    let prefixed_primary = "https://mini.example.com/computer/mcp-primary123";
    for url in [
        prefixed_primary,
        "https://mini.example.com/computer/mcp-agent-active",
        "http://[::1]:8790/mcp-primary123",
        "http://[::1]:8790/mcp-agent-active",
    ] {
        assert!(is_allowed_test_link(
            url,
            prefixed_primary,
            prefixed_base,
            8790,
            &cfg
        ));
    }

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
    let resp = with_admin_security_headers((StatusCode::OK, "ok").into_response());
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    assert!(resp.headers().get("content-security-policy").is_none());

    let ui_resp = AdminResponse::ui_bundle(&HeaderMap::new(), false).into_http_response();
    let ui_csp = ui_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ui_csp.contains("frame-ancestors 'none'"));
    assert!(ui_csp.contains("script-src 'sha256-"));

    // Verify XSS helper is present and dynamic agent fields are HTML-escaped
    let rendered = render_admin_html();
    assert!(rendered.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
    assert!(!rendered.contains("__MINI_MCP_VERSION__"));
    assert!(rendered.contains("function esc(s)"));
    assert!(rendered.contains("esc(a.name)") && rendered.contains("esc(a.id)"));
    assert!(rendered.contains("esc(route?S.base_url:S.local_url)"));
    assert!(rendered.contains("byId('url-value').textContent"));
    assert!(rendered.contains("const APPS ="));
    for marker in [
        "illustrations.js",
        "portal.js",
        "activity.js",
        "console.css",
        "console.js",
        "access.js",
        "guide.js",
        "catalog.js",
        "utilities.js",
        "utilities_activity.js",
        "utilities_settings.js",
        "portal.css",
        "utilities.css",
    ] {
        assert!(
            !rendered.contains(&format!("/* {marker} */")),
            "missing {marker}"
        );
    }
    assert!(ui_csp.contains("img-src 'self' data:"));
}

#[test]
fn admin_poll_preserves_edits_and_reports_update_errors_first() {
    let html = render_admin_html();
    assert!(html.contains("overflow-wrap:anywhere"));
    assert!(html.contains(
        "modal.open || promptBox.open || review.open || page === 'guide' || page === 'settings'"
    ));
    assert!(html.contains("main.contains(document.activeElement)"));
    let update = html
        .split("function utilityUpdateLabel(update)")
        .nth(1)
        .unwrap();
    let error = update
        .find("update.last_error || update.state === 'error'")
        .unwrap();
    let applying = update.find("utilityUpdateBusy === 'apply'").unwrap();
    assert!(error < applying);
    assert!(html.contains("update?.last_error || update?.state === 'error'"));
    assert!(html.contains("update?.state === 'up_to_date'"));
}

#[tokio::test]
async fn new_cloud_agent_has_an_isolated_view_only_link_and_stable_brand() {
    let (state, dir) = make_test_state();
    let old = state.policy.snapshot();
    let revision = old.revision();
    let (status, preset) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/preset",
        Some(json!({"preset":"screen"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(preset["tools"]["desktop_observe"], "read_only");
    assert_eq!(
        preset["tools"]
            .as_object()
            .unwrap()
            .values()
            .filter(|v| **v != "off")
            .count(),
        1
    );
    let (status,created) = call_admin(state.clone(),Method::POST,"/api/admin/agents",Some(json!({
        "name":"Research", "app_id":"gemini", "color":"#3186ff", "use_remote":true, "preset":"screen", "permissions":preset
    }))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["agent"]["app_id"], "gemini");
    assert_eq!(created["agent"]["use_remote"], true);
    assert_eq!(created["agent"]["permissions"], preset);
    assert!(state
        .policy
        .save_if_current(old, Some(&revision))
        .unwrap()
        .is_none());
    let saved = serde_json::to_value(state.policy.reload().unwrap()).unwrap();
    assert_eq!(saved["agents"][0]["app_id"], "gemini");
    assert_eq!(
        saved["agents"][0]["color"].as_str().unwrap().to_lowercase(),
        "#3186ff"
    );
    assert_eq!(saved["agents"][0]["permissions"], preset);
    let (status, _) = call_admin(
        state.clone(),
        Method::POST,
        "/api/admin/tunnel/install",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_dir_all(dir);
}

fn new_agent(state: &AppState, name: &str, preset: &str) -> crate::policy::AgentProfile {
    state
        .policy
        .create_agent(crate::policy::CreateAgentParams::new(name, preset))
        .unwrap()
}

pub(super) fn make_test_state() -> (Arc<AppState>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "mini_mcp_admin_test_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ext_bridge = crate::ext_bridge::ExtensionBridge::new();
    let pty = crate::shell::PtyManager::new();
    let policy = crate::policy::PolicyStore::load_from(dir.join("policy.json"));
    let updater = Arc::new(crate::updater::UpdateManager::new(
        policy.clone(),
        ext_bridge.clone(),
        pty.clone(),
        8790,
        Arc::new(tokio::sync::Notify::new()),
    ));
    let state = Arc::new(AppState {
        pty,
        rollbacks: crate::fs_ops::RollbackStore::new(),
        browser: crate::browser::BrowserEngine::with_extension(ext_bridge.clone()),
        ext_bridge,
        handoffs: crate::handoff::HandoffHub::new(),
        confirm_gate: crate::confirm_gate::ConfirmGate::new(),
        desktop: crate::desktop::CuaClient::new(),
        sysmon: crate::sysinfo_mod::SysMonitor::new(),
        metrics: crate::metrics::Metrics::new(),
        policy,
        updater,
        secret_path: "/mcp-primary-test".to_string(),
        oauth_upstream: None,
        http_client: reqwest::Client::new(),
    });
    (state, dir)
}

pub(super) async fn call_admin(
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
    let agent = new_agent(&state, "Scoped", "readonly");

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
    let agent = new_agent(&state, "Coder", "coder");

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

    let (st, bad_client) = call_admin(
        state.clone(),
        Method::GET,
        "/api/admin/mcp-config?client=invalid&target=primary",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let err_msg = bad_client["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("unknown client") && !err_msg.contains("--client"),
        "HTTP error must not leak CLI flag syntax: {err_msg}"
    );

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
        "updater",
        "port",
    ] {
        assert!(names.contains(&expected), "missing doctor check {expected}");
    }

    // Deleting the primary agent must be rejected with 400 Bad Request
    let (del_st, del_val) = call_admin(
        state.clone(),
        Method::DELETE,
        "/api/admin/agents/primary",
        None,
    )
    .await;
    assert_eq!(del_st, StatusCode::BAD_REQUEST);
    assert_eq!(del_val["ok"], json!(false));
    assert_eq!(del_val["error"], json!("Primary agent cannot be deleted"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_agent_patch_and_rotate_persist_changes() {
    let (state, dir) = make_test_state();
    let agent = new_agent(&state, "Alpha", "coder");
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

#[test]
fn resolve_cws_url_from_id_validates_chrome_web_store_ids() {
    assert_eq!(
        resolve_cws_url_from_id(Some("abcdefghijklmnopabcdefghijklmnop")),
        Some("https://chromewebstore.google.com/detail/abcdefghijklmnopabcdefghijklmnop".into())
    );
    assert_eq!(
        resolve_cws_url_from_id(Some("  ponmlkjihgfedcbaponmlkjihgfedcba  ")),
        Some("https://chromewebstore.google.com/detail/ponmlkjihgfedcbaponmlkjihgfedcba".into())
    );
    for invalid in [
        None,
        Some(""),
        Some("   "),
        Some("abcdefghijklmnopabcdefghijklmno"),   // 31 chars
        Some("abcdefghijklmnopabcdefghijklmnopa"), // 33 chars
        Some("Abcdefghijklmnopabcdefghijklmnop"),  // uppercase
        Some("qbcdefghijklmnopabcdefghijklmnop"),  // out of a..=p range
        Some("0bcdefghijklmnopabcdefghijklmnop"),  // digit
        Some("abcdefghijklmno/abcdefghijklmnop"),  // slash
    ] {
        assert_eq!(
            resolve_cws_url_from_id(invalid),
            None,
            "expected None for {invalid:?}"
        );
    }
}

#[test]
fn admin_portal_ux_shortcuts_visibility_polling_and_csp_integrity() {
    let html = render_admin_html();

    // Zero-waste visibility-aware background polling
    assert!(html.contains("function startPolling()"));
    assert!(html.contains("function stopPolling()"));
    assert!(html.contains("document.addEventListener('visibilitychange'"));
    assert!(html.contains("stopPolling();"));
    assert!(html.contains("startPolling();"));

    // Power-user keyboard shortcuts (/ to focus search, Escape to clear)
    assert!(html.contains("function isEditableElement(el)"));
    assert!(html.contains("event.key !== '/'"));
    assert!(html.contains("document.querySelector('dialog[open]')"));
    assert!(html.contains("input[type=\"search\"]:not(:disabled):not([hidden])"));
    assert!(html.contains("event.key === 'Escape' && target?.matches?.('input[type=\"search\"]')"));
    assert!(html.contains("placeholder=\"Find an agent… (/)\""));

    // Tactile button polish gated on prefers-reduced-motion: no-preference
    assert!(html.contains("@media (prefers-reduced-motion: no-preference)"));
    assert!(html.contains(".btn:active:not(:disabled) { transform:scale(0.98) }"));

    // CSP hash integrity & zero inline event handlers (onclick=, onchange=, etc.)
    let ui_resp = AdminResponse::ui_bundle(&HeaderMap::new(), false).into_http_response();
    let ui_csp = ui_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ui_csp.contains("script-src 'sha256-"));
    assert!(!ui_csp.contains("'unsafe-inline'") || ui_csp.contains("style-src"));
    for forbidden in [
        "onclick=",
        "onchange=",
        "oninput=",
        "onkeydown=",
        "onload=",
        "onerror=",
    ] {
        assert!(
            !html.to_ascii_lowercase().contains(forbidden),
            "admin UI HTML must not contain inline handler {forbidden}"
        );
    }

    // Chrome extension popup UX & MV3 CSP checks
    let popup_html = include_str!("../../extension/popup.html");
    let popup_js = include_str!("../../extension/popup.js");
    for forbidden in [
        "onclick=",
        "onchange=",
        "oninput=",
        "onkeydown=",
        "onload=",
        "onerror=",
    ] {
        assert!(
            !popup_html.to_ascii_lowercase().contains(forbidden),
            "extension/popup.html must not contain inline handler {forbidden}"
        );
    }
    assert!(popup_html.contains("id=\"copy-url\""));
    assert!(popup_html.contains("id=\"status-hint\""));
    assert!(popup_html.contains("@media (prefers-reduced-motion: no-preference)"));
    assert!(popup_html.contains("button:active:not(:disabled) { transform: scale(0.98); }"));
    assert!(popup_js.contains("document.addEventListener(\"visibilitychange\""));
    assert!(popup_js.contains("navigator.clipboard.writeText(url)"));
    assert!(popup_js.contains("Check that computer-use-mini is running on"));
    assert!(popup_js.contains("\"Saving...\""));
    assert!(popup_js.contains("\"Saved\""));
    assert!(popup_js.contains("\"Reconnecting...\""));
}

#[test]
fn admin_console_and_activity_ux_shortcuts_copy_wiring_and_csp_integrity() {
    let html = render_admin_html();

    // Console 1-click Copy Result button + clipboard fallback + instant "Copied" feedback
    assert!(html.contains("data-console-copy"));
    assert!(html.contains("Copy Result"));
    assert!(html.contains("function copyTextWithFeedback("));
    assert!(html.contains("navigator.clipboard?.writeText"));
    assert!(html.contains("labelEl.textContent = 'Copied'"));

    // Console & dialog Ctrl/Cmd+Enter run/submit shortcut
    assert!(html.contains("!(event.ctrlKey || event.metaKey) || event.key !== 'Enter'"));
    assert!(html.contains("target?.tagName === 'TEXTAREA'"));
    assert!(html.contains(".console-row:not(.console-head)"));

    // Activity 1-click Copy details, Escape clear-filters, and crisp filtered empty-state guidance
    assert!(html.contains("data-activity-copy"));
    assert!(html.contains("Copy details"));
    assert!(html.contains("function activityFilterSummary()"));
    assert!(html.contains("Clear filters or press Escape to view all"));
    assert!(html.contains("event.key !== 'Escape' || page !== 'activity'"));

    // CSP hash integrity & zero inline event handlers across assembled Admin UI HTML
    let ui_resp = AdminResponse::ui_bundle(&HeaderMap::new(), false).into_http_response();
    let ui_csp = ui_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ui_csp.contains("script-src 'sha256-"));
    assert!(ui_csp.contains("frame-ancestors 'none'"));
    let lower = html.to_ascii_lowercase();
    for forbidden in [
        "onclick=",
        "onchange=",
        "oninput=",
        "onsubmit=",
        "onload=",
        "onerror=",
    ] {
        assert!(
            !lower.contains(forbidden),
            "admin UI HTML must not contain inline handler {forbidden}"
        );
    }
}

#[test]
fn admin_ui_theme_switch_touch_targets_and_copy_feedback_wiring() {
    let portal_js = include_str!("portal.js");
    let toggle_pos = portal_js
        .find("const dark = root.classList.toggle('dark');")
        .expect("theme toggle must exist in portal.js");
    let flush_pos = portal_js[toggle_pos..]
        .find("void root.offsetWidth;")
        .expect("portal.js must flush layout after toggling dark class");
    assert!(flush_pos > 0);
    assert!(
        portal_js.contains(
            "requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('theme-switching')))"
        ),
        "portal.js must remove theme-switching in a double rAF"
    );
    assert!(portal_js.contains("async function copyWithInlineFeedback("));
    assert!(portal_js.contains("'Copied'"));
    assert!(portal_js.contains("'Select & copy'"));

    let portal_css = include_str!("portal.css");
    assert!(
        portal_css.contains("#system .btn { min-width:36px; min-height:36px;"),
        "portal.css must set min-width:36px on #system .btn"
    );
    assert!(
        portal_css.contains("#system .btn { min-width:44px; min-height:44px }"),
        "portal.css must set 44px mobile/touch targets on #system .btn"
    );

    let util_settings_js = include_str!("utilities_settings.js");
    assert!(
        util_settings_js.contains("copyWithInlineFeedback(S.extension_dir, button"),
        "utilities_settings.js must wire inline copy feedback for util-copy-extension"
    );
}

#[test]
fn admin_ui_csp_hash_normalizes_crlf_and_cr_line_endings() {
    let lf =
        "<!doctype html><html><body><script>\nconst a = 1;\nconst b = 2;\n</script></body></html>";
    let crlf = "<!doctype html><html><body><script>\r\nconst a = 1;\r\nconst b = 2;\r\n</script></body></html>";
    let cr =
        "<!doctype html><html><body><script>\rconst a = 1;\rconst b = 2;\r</script></body></html>";

    let csp_lf = super::http::build_ui_csp(lf);
    let csp_crlf = super::http::build_ui_csp(crlf);
    let csp_cr = super::http::build_ui_csp(cr);

    assert!(
        csp_lf.contains("script-src 'sha256-"),
        "expected sha256 CSP, got: {csp_lf}"
    );
    assert_eq!(
        csp_crlf, csp_lf,
        "WHATWG HTML5 input preprocessing normalizes CRLF to LF before CSP hashing"
    );
    assert_eq!(
        csp_cr, csp_lf,
        "WHATWG HTML5 input preprocessing normalizes bare CR to LF before CSP hashing"
    );
}

#[test]
fn admin_ui_render_html_contains_no_carriage_returns_and_matches_lf_csp() {
    let html = render_admin_html();
    assert!(
        !html.contains('\r'),
        "rendered Admin UI HTML must be LF-only (no CR/CRLF bytes)"
    );
    let start = html.find("<script>").expect("inline <script> tag") + "<script>".len();
    let end = html[start..]
        .find("</script>")
        .expect("closing </script> tag")
        + start;
    let script_body = &html[start..end];
    let digest = crate::updater::github::sha256_bytes(script_body.as_bytes());
    let expected_hash = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, digest);

    let ui_resp = AdminResponse::ui_bundle(&HeaderMap::new(), false).into_http_response();
    let ui_csp = ui_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        ui_csp.contains(&format!("script-src 'sha256-{expected_hash}'")),
        "CSP header {ui_csp} must match LF-normalized inline script SHA-256 {expected_hash}"
    );
}
