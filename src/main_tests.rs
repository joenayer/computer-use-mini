use super::*;

#[test]
fn read_secret_path_from_generates_persists_and_reloads_without_staging_fallback() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-secret-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let legacy = dir.join("missing-mcp-url.txt");
    let persisted = dir.join("config").join("secret-path");

    // When env and legacy are missing, generates a high-entropy path and persists it
    let first = read_secret_path_from(None, &legacy, &persisted);
    assert_ne!(first, "/mcp-staging");
    assert!(first.starts_with("/mcp-"));
    assert!(first.len() >= 48);
    assert!(persisted.is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&persisted).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "persisted secret-path must be 0600 on Unix");
    }

    // Subsequent runs reload the exact same persisted secret path
    let second = read_secret_path_from(None, &legacy, &persisted);
    assert_eq!(second, first);

    // Explicit env var takes precedence
    let from_env = read_secret_path_from(Some("custom-secret/"), &legacy, &persisted);
    assert_eq!(from_env, "/custom-secret");

    // Legacy file takes precedence over persisted file when present
    fs::write(&legacy, "https://mini.example.com/mcp-legacy-token\n").unwrap();
    let from_legacy = read_secret_path_from(None, &legacy, &persisted);
    assert_eq!(from_legacy, "/mcp-legacy-token");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn split_and_normalize_secret_path_handles_edge_cases() {
    assert_eq!(
        split_capability_url("https://mini.example.com/mcp-abc123/"),
        Some((
            "https://mini.example.com".to_string(),
            "/mcp-abc123".to_string()
        ))
    );
    assert_eq!(
        split_capability_url("https://mini.example.com/prefix/mcp-abc123"),
        Some((
            "https://mini.example.com/prefix".to_string(),
            "/mcp-abc123".to_string()
        ))
    );
    // Must never split inside `https://` when no path segment exists.
    assert_eq!(split_capability_url("https://mini.example.com"), None);
    assert_eq!(split_capability_url("https://mini.example.com/"), None);
    assert_eq!(split_capability_url("ftp://mini.example.com/mcp"), None);

    assert_eq!(
        normalize_secret_path("  mcp-xyz/ "),
        Some("/mcp-xyz".into())
    );
    assert_eq!(normalize_secret_path("/mcp-xyz/"), Some("/mcp-xyz".into()));
    assert_eq!(normalize_secret_path("   "), None);
    assert_eq!(normalize_secret_path("/"), None);

    assert_eq!(format_client_host("0.0.0.0"), "127.0.0.1");
    assert_eq!(format_client_host("::"), "[::1]");
    assert_eq!(format_client_host("::1"), "[::1]");
    assert_eq!(format_client_host("127.0.0.1"), "127.0.0.1");
}

#[test]
fn ws_ext_enforces_exact_port_origins_token_and_blocks_cswsh_and_proxies() {
    let local_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let remote_peer: SocketAddr = "192.168.1.50:54321".parse().unwrap();
    let port = 8790u16;

    let mut base = HeaderMap::new();
    base.insert("host", HeaderValue::from_static("127.0.0.1:8790"));

    // Direct local connection with no Origin (native/test client)
    assert!(is_allowed_ws_ext_request(&base, Some(local_peer), port, None, None).is_ok());
    // Remote TCP peer rejected even with localhost Host header
    assert_eq!(
        is_allowed_ws_ext_request(&base, Some(remote_peer), port, None, None),
        Err("non_loopback_peer")
    );

    // Chrome & Firefox extension origins allowed
    for ext_origin in [
        "chrome-extension://abcdefghijklmnop",
        "moz-extension://1234-5678",
    ] {
        let mut h = base.clone();
        h.insert("origin", HeaderValue::from_str(ext_origin).unwrap());
        assert!(
            is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None).is_ok(),
            "extension origin '{ext_origin}' must be allowed"
        );
    }

    // Exact listen-port localhost origins allowed
    for ok_origin in [
        "http://127.0.0.1:8790",
        "https://127.0.0.1:8790",
        "http://localhost:8790",
        "https://localhost:8790",
    ] {
        let mut h = base.clone();
        h.insert("origin", HeaderValue::from_str(ok_origin).unwrap());
        assert!(
            is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None).is_ok(),
            "exact local origin '{ok_origin}' must be allowed"
        );
    }

    // Cross-site, wrong-port localhost, and malformed origins blocked
    for evil in [
        "https://evil.com",
        "http://localhost.evil.com",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost",
        "http://127.0.0.1:8790/path",
        "null",
        "",
        "http://192.168.1.5:8790",
    ] {
        let mut h = base.clone();
        h.insert("origin", HeaderValue::from_str(evil).unwrap());
        assert!(
            is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None).is_err(),
            "origin '{evil}' must be rejected"
        );
    }

    // Proxy headers rejected
    for proxy_hdr in [
        "x-forwarded-for",
        "x-forwarded-host",
        "forwarded",
        "cf-connecting-ip",
        "via",
    ] {
        let mut h = base.clone();
        h.insert(proxy_hdr, HeaderValue::from_static("1.2.3.4"));
        assert!(
            is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None).is_err(),
            "proxy header '{proxy_hdr}' must be rejected"
        );
    }

    // Optional MINI_MCP_EXT_TOKEN enforcement via ?token= or Sec-WebSocket-Protocol
    let secret = Some("ext-secret-99");
    assert_eq!(
        is_allowed_ws_ext_request(&base, Some(local_peer), port, None, secret),
        Err("invalid_ext_token")
    );
    assert_eq!(
        is_allowed_ws_ext_request(&base, Some(local_peer), port, Some("token=wrong"), secret),
        Err("invalid_ext_token")
    );
    assert!(is_allowed_ws_ext_request(
        &base,
        Some(local_peer),
        port,
        Some("foo=1&token=ext-secret-99"),
        secret
    )
    .is_ok());

    let mut proto_ok = base.clone();
    proto_ok.insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("mini-mcp, ext-secret-99"),
    );
    assert!(is_allowed_ws_ext_request(&proto_ok, Some(local_peer), port, None, secret).is_ok());

    let mut proto_bad = base.clone();
    proto_bad.insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("mini-mcp, wrong-token"),
    );
    assert!(is_allowed_ws_ext_request(&proto_bad, Some(local_peer), port, None, secret).is_err());
}

#[tokio::test]
async fn read_body_bounded_enforces_limit_with_413() {
    let small = Body::from(vec![b'a'; 1024]);
    let bytes = read_body_bounded(small).await.expect("small body ok");
    assert_eq!(bytes.len(), 1024);

    let oversized = Body::from(vec![b'a'; MAX_BODY_BYTES + 1]);
    let err_resp = read_body_bounded(oversized)
        .await
        .expect_err("oversized body must fail");
    assert_eq!(err_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        err_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
}

#[test]
fn version_parity_across_manifests() {
    let pkg = env!("CARGO_PKG_VERSION");
    let server_json: serde_json::Value =
        serde_json::from_str(include_str!("../server.json")).expect("valid server.json");
    let ext_manifest: serde_json::Value =
        serde_json::from_str(include_str!("../extension/manifest.json"))
            .expect("valid extension/manifest.json");
    assert_eq!(
        server_json["version"].as_str(),
        Some(pkg),
        "server.json version must match Cargo.toml ({pkg})"
    );
    assert_eq!(
        ext_manifest["version"].as_str(),
        Some(pkg),
        "extension/manifest.json version must match Cargo.toml ({pkg})"
    );
}

fn make_oauth_test_state(upstream: Option<String>) -> (mcp::AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-oauth-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    let ext_bridge = ext_bridge::ExtensionBridge::new();
    let pty = shell::PtyManager::new();
    let policy = policy::PolicyStore::load_from(dir.join("policy.json"));
    let updater = Arc::new(updater::UpdateManager::new(
        policy.clone(),
        ext_bridge.clone(),
        pty.clone(),
        DEFAULT_MCP_PORT,
        Arc::new(tokio::sync::Notify::new()),
    ));
    let state = mcp::AppState {
        pty,
        rollbacks: fs_ops::RollbackStore::new(),
        browser: browser::BrowserEngine::with_extension(ext_bridge.clone()),
        ext_bridge,
        handoffs: handoff::HandoffHub::new(),
        confirm_gate: confirm_gate::ConfirmGate::new(),
        desktop: desktop::CuaClient::new(),
        sysmon: sysinfo_mod::SysMonitor::new(),
        metrics: metrics::Metrics::new(),
        policy,
        updater,
        secret_path: "/mcp-oauth-test".to_string(),
        oauth_upstream: upstream,
        http_client: reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap(),
    };
    (state, dir)
}

#[tokio::test]
async fn proxy_to_oauth_redacts_upstream_errors_and_sets_security_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Unreachable upstream must return 502 with sanitized body (no internal URL/port) and nosniff
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_url = format!("http://127.0.0.1:{dead_port}");
    let (state, dir) = make_oauth_test_state(Some(dead_url.clone()));
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-authorization-server")
        .body(Body::empty())
        .unwrap();
    let resp = proxy_to_oauth(&state, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        resp.headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(
        !text.contains("127.0.0.1") && !text.contains(&dead_port.to_string()),
        "502 body must not leak internal upstream URL/port: {text}"
    );
    let _ = fs::remove_dir_all(&dir);

    // 2. Successful upstream gets nosniff + DENY and defaults cache-control to no-store unless set
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        for (cc_hdr, payload) in [
            ("", r#"{"issuer":"ok"}"#),
            (
                "Cache-Control: public, max-age=60\r\n",
                r#"{"cached":true}"#,
            ),
        ] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: uvicorn\r\nX-Powered-By: FastAPI\r\n{cc_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = sock.write_all(raw.as_bytes()).await;
        }
    });

    let (state2, dir2) = make_oauth_test_state(Some(format!("http://127.0.0.1:{port}")));
    let r_unmatched = proxy_to_oauth(
        &state2,
        Request::builder()
            .uri("/not-oauth")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r_unmatched.status(), StatusCode::NOT_FOUND);

    let r1 = proxy_to_oauth(
        &state2,
        Request::builder()
            .uri("/token")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(r1.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(r1.headers().get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(r1.headers().get("cache-control").unwrap(), "no-store");
    assert!(
        r1.headers().get("server").is_none(),
        "upstream server header must be stripped"
    );
    assert!(
        r1.headers().get("x-powered-by").is_none(),
        "upstream x-powered-by header must be stripped"
    );

    let r2 = proxy_to_oauth(
        &state2,
        Request::builder()
            .uri("/auth/callback")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        r2.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(r2.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(r2.headers().get("referrer-policy").unwrap(), "no-referrer");
    assert!(r2.headers().get("server").is_none());
    assert!(r2.headers().get("x-powered-by").is_none());
    assert_eq!(
        r2.headers().get("cache-control").unwrap(),
        "public, max-age=60"
    );

    let _ = srv.await;
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn with_security_headers_sets_referrer_policy_and_core_headers() {
    let resp = with_security_headers((StatusCode::OK, "ok").into_response());
    let h = resp.headers();
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(h.get("cache-control").unwrap(), "no-store");
    assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
}
