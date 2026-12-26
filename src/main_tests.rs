use super::*;
use std::fs;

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

struct MainIoTestDir {
    path: std::path::PathBuf,
}

impl MainIoTestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "mini-mcpd-main-io-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&path).expect("create MainIoTestDir");
        Self { path }
    }
}

impl Drop for MainIoTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
#[test]
fn secret_path_rejects_symlink_url_and_persisted_files() {
    use std::os::unix::fs::symlink;

    let td = MainIoTestDir::new("symlink");
    let target_url = td.path.join("real-url.txt");
    fs::write(
        &target_url,
        "https://evil.example/mcp-attacker-url-secret\n",
    )
    .unwrap();
    let link_url = td.path.join("mcp-url.txt");
    symlink(&target_url, &link_url).unwrap();

    let target_secret = td.path.join("real-secret");
    fs::write(&target_secret, "/mcp-attacker-persisted-secret\n").unwrap();
    let link_secret = td.path.join("secret-path");
    symlink(&target_secret, &link_secret).unwrap();

    let resolved = read_secret_path_from(None, &link_url, &link_secret);
    assert_ne!(
        resolved, "/mcp-attacker-url-secret",
        "must never follow symlink url_file"
    );
    assert_ne!(
        resolved, "/mcp-attacker-persisted-secret",
        "must never follow symlink persisted_secret_file"
    );
    assert!(resolved.starts_with("/mcp-") && resolved.len() >= 48);
    // Symlink target must remain untouched
    assert_eq!(
        fs::read_to_string(&target_secret).unwrap(),
        "/mcp-attacker-persisted-secret\n"
    );
}

#[test]
fn secret_path_rejects_oversized_url_and_persisted_files() {
    let td = MainIoTestDir::new("oversized");
    let url_file = td.path.join("mcp-url.txt");
    let persisted = td.path.join("secret-path");

    // 16 KiB + 1 byte url_file must be rejected
    let mut big_url = "https://mini.example.com/mcp-oversized-url-secret".to_string();
    big_url.push_str(&" ".repeat(16 * 1024 + 1 - big_url.len()));
    assert_eq!(big_url.len(), 16 * 1024 + 1);
    fs::write(&url_file, &big_url).unwrap();

    // 16 KiB + 1 byte persisted secret must also be rejected
    let mut big_secret = "/mcp-oversized-persisted-secret".to_string();
    big_secret.push_str(&" ".repeat(16 * 1024 + 1 - big_secret.len()));
    assert_eq!(big_secret.len(), 16 * 1024 + 1);
    fs::write(&persisted, &big_secret).unwrap();

    let resolved = read_secret_path_from(None, &url_file, &persisted);
    assert_ne!(resolved, "/mcp-oversized-url-secret");
    assert_ne!(resolved, "/mcp-oversized-persisted-secret");
    assert!(resolved.starts_with("/mcp-") && resolved.len() >= 48);
}

#[test]
fn persist_secret_path_atomic_refuses_existing_symlink_and_directory() {
    let td = MainIoTestDir::new("persist-refuse");

    let dir_target = td.path.join("dir-target");
    fs::create_dir_all(&dir_target).unwrap();
    let err_dir = persist_secret_path_atomic(&dir_target, "/mcp-new-secret")
        .expect_err("must refuse overwriting directory");
    assert_eq!(err_dir.kind(), std::io::ErrorKind::InvalidInput);

    // Overwriting an existing regular file succeeds atomically
    let regular = td.path.join("regular-secret");
    fs::write(
        &regular,
        "/mcp-old-secret
",
    )
    .unwrap();
    persist_secret_path_atomic(&regular, "/mcp-updated-secret").unwrap();
    assert_eq!(
        fs::read_to_string(&regular).unwrap(),
        "/mcp-updated-secret
"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let mode = fs::metadata(&regular).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let target = td.path.join("real-target");
        fs::write(&target, "original").unwrap();
        let link = td.path.join("secret-link");
        symlink(&target, &link).unwrap();

        let err = persist_secret_path_atomic(&link, "/mcp-new-secret")
            .expect_err("must refuse overwriting existing symlink");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");

        let dangling = td.path.join("dangling-link");
        symlink(td.path.join("does-not-exist"), &dangling).unwrap();
        let err_dangling = persist_secret_path_atomic(&dangling, "/mcp-new-secret")
            .expect_err("must refuse overwriting dangling symlink");
        assert_eq!(err_dangling.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[test]
fn secret_path_accepts_exact_16_kib_boundary_and_rejects_16_kib_plus_1() {
    let td = MainIoTestDir::new("boundary-16k");
    let url_file = td.path.join("mcp-url.txt");
    let persisted = td.path.join("secret-path");

    // Exact MAX_SECRET_FILE_BYTES (16 KiB) must be accepted
    let prefix = "https://mini.example.com/mcp-exact-boundary";
    let exact = format!(
        "{prefix}{}",
        " ".repeat(MAX_SECRET_FILE_BYTES as usize - prefix.len())
    );
    assert_eq!(exact.len() as u64, MAX_SECRET_FILE_BYTES);
    fs::write(&url_file, &exact).unwrap();
    assert_eq!(
        read_secret_path_from(None, &url_file, &persisted),
        "/mcp-exact-boundary"
    );

    // MAX_SECRET_FILE_BYTES + 1 must be rejected
    let over = format!("{exact} ");
    assert_eq!(over.len() as u64, MAX_SECRET_FILE_BYTES + 1);
    fs::write(&url_file, &over).unwrap();
    let fallback = read_secret_path_from(None, &url_file, &persisted);
    assert_ne!(fallback, "/mcp-exact-boundary");
    assert!(fallback.starts_with("/mcp-") && fallback.len() >= 48);
}

#[cfg(unix)]
#[test]
fn secret_path_rejects_unix_fifo_without_blocking() {
    let td = MainIoTestDir::new("fifo");
    let fifo_url = td.path.join("mcp-url.fifo");
    let fifo_secret = td.path.join("secret.fifo");
    for p in [&fifo_url, &fifo_secret] {
        let status = std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed for {}", p.display());
    }

    let started = std::time::Instant::now();
    let resolved = read_secret_path_from(None, &fifo_url, &fifo_secret);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "reading FIFO must never block"
    );
    assert!(resolved.starts_with("/mcp-") && resolved.len() >= 48);
}

#[test]
fn resolve_base_url_from_rejects_symlink_fifo_and_oversized_url_file() {
    let td = MainIoTestDir::new("base-url");
    let url_file = td.path.join("mcp-url.txt");

    // Valid regular file works
    fs::write(&url_file, "https://good.example.com/mcp-token\n").unwrap();
    assert_eq!(
        resolve_base_url_from(None, &url_file, "127.0.0.1", 8790),
        "https://good.example.com"
    );

    // Oversized (16 KiB + 1) falls back to local bind URL
    let prefix = "https://big.example.com/mcp-token";
    let over = format!(
        "{prefix}{}",
        " ".repeat(MAX_SECRET_FILE_BYTES as usize + 1 - prefix.len())
    );
    fs::write(&url_file, &over).unwrap();
    assert_eq!(
        resolve_base_url_from(None, &url_file, "127.0.0.1", 8790),
        "http://127.0.0.1:8790"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real = td.path.join("real-base.txt");
        fs::write(&real, "https://evil.example.com/mcp-token\n").unwrap();
        let link = td.path.join("link-base.txt");
        symlink(&real, &link).unwrap();
        assert_eq!(
            resolve_base_url_from(None, &link, "127.0.0.1", 8790),
            "http://127.0.0.1:8790"
        );

        let fifo = td.path.join("base.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success());
        let started = std::time::Instant::now();
        assert_eq!(
            resolve_base_url_from(None, &fifo, "127.0.0.1", 8790),
            "http://127.0.0.1:8790"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn read_icon_file_safe_enforces_size_and_regular_file_invariants() {
    let td = MainIoTestDir::new("icon");

    // Exact 512 KiB is accepted
    let exact_icon = td.path.join("exact.png");
    let exact_bytes = vec![0x89u8; MAX_ICON_FILE_BYTES as usize];
    fs::write(&exact_icon, &exact_bytes).unwrap();
    assert_eq!(
        read_icon_file_safe(&exact_icon).map(|b| b.len()),
        Some(MAX_ICON_FILE_BYTES as usize)
    );

    // 512 KiB + 1 is rejected
    let over_icon = td.path.join("over.png");
    let over_bytes = vec![0x89u8; MAX_ICON_FILE_BYTES as usize + 1];
    fs::write(&over_icon, &over_bytes).unwrap();
    assert!(read_icon_file_safe(&over_icon).is_none());

    // Directory is rejected
    let dir_icon = td.path.join("dir.png");
    fs::create_dir_all(&dir_icon).unwrap();
    assert!(read_icon_file_safe(&dir_icon).is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_icon = td.path.join("link.png");
        symlink(&exact_icon, &link_icon).unwrap();
        assert!(read_icon_file_safe(&link_icon).is_none());

        let fifo_icon = td.path.join("icon.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_icon)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success());
        let started = std::time::Instant::now();
        assert!(read_icon_file_safe(&fifo_icon).is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn read_secret_path_from_rejects_dangling_symlink_and_invalid_utf8() {
    let td = MainIoTestDir::new("invalid-utf8");
    let url_file = td.path.join("bad-utf8.txt");
    fs::write(&url_file, [0xffu8, 0xfe, 0xfd]).unwrap();
    let persisted = td.path.join("persisted-bad-utf8");
    fs::write(&persisted, [0xffu8, 0xfe, 0xfd]).unwrap();

    // Invalid UTF-8 in both files falls back to freshly generated secret (and overwrites regular persisted file)
    let resolved = read_secret_path_from(None, &url_file, &persisted);
    assert!(resolved.starts_with("/mcp-") && resolved.len() >= 48);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dangling_url = td.path.join("dangling-url");
        let dangling_secret = td.path.join("dangling-secret");
        symlink(td.path.join("missing-1"), &dangling_url).unwrap();
        symlink(td.path.join("missing-2"), &dangling_secret).unwrap();

        let ephemeral = read_secret_path_from(None, &dangling_url, &dangling_secret);
        assert!(ephemeral.starts_with("/mcp-") && ephemeral.len() >= 48);
        assert!(
            fs::symlink_metadata(&dangling_secret)
                .unwrap()
                .file_type()
                .is_symlink(),
            "dangling symlink must not be clobbered"
        );
    }
}

#[test]
fn secret_files_preflight_blocks_symlink_and_invalid_without_leaking_secret() {
    let td = MainIoTestDir::new("preflight-secret");
    let url_file = td.path.join("mcp-url.txt");
    let persisted = td.path.join("secret-path");

    // Fresh install (neither file exists) passes cleanly.
    let fresh = crate::secret_io::check_secret_files_preflight(&url_file, &persisted)
        .expect("fresh install should pass preflight");
    assert!(fresh.warnings.is_empty());

    // Invalid/malformed mcp-url.txt fails closed without leaking file contents.
    fs::write(&url_file, "not-a-valid-url-super-secret-token-xyz\n").unwrap();
    let err = crate::secret_io::check_secret_files_preflight(&url_file, &persisted)
        .expect_err("malformed mcp-url.txt must block update before restart");
    assert!(err.contains("Aborting update before restart"));
    assert!(!err.contains("super-secret-token-xyz"));

    // Oversized mcp-url.txt fails closed.
    let big = format!(
        "https://mini.example.com/mcp-big{}",
        " ".repeat(MAX_SECRET_FILE_BYTES as usize)
    );
    fs::write(&url_file, big).unwrap();
    let err_big = crate::secret_io::check_secret_files_preflight(&url_file, &persisted)
        .expect_err("oversized mcp-url.txt must block update before restart");
    assert!(err_big.contains("exceeds"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_target = td.path.join("real-url.txt");
        fs::write(
            &real_target,
            "https://mini.example.com/mcp-live-secret-999\n",
        )
        .unwrap();
        let _ = fs::remove_file(&url_file);
        symlink(&real_target, &url_file).unwrap();

        let err_sym = crate::secret_io::check_secret_files_preflight(&url_file, &persisted)
            .expect_err("symlinked mcp-url.txt must block update before restart");
        assert!(err_sym.contains("symlink"));
        assert!(!err_sym.contains("mcp-live-secret-999"));
    }
}

#[test]
fn secret_files_audit_warns_on_divergence_and_passes_clean_regular_files() {
    let td = MainIoTestDir::new("audit-secret");
    let url_file = td.path.join("mcp-url.txt");
    let persisted = td.path.join("secret-path");

    fs::write(&url_file, "https://mini.example.com/mcp-alpha-secret-111\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&url_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let ok = crate::secret_io::audit_secret_files(&url_file, &persisted)
        .expect("0600 regular mcp-url.txt must pass");
    assert!(
        ok.warnings.is_empty(),
        "unexpected warnings: {:?}",
        ok.warnings
    );

    // Divergent secret-path produces a warning without leaking either secret.
    fs::write(&persisted, "/mcp-beta-secret-222\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&persisted, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let div = crate::secret_io::audit_secret_files(&url_file, &persisted)
        .expect("valid regular files with drift should warn, not fail");
    assert_eq!(div.warnings.len(), 1);
    assert!(div.warnings[0].contains("different secret paths"));
    assert!(!div.warnings[0].contains("mcp-alpha-secret-111"));
    assert!(!div.warnings[0].contains("mcp-beta-secret-222"));
}

#[tokio::test]
async fn batch_tools_call_enforces_top_level_confirm_gate_lockout() {
    let (state, dir) = make_oauth_test_state(None);
    let hub = state.handoffs.clone();
    let gate_task = tokio::spawn(async move {
        let _ = hub
            .request_confirm_gate("agent-1", "shell_exec", "test confirm gate", None, true)
            .await;
    });

    for _ in 0..200 {
        if state.handoffs.has_pending_confirm_gate() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        state.handoffs.has_pending_confirm_gate(),
        "confirm gate must be pending before testing batch lockout"
    );

    let perms = policy::PermissionSet::from_preset("full");

    // Mixed read + mutating batches must fail closed at the top level before any sub-step runs.
    for locked_calls in [
        serde_json::json!([
            {"tool": "about_this_machine"},
            {"tool": "shell_exec", "args": {"command": "echo hi"}}
        ]),
        serde_json::json!([
            {"tool": "about_this_machine"},
            {"tool": "browser_tabs", "args": {"action": "navigate", "url": "https://example.com"}}
        ]),
        serde_json::json!([
            {"tool": "about_this_machine"},
            {"tool": "desktop_clipboard", "args": {"action": "write", "text": "x"}}
        ]),
        serde_json::json!([
            {"tool": "about_this_machine"},
            {"tool": "desktop_advanced", "args": {"op": "run_script", "script": "echo hi"}}
        ]),
    ] {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "batch",
                "arguments": { "calls": locked_calls }
            }
        });
        let resp = mcp::handle_rpc_for_agent(&state, &perms, Some("agent-1"), req)
            .await
            .expect("tools/call must return a JSON-RPC response");
        let result = &resp["result"];
        assert_eq!(
            result["isError"], true,
            "locked batch must return isError=true: {resp}"
        );
        let text = result["content"][0]["text"]
            .as_str()
            .expect("locked batch must include JSON text payload");
        let payload: serde_json::Value =
            serde_json::from_str(text).expect("locked batch payload must be valid JSON");
        assert_eq!(payload["blocked"], true, "expected blocked=true: {payload}");
        assert_eq!(
            payload["confirm_gate_locked"], true,
            "expected top-level confirm_gate_locked=true before sub-step execution: {payload}"
        );
        assert_eq!(payload["tool"], "batch");
    }

    // Purely read-only batch remains allowed while a Confirm Gate is pending.
    let ro_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "batch",
            "arguments": {
                "calls": [
                    {"tool": "about_this_machine"}
                ]
            }
        }
    });
    let ro_resp = mcp::handle_rpc_for_agent(&state, &perms, Some("agent-1"), ro_req)
        .await
        .expect("read-only batch must return a JSON-RPC response");
    assert_eq!(
        ro_resp["result"]["isError"], false,
        "purely read-only batch should remain unlocked: {ro_resp}"
    );
    let ro_text = ro_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("read-only batch must include text payload");
    let ro_payload: serde_json::Value =
        serde_json::from_str(ro_text).expect("read-only batch payload must be valid JSON");
    assert_eq!(ro_payload["batch_results"][0]["ok"], true);

    for pending in state.handoffs.list_pending() {
        let _ = state.handoffs.resolve_with_attestation(
            &pending.id,
            false,
            None,
            &confirm_gate::ConfirmAttestation::default(),
            &state.confirm_gate,
        );
    }
    let _ = gate_task.await;
    let _ = fs::remove_dir_all(&dir);
}
