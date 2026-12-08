use super::*;

#[test]
fn secret_path_matching_is_exact_and_collision_free() {
    assert!(policy::path_matches_ct("/s3cr3t", "/s3cr3t"));
    assert!(policy::path_matches_ct("/s3cr3t/", "/s3cr3t"));
    assert!(policy::path_matches_ct("/s3cr3t/mcp", "/s3cr3t"));
    assert!(!policy::path_matches_ct("/s3cr3t2", "/s3cr3t"));
    assert!(!policy::path_matches_ct("/s3cr3", "/s3cr3t"));
    assert!(!policy::path_matches_ct("/mcp", "/s3cr3t"));
}

#[test]
fn read_secret_path_from_generates_persists_and_reloads_without_staging_fallback() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-secret-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let legacy = dir.join("missing-gemini-url.txt");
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
    assert!(is_allowed_ws_ext_request(
        &base,
        Some(local_peer),
        port,
        None,
        None
    ));
    // Remote TCP peer rejected even with localhost Host header
    assert!(!is_allowed_ws_ext_request(
        &base,
        Some(remote_peer),
        port,
        None,
        None
    ));

    // Chrome & Firefox extension origins allowed
    for ext_origin in [
        "chrome-extension://abcdefghijklmnop",
        "moz-extension://1234-5678",
    ] {
        let mut h = base.clone();
        h.insert("origin", HeaderValue::from_str(ext_origin).unwrap());
        assert!(
            is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None),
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
            is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None),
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
            !is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None),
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
            !is_allowed_ws_ext_request(&h, Some(local_peer), port, None, None),
            "proxy header '{proxy_hdr}' must be rejected"
        );
    }

    // Optional MINI_MCP_EXT_TOKEN enforcement via ?token= or Sec-WebSocket-Protocol
    let secret = Some("ext-secret-99");
    assert!(!is_allowed_ws_ext_request(
        &base,
        Some(local_peer),
        port,
        None,
        secret
    ));
    assert!(!is_allowed_ws_ext_request(
        &base,
        Some(local_peer),
        port,
        Some("token=wrong"),
        secret
    ));
    assert!(is_allowed_ws_ext_request(
        &base,
        Some(local_peer),
        port,
        Some("foo=1&token=ext-secret-99"),
        secret
    ));

    let mut proto_ok = base.clone();
    proto_ok.insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("mini-mcp, ext-secret-99"),
    );
    assert!(is_allowed_ws_ext_request(
        &proto_ok,
        Some(local_peer),
        port,
        None,
        secret
    ));

    let mut proto_bad = base.clone();
    proto_bad.insert(
        "sec-websocket-protocol",
        HeaderValue::from_static("mini-mcp, wrong-token"),
    );
    assert!(!is_allowed_ws_ext_request(
        &proto_bad,
        Some(local_peer),
        port,
        None,
        secret
    ));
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
