#[cfg(test)]
mod route_update_tests {
    use super::super::handlers_update::{spawn_detached_and_reap, summarize_browser_ua};
    use super::super::tests::{call_admin, make_test_state};
    use super::super::*;
    use axum::http::Method;
    use serde_json::{json, Value};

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
    async fn admin_reload_extension_returns_503_when_disconnected() {
        let (state, dir) = make_test_state();
        let (st, val) = call_admin(state, Method::POST, "/api/admin/reload-extension", None).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(val["error"], json!("extension not connected"));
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

        let (st, val) =
            call_admin(state, Method::POST, "/api/admin/open-extension-dir", None).await;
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
        spawn_detached_and_reap(cmd).expect("detached spawn must succeed");
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    #[tokio::test]
    async fn admin_mcp_config_local_param_and_state_local_and_cws_urls() {
        let (state, dir) = make_test_state();
        let agent = state
            .policy
            .create_agent(crate::policy::CreateAgentParams::new("LocalCoder", "coder"))
            .unwrap();
        let mut cfg = state.policy.snapshot();
        cfg.public_base_url = Some("https://mini.example.com".into());
        state.policy.save_config(cfg).unwrap();

        let (expected_local_base, _) = crate::resolve_local_bind_url();

        // /api/admin/state exposes local_url and cws_url
        let (st, state_val) =
            call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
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

    #[tokio::test]
    async fn admin_primary_lifecycle_pause_update_and_rotate() {
        let (state, dir) = make_test_state();
        let old_secret = state.secret_path.clone();

        // Default state exposes primary_enabled = true
        let (st, sv) = call_admin(state.clone(), Method::GET, "/api/admin/state", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(sv["primary_enabled"], json!(true));
        assert!(state
            .policy
            .resolve_for_request(&old_secret, &old_secret)
            .is_some());

        // Pause + rename + recolor primary via PATCH /api/admin/agents/primary
        let (st, pv) = call_admin(
            state.clone(),
            Method::PATCH,
            "/api/admin/agents/primary",
            Some(json!({"enabled": false, "name": "Desk Primary", "color": "#15803D"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pv["primary_enabled"], json!(false));
        assert_eq!(pv["agent"]["name"], json!("Desk Primary"));
        assert_eq!(pv["agent"]["color"], json!("#15803d"));

        // Paused primary_url is blocked by MCP auth
        assert!(state
            .policy
            .resolve_for_request(&old_secret, &old_secret)
            .is_none());

        // Resume primary and rotate secret path
        let (st, _) = call_admin(
            state.clone(),
            Method::PATCH,
            "/api/admin/agents/primary",
            Some(json!({"enabled": true})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, rot) = call_admin(
            state.clone(),
            Method::POST,
            "/api/admin/agents/primary/rotate",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let new_secret = rot["secret_path"].as_str().unwrap().to_string();
        assert_ne!(new_secret, old_secret);
        assert_eq!(
            rot["primary_url"],
            json!(format!("https://mini.example.com{new_secret}"))
        );
        // Old primary URL is invalidated; new primary URL resolves
        assert!(state
            .policy
            .resolve_for_request(&old_secret, &old_secret)
            .is_none());
        assert!(state
            .policy
            .resolve_for_request(&new_secret, &old_secret)
            .is_some());

        // Persisted across reload
        let reloaded = crate::policy::PolicyStore::load_from(state.policy.path().to_path_buf());
        assert_eq!(
            reloaded.effective_primary_secret_path(&old_secret),
            new_secret
        );
        assert!(reloaded.snapshot().primary_enabled);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_presenter_strips_internal_jargon_and_humanizes_doctor_and_errors() {
        let (state, dir) = make_test_state();
        let ro = state
            .policy
            .create_agent(crate::policy::CreateAgentParams::new("Reader", "readonly"))
            .unwrap();

        // Command guard block, path guard block, and READ_ONLY/OFF policy block
        for payload in [
            json!({"mode": "command", "value": "rm -rf /etc", "target": "primary"}),
            json!({"mode": "path", "value": "/etc/passwd", "target": "primary"}),
            json!({"mode": "command", "value": "ls -la", "target": ro.id}),
        ] {
            let (st, val) = call_admin(
                state.clone(),
                Method::POST,
                "/api/admin/guard-test",
                Some(payload),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let reason = val["reason"].as_str().unwrap_or("");
            for banned in [
                "confirm_destructive=true",
                "MINI_MCP_",
                "READ_ONLY",
                "shell_exec",
                "os error",
            ] {
                assert!(
                    !reason.contains(banned),
                    "guard-test reason leaked '{banned}': {reason}"
                );
            }
        }

        // Doctor checks: humanized, no MINI_MCP_ or CDP fallback active, ext_token passes by default
        let (st, doc) = call_admin(state.clone(), Method::GET, "/api/admin/doctor", None).await;
        assert_eq!(st, StatusCode::OK);
        let checks = doc["checks"].as_array().unwrap();
        for c in checks {
            let detail = c["detail"].as_str().unwrap_or("");
            for banned in ["MINI_MCP_", "CDP fallback active", "os error"] {
                assert!(
                    !detail.contains(banned),
                    "doctor detail leaked '{banned}': {detail}"
                );
            }
        }
        let ext_tok = checks.iter().find(|c| c["name"] == "ext_token").unwrap();
        assert_eq!(ext_tok["ok"], json!(true));
        if !ext_token_configured() {
            assert_eq!(ext_tok["detail"], json!("Local connections only (default)"));
        }

        // Presenter strips raw OS error / internal flags from HTTP error helper
        let err_resp = AdminResponse::json_err(
            StatusCode::BAD_REQUEST,
            "failed on shell_exec (os error 2): MINI_MCP_EXT_TOKEN with READ_ONLY and confirm_destructive=true",
        )
        .into_http_response();
        let err_bytes = axum::body::to_bytes(err_resp.into_body(), 16 * 1024)
            .await
            .unwrap();
        let err_val: Value = serde_json::from_slice(&err_bytes).unwrap();
        let err_msg = err_val["error"].as_str().unwrap();
        for banned in [
            "confirm_destructive=true",
            "MINI_MCP_",
            "READ_ONLY",
            "shell_exec",
            "os error",
        ] {
            assert!(
                !err_msg.contains(banned),
                "error leaked '{banned}': {err_msg}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_agent_patch_persists_use_remote_and_enforces_schema_limits() {
        let (state, dir) = make_test_state();
        let agent = state
            .policy
            .create_agent(crate::policy::CreateAgentParams::new("RemoteBot", "coder"))
            .unwrap();

        // PATCH use_remote = true and persist
        let (st, val) = call_admin(
            state.clone(),
            Method::PATCH,
            &format!("/api/admin/agents/{}", agent.id),
            Some(json!({"use_remote": true})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(val["agent"]["use_remote"], json!(true));
        let reloaded = crate::policy::PolicyStore::load_from(state.policy.path().to_path_buf());
        assert_eq!(reloaded.snapshot().agents[0].use_remote, Some(true));

        // Unicode 128-char name accepted (matches HTML maxlength="128"), 129-char rejected
        let ok_128: String = "é".repeat(128);
        assert!(state
            .policy
            .create_agent(crate::policy::CreateAgentParams::new(ok_128, "coder"))
            .is_ok());
        let bad_129: String = "é".repeat(129);
        assert!(state
            .policy
            .create_agent(crate::policy::CreateAgentParams::new(bad_129, "coder"))
            .is_err());

        // max_fs_depth clamped to 1..=6
        let mut cfg = state.policy.snapshot();
        cfg.global.max_fs_depth = 12;
        let saved = state.policy.save_config(cfg).unwrap();
        assert_eq!(saved.global.max_fs_depth, 6);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_ui_supports_etag_304_gzip_and_sha256_csp() {
        let (state, dir) = make_test_state();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let send_ui = |extra_hdr: Option<(&str, &str)>| {
            let mut b = Request::builder()
                .method(Method::GET)
                .uri("/ui")
                .header("host", "127.0.0.1:8790");
            if let Some((k, v)) = extra_hdr {
                b = b.header(k, v);
            }
            handle_admin_request(
                state.clone(),
                peer,
                b.body(Body::empty()).unwrap(),
                "https://mini.example.com".to_string(),
                "https://mini.example.com/mcp-primary-test".to_string(),
            )
        };

        // Plain GET -> 200, ETag, Cache-Control: private, no-cache, Vary: Accept-Encoding, SHA-256 CSP
        let resp = send_ui(None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp.headers()["etag"].to_str().unwrap().to_string();
        assert!(etag.starts_with('"') && etag.ends_with('"'));
        assert_eq!(resp.headers()["cache-control"], "private, no-cache");
        assert_eq!(resp.headers()["vary"], "Accept-Encoding");
        let csp = resp.headers()["content-security-policy"].to_str().unwrap();
        assert!(
            csp.contains("script-src 'sha256-"),
            "expected sha256 CSP, got {csp}"
        );
        assert!(!csp.contains("script-src 'unsafe-inline'"));
        let plain_bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();

        // Matching If-None-Match -> 304 Not Modified with empty body
        let not_mod = send_ui(Some(("if-none-match", &etag))).await;
        assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(not_mod.headers()["etag"], etag.as_str());
        let empty = axum::body::to_bytes(not_mod.into_body(), 1024)
            .await
            .unwrap();
        assert!(empty.is_empty());

        // Accept-Encoding: gzip -> Content-Encoding: gzip, valid gzip magic, smaller than plain HTML
        let gz_resp = send_ui(Some(("accept-encoding", "gzip, deflate"))).await;
        assert_eq!(gz_resp.status(), StatusCode::OK);
        assert_eq!(gz_resp.headers()["content-encoding"], "gzip");
        assert_eq!(gz_resp.headers()["vary"], "Accept-Encoding");
        let gz_bytes = axum::body::to_bytes(gz_resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        assert!(gz_bytes.len() >= 18 && gz_bytes[0] == 0x1f && gz_bytes[1] == 0x8b);
        assert!(
            gz_bytes.len() < plain_bytes.len(),
            "gzip ({}) should compress HTML ({})",
            gz_bytes.len(),
            plain_bytes.len()
        );
        #[cfg(unix)]
        {
            use std::io::Write as _;
            let mut child = std::process::Command::new("gzip")
                .arg("-dc")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawn gzip -dc");
            child.stdin.take().unwrap().write_all(&gz_bytes).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "gzip -dc must succeed");
            assert_eq!(out.stdout, plain_bytes.as_ref());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_service_auto_restart_toggles_and_validates_json() {
        let (state, dir) = make_test_state();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let req_post = |body: &str| {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/admin/service/auto-restart")
                .header("host", "127.0.0.1:8790")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            handle_admin_request(
                state.clone(),
                peer,
                req,
                "https://mini.example.com".to_string(),
                "https://mini.example.com/mcp-primary-test".to_string(),
            )
        };

        let bad = req_post("not-json").await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        let off = req_post(r#"{"enabled":false}"#).await;
        assert_eq!(off.status(), StatusCode::OK);
        let off_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(off.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(off_body["ok"], true);
        assert_eq!(off_body["auto_restart_enabled"], false);
        assert!(!crate::updater::apply::is_auto_restart_enabled());

        let on = req_post(r#"{"enabled":true}"#).await;
        assert_eq!(on.status(), StatusCode::OK);
        let on_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(on.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(on_body["ok"], true);
        assert_eq!(on_body["auto_restart_enabled"], true);
        assert!(crate::updater::apply::is_auto_restart_enabled());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_policy_put_rejects_invalid_agents_and_reserved_secret_paths() {
        let (state, dir) = make_test_state();
        let put_cfg = |cfg: crate::policy::PolicyConfig| {
            let st = state.clone();
            async move {
                call_admin(
                    st,
                    Method::PUT,
                    "/api/admin/policy",
                    Some(serde_json::to_value(&cfg).unwrap()),
                )
                .await
            }
        };

        // 1. Reserved or malformed agent IDs ("primary", "GLOBAL", traversal, query/control chars)
        for reserved in [
            "primary",
            "GLOBAL",
            "   ",
            "bad/id",
            "has space",
            ".",
            "..",
            "bad?id",
            "bad#id",
            "bad\\id",
            "bad%2fid",
            "bad\nid",
        ] {
            let mut cfg = state.policy.snapshot();
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                reserved,
                "Bot",
                "/mcp-valid-1",
                true,
            ));
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "id={reserved:?} must be rejected, got {val}"
            );
        }

        // 2. Duplicate agent IDs (case-insensitive)
        {
            let mut cfg = state.policy.snapshot();
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                "bot-1",
                "Bot One",
                "/mcp-dup-1",
                true,
            ));
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                "BOT-1",
                "Bot Two",
                "/mcp-dup-2",
                true,
            ));
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "duplicate id must fail: {val}");
        }

        // 3. Blank or oversized agent name
        for bad_name in ["   ".to_string(), "x".repeat(129)] {
            let mut cfg = state.policy.snapshot();
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                "bot-name",
                &bad_name,
                "/mcp-bad-name",
                true,
            ));
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "bad name must fail: {val}");
        }

        // 4. Unknown preset
        {
            let mut cfg = state.policy.snapshot();
            let mut a = crate::policy::AgentProfile::test_fixture(
                "bot-preset",
                "Bot Preset",
                "/mcp-bad-preset",
                true,
            );
            a.preset = "superuser".to_string();
            cfg.agents.push(a);
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "unknown preset must fail: {val}"
            );
        }

        // 5. Reserved or malformed agent secret_path
        for bad_path in [
            "/api/admin/state",
            "/ui",
            "/ui/foo",
            "/health",
            "/favicon.ico",
            "no-slash",
            "/",
            "//double",
            "/mcp//nested",
            "/./dot",
            "/mcp/./dot",
            "/mcp\\back",
            "/mcp%2fenc",
            "/mcp\x07ctrl",
        ] {
            let mut cfg = state.policy.snapshot();
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                "bot-path", "Bot Path", bad_path, true,
            ));
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "secret_path={bad_path:?} must fail: {val}"
            );
        }

        // 6. Duplicate secret_path across agents
        {
            let mut cfg = state.policy.snapshot();
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                "bot-a",
                "Bot A",
                "/mcp-shared",
                true,
            ));
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                "bot-b",
                "Bot B",
                "/mcp-shared",
                true,
            ));
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "duplicate secret_path must fail: {val}"
            );
        }

        // 7. Reserved or malformed primary_secret_path
        for bad_primary in ["/api/admin/policy", "/ui", "no-leading-slash"] {
            let mut cfg = state.policy.snapshot();
            cfg.primary_secret_path = Some(bad_primary.to_string());
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "primary_secret_path={bad_primary:?} must fail: {val}"
            );
        }

        // 7b. Agent secret_path colliding with fallback primary secret_path when primary_secret_path is None
        {
            let mut cfg = state.policy.snapshot();
            cfg.primary_secret_path = None;
            cfg.agents.push(crate::policy::AgentProfile::test_fixture(
                "bot-collide-primary",
                "Collide Primary",
                &state.secret_path,
                true,
            ));
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "agent secret_path colliding with fallback primary must fail: {val}"
            );
        }

        // 8. Valid policy with browser-desktop preset succeeds
        {
            let mut cfg = state.policy.snapshot();
            let mut a = crate::policy::AgentProfile::test_fixture(
                "bot-ok",
                "  Browser Desktop Bot  ",
                "/mcp-ok-1/",
                true,
            );
            a.preset = " Browser-Desktop ".to_string();
            cfg.agents.push(a);
            let (st, val) = put_cfg(cfg).await;
            assert_eq!(st, StatusCode::OK, "valid policy must succeed: {val}");
            assert_eq!(val["agents"][0]["name"], json!("Browser Desktop Bot"));
            assert_eq!(val["agents"][0]["preset"], json!("browser-desktop"));
            assert_eq!(val["agents"][0]["secret_path"], json!("/mcp-ok-1"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_policy_put_if_match_accepts_weak_etag_whitespace_and_wildcard() {
        let (state, dir) = make_test_state();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();

        let put_with_if_match = |if_match: &str, cfg: &crate::policy::PolicyConfig| {
            let req = Request::builder()
                .method(Method::PUT)
                .uri("/api/admin/policy")
                .header("host", "127.0.0.1:8790")
                .header("content-type", "application/json")
                .header("if-match", if_match)
                .body(Body::from(serde_json::to_vec(cfg).unwrap()))
                .unwrap();
            handle_admin_request(
                state.clone(),
                peer,
                req,
                "https://mini.example.com".to_string(),
                "https://mini.example.com/mcp-primary-test".to_string(),
            )
        };

        // Weak ETag with surrounding whitespace matches current revision
        let mut cfg = state.policy.snapshot();
        let rev1 = cfg.revision();
        cfg.primary_enabled = false;
        let resp = put_with_if_match(&format!("  W/\"{rev1}\"  "), &cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // RFC 9110 wildcard '*' matches unconditionally
        let mut cfg2 = state.policy.snapshot();
        cfg2.primary_enabled = true;
        let resp2 = put_with_if_match(" * ", &cfg2).await;
        assert_eq!(resp2.status(), StatusCode::OK);

        // Blank, malformed weak ETag (space after W/), or stale If-Match fails closed with 412
        let cfg3 = state.policy.snapshot();
        let rev3 = cfg3.revision();
        let resp_blank = put_with_if_match("   ", &cfg3).await;
        assert_eq!(resp_blank.status(), StatusCode::PRECONDITION_FAILED);
        let resp_bad_weak = put_with_if_match(&format!("W/ \"{rev3}\""), &cfg3).await;
        assert_eq!(resp_bad_weak.status(), StatusCode::PRECONDITION_FAILED);
        let resp_stale = put_with_if_match("W/\"stale-rev\"", &cfg3).await;
        assert_eq!(resp_stale.status(), StatusCode::PRECONDITION_FAILED);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_agent_urls_strip_trailing_slash_from_base_url() {
        let (state, dir) = make_test_state();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let base_with_slash = "https://mini.example.com/";
        let primary_url = "https://mini.example.com/mcp-primary-test";

        // 1. POST /api/admin/agents must not emit double slashes
        let create_req = Request::builder()
            .method(Method::POST)
            .uri("/api/admin/agents")
            .header("host", "127.0.0.1:8790")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"SlashBot","preset":"coder"}"#))
            .unwrap();
        let create_resp = handle_admin_request(
            state.clone(),
            peer,
            create_req,
            base_with_slash.to_string(),
            primary_url.to_string(),
        )
        .await;
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let create_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(create_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let agent_id = create_val["agent"]["id"].as_str().unwrap().to_string();
        let created_url = create_val["url"].as_str().unwrap().to_string();
        assert!(
            !created_url.contains("example.com//"),
            "created url must not contain double slash: {created_url}"
        );
        // Must also pass is_allowed_test_link
        assert!(
            http::is_allowed_test_link(
                &created_url,
                primary_url,
                base_with_slash,
                crate::configured_port(),
                &state.policy.snapshot()
            ),
            "created url must be accepted by is_allowed_test_link: {created_url}"
        );

        // 2. POST /api/admin/agents/:id/rotate must not emit double slashes
        let rot_req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/admin/agents/{agent_id}/rotate"))
            .header("host", "127.0.0.1:8790")
            .body(Body::empty())
            .unwrap();
        let rot_resp = handle_admin_request(
            state.clone(),
            peer,
            rot_req,
            base_with_slash.to_string(),
            primary_url.to_string(),
        )
        .await;
        assert_eq!(rot_resp.status(), StatusCode::OK);
        let rot_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(rot_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let rotated_url = rot_val["url"].as_str().unwrap();
        assert!(
            !rotated_url.contains("example.com//"),
            "rotated url must not contain double slash: {rotated_url}"
        );

        // 3. GET /api/admin/mcp-config?client=claude&target=<id> must not emit double slashes
        let cfg_req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/api/admin/mcp-config?client=claude&target={agent_id}"
            ))
            .header("host", "127.0.0.1:8790")
            .body(Body::empty())
            .unwrap();
        let cfg_resp = handle_admin_request(
            state.clone(),
            peer,
            cfg_req,
            base_with_slash.to_string(),
            primary_url.to_string(),
        )
        .await;
        assert_eq!(cfg_resp.status(), StatusCode::OK);
        let cfg_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(cfg_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let mcp_url = cfg_val["url"].as_str().unwrap();
        assert!(
            !mcp_url.contains("example.com//"),
            "mcp-config url must not contain double slash: {mcp_url}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
