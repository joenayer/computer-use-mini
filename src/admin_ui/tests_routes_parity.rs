mod route_parity_tests {
    use super::super::tests::{call_admin, make_test_state};
    use super::super::*;
    use axum::http::Method;
    use serde_json::{json, Value};

    #[tokio::test]
    async fn admin_primary_global_targets_are_case_insensitive() {
        let (state, dir) = make_test_state();

        // DELETE /api/admin/agents/PRIMARY must return 400 (not 404)
        let (st_del, val_del) = call_admin(
            state.clone(),
            Method::DELETE,
            "/api/admin/agents/PRIMARY",
            None,
        )
        .await;
        assert_eq!(
            st_del,
            StatusCode::BAD_REQUEST,
            "DELETE PRIMARY must fail with 400: {val_del}"
        );

        // PATCH /api/admin/agents/Primary must update primary
        let (st_patch, val_patch) = call_admin(
            state.clone(),
            Method::PATCH,
            "/api/admin/agents/Primary",
            Some(json!({ "enabled": false })),
        )
        .await;
        assert_eq!(
            st_patch,
            StatusCode::OK,
            "PATCH Primary must succeed: {val_patch}"
        );
        assert_eq!(val_patch["primary_enabled"], json!(false));

        // POST /api/admin/agents/PRIMARY/rotate must rotate primary secret
        let (st_rot, val_rot) = call_admin(
            state.clone(),
            Method::POST,
            "/api/admin/agents/PRIMARY/rotate",
            None,
        )
        .await;
        assert_eq!(
            st_rot,
            StatusCode::OK,
            "POST PRIMARY/rotate must succeed: {val_rot}"
        );
        assert_eq!(val_rot["ok"], json!(true));

        // POST /api/admin/guard-test with PRIMARY and Global targets
        for target in ["PRIMARY", "Global"] {
            let (st_gt, val_gt) = call_admin(
                state.clone(),
                Method::POST,
                "/api/admin/guard-test",
                Some(json!({ "target": target, "mode": "command", "value": "ls" })),
            )
            .await;
            assert_eq!(
                st_gt,
                StatusCode::OK,
                "guard-test target={target} must succeed: {val_gt}"
            );
        }

        // GET /api/admin/mcp-config with target=PRIMARY and target=Global
        for target in ["PRIMARY", "Global"] {
            let (st_cfg, val_cfg) = call_admin(
                state.clone(),
                Method::GET,
                &format!("/api/admin/mcp-config?client=claude&target={target}"),
                None,
            )
            .await;
            assert_eq!(
                st_cfg,
                StatusCode::OK,
                "mcp-config target={target} must succeed: {val_cfg}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_state_strips_trailing_slash_from_base_url() {
        let (state, dir) = make_test_state();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/api/admin/state")
            .header("host", "127.0.0.1:8790")
            .body(Body::empty())
            .unwrap();
        let resp = handle_admin_request(
            state.clone(),
            peer,
            req,
            "https://mini.example.com/".to_string(),
            "https://mini.example.com/mcp-primary-test".to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let val: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(val["base_url"], json!("https://mini.example.com"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_agent_create_rejects_out_of_range_monitor_dimensions() {
        let (state, dir) = make_test_state();
        for (w, h) in [
            (0u32, 1080u32),
            (319, 1080),
            (7681, 1080),
            (1920, 0),
            (1920, 239),
            (1920, 4321),
        ] {
            let (st, val) = call_admin(
                state.clone(),
                Method::POST,
                "/api/admin/agents",
                Some(json!({
                    "name": "DimBot",
                    "preset": "coder",
                    "mon_width": w,
                    "mon_height": h
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "mon_width={w}, mon_height={h} must fail with 400: {val}"
            );
        }

        // Valid dimensions (1920x1080) succeed
        let (st_ok, val_ok) = call_admin(
            state.clone(),
            Method::POST,
            "/api/admin/agents",
            Some(json!({
                "name": "ValidDimBot",
                "preset": "coder",
                "mon_width": 1920,
                "mon_height": 1080
            })),
        )
        .await;
        assert_eq!(
            st_ok,
            StatusCode::CREATED,
            "valid dims must succeed: {val_ok}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn admin_failures_route_returns_summary_and_rejects_invalid_window() {
        let (state, dir) = make_test_state();

        let (st_ok, val) = call_admin(
            state.clone(),
            Method::GET,
            "/api/admin/failures?window=24h&limit=10",
            None,
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(val["window"], json!("24h"));
        assert!(val["by_tool"].is_array());
        assert!(val["top_patterns"].is_array());
        assert!(val["recent"].is_array());

        let (st_7d, val_7d) = call_admin(
            state.clone(),
            Method::GET,
            "/api/admin/failures?window=7d",
            None,
        )
        .await;
        assert_eq!(st_7d, StatusCode::OK);
        assert_eq!(val_7d["window"], json!("7d"));

        let (st_bad, _) = call_admin(
            state.clone(),
            Method::GET,
            "/api/admin/failures?window=99y",
            None,
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
