use super::*;
use crate::admin_ui::TunnelProviderStatus;

#[test]
fn reload_http_status_parser_handles_standard_and_minimal_responses() {
    assert!(is_reload_http_ok(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
    ));
    assert!(is_reload_http_ok("HTTP/1.1 200\r\n\r\n"));
    assert!(is_reload_http_ok("HTTP/1.1 204 No Content\r\n\r\n"));
    assert!(is_reload_http_ok("HTTP/1.1 204\r\n\r\n"));
    assert!(!is_reload_http_ok("HTTP/1.1 403 Forbidden\r\n\r\n"));
    assert!(!is_reload_http_ok(
        "HTTP/1.1 500 Internal Server Error\r\n\r\n"
    ));
    assert!(!is_reload_http_ok(""));
    assert!(!is_reload_http_ok("garbage 200 OK"));
}

#[test]
fn save_public_base_url_only_preserves_unsaved_scope_edits() {
    let dir = std::env::temp_dir().join(format!(
        "mini-mcpd-tui-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = PolicyStore::load_from(dir.join("policy.json"));
    let orig_depth = store.snapshot().global.max_fs_depth;

    let mut in_memory = store.snapshot();
    // Simulate an unsaved in-memory scope edit that has NOT been saved with 's'.
    in_memory.global.max_fs_depth = orig_depth + 3;
    in_memory.global.allow_destructive = !in_memory.global.allow_destructive;
    let unsaved_destructive = in_memory.global.allow_destructive;

    let saved_url = save_public_base_url_only(
        &store,
        &mut in_memory,
        Some("https://mcp.example.com".to_string()),
    )
    .unwrap();

    assert_eq!(saved_url.as_deref(), Some("https://mcp.example.com"));
    assert_eq!(
        in_memory.public_base_url.as_deref(),
        Some("https://mcp.example.com")
    );
    // Unsaved in-memory edits remain intact in the TUI view...
    assert_eq!(in_memory.global.max_fs_depth, orig_depth + 3);
    assert_eq!(in_memory.global.allow_destructive, unsaved_destructive);

    // ...but were NOT silently flushed to disk!
    let persisted = store.snapshot();
    assert_eq!(
        persisted.public_base_url.as_deref(),
        Some("https://mcp.example.com")
    );
    assert_eq!(persisted.global.max_fs_depth, orig_depth);
    assert_ne!(persisted.global.allow_destructive, unsaved_destructive);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_bounded_http_response_caps_oversized_payloads() {
    let huge = vec![b'A'; MAX_ADMIN_HTTP_RESPONSE_BYTES + 4096];
    let mut cursor = std::io::Cursor::new(huge);
    let resp = read_bounded_http_response(&mut cursor);
    assert_eq!(resp.len(), MAX_ADMIN_HTTP_RESPONSE_BYTES);
}

#[test]
fn sanitize_terminal_text_strips_ansi_escape_and_controls() {
    let raw = "err\x1b]52;c;ZGF0YQ==\x07\nline2\r\t\x00\u{009b}ok\u{2028}a\u{2029}b\x1b[31mred";
    let clean = render::sanitize_terminal_text(raw);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\x07'));
    assert!(!clean.contains('\0'));
    assert!(!clean.contains('\u{009b}'));
    assert!(!clean.contains('\n'));
    assert!(!clean.contains('\r'));
    assert!(!clean.contains('\u{2028}'));
    assert!(!clean.contains('\u{2029}'));
    assert!(clean.contains("err"));
    assert!(clean.contains("line2"));
    assert!(clean.contains("ok a b"));
}

#[test]
fn draw_renders_all_tabs_and_sanitizes_untrusted_status() {
    let mut cfg = PolicyConfig::default();
    cfg.public_base_url = Some("https://mcp.example.com\x1b[31m".into());
    cfg.global.allowed_paths = vec!["/tmp/safe\u{2028}path".into()];
    let providers = TunnelProviderStatus {
        cloudflared: false,
        cloudflared_install_cmd: "brew install cloudflared",
        tailscale: true,
        ngrok: false,
    };
    let malicious_status = "fail\x1b]0;pwned\x07\nnext";
    for tab in 0..4 {
        let mut buf = Vec::new();
        render::draw(
            &mut buf,
            &render::DrawState {
                cfg: &cfg,
                tab,
                cursor_idx: 0,
                base_url: "http://127.0.0.1:4199\x1b]0;url\x07",
                port: 4199,
                live_tunnel: Some("https://tun.trycloudflare.com\x07"),
                editing_url: if tab == 3 {
                    Some("https://edit.example.com\x1b]0;edit_pwn\x07")
                } else {
                    None
                },
                providers: &providers,
                dirty: tab == 0,
                status: malicious_status,
            },
        )
        .unwrap();
        let rendered = String::from_utf8(buf).unwrap();
        assert!(rendered.contains("TUI Control Center"));
        assert!(!rendered.contains("\x1b]0;pwned"));
        assert!(!rendered.contains("\x1b]0;url"));
        assert!(!rendered.contains("\x1b]0;edit_pwn"));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{2028}'));
        assert!(rendered.contains("fail"));
    }
}
