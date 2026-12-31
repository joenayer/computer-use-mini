use super::*;

#[tokio::test]
async fn handoff_resolves_with_reply_and_clears_queue() {
    let hub = HandoffHub::new();
    let hub_bg = hub.clone();

    let waiter = tokio::spawn(async move {
        hub_bg
            .request(
                "gemini",
                Some("tab-42".into()),
                Some("https://github.com/login".into()),
                "Enter the 6-digit 2FA code",
                Some(5_000),
                false,
            )
            .await
            .unwrap()
    });

    // Wait briefly for registration
    let mut pending = Vec::new();
    for _ in 0..40 {
        pending = hub.list_pending();
        if !pending.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].agent_id, "gemini");
    assert_eq!(pending[0].tab_id.as_deref(), Some("tab-42"));

    assert!(hub.resolve(&pending[0].id, true, Some("482910".into())));
    // Resolving twice returns false
    assert!(!hub.resolve(&pending[0].id, true, None));

    let outcome = waiter.await.unwrap();
    assert_eq!(outcome.status, "resolved");
    assert!(outcome.approved);
    assert_eq!(outcome.user_reply.as_deref(), Some("482910"));
    assert!(hub.list_pending().is_empty());
}

#[tokio::test]
async fn handoff_times_out_cleanly_and_rejects_empty_message() {
    let hub = HandoffHub::new();
    let err = hub
        .request("default", None, None, "   ", Some(1_000), false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("non-empty 'message'"));

    let out = hub
        .request("default", None, None, "Please approve", Some(1_000), false)
        .await
        .unwrap();
    assert_eq!(out.status, "timeout");
    assert!(!out.approved);
    assert!(hub.list_pending().is_empty());
}

#[tokio::test]
async fn confirm_gate_fails_closed_on_legacy_or_untrusted_and_auto_denies_after_3_failures() {
    let hub = HandoffHub::new();
    let hub_bg = hub.clone();

    let waiter = tokio::spawn(async move {
        hub_bg
            .request_confirm_gate(
                "scoped-bot",
                "shell_exec",
                "[destructive_shell] rm -rf /tmp/demo",
                Some(5_000),
                false,
            )
            .await
            .unwrap()
    });

    let mut pending = Vec::new();
    for _ in 0..40 {
        pending = hub.list_pending();
        if !pending.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pending.len(), 1);
    assert!(pending[0].confirm_gate);
    assert!(hub.has_pending_confirm_gate());
    let id = pending[0].id.clone();
    let nonce = pending[0].confirm_nonce.clone().unwrap();
    assert_eq!(nonce.len(), 64);

    // Legacy/extension resolve() MUST fail closed on confirm_gate entries
    assert!(!hub.resolve(&id, true, None));
    assert!(hub.has_pending_confirm_gate());

    let gate = crate::confirm_gate::ConfirmGate::new();

    // Attempt 1: untrusted event -> Rejected
    let r1 = hub.resolve_with_attestation(
        &id,
        true,
        None,
        &crate::confirm_gate::ConfirmAttestation {
            confirm_nonce: Some(nonce.clone()),
            trusted_event: Some(false),
            input_origin: Some("mouse".into()),
        },
        &gate,
    );
    assert!(matches!(r1, ResolveResult::Rejected(_)));

    // Attempt 2: recent synthetic input -> Rejected
    gate.record_synthetic_input();
    let r2 = hub.resolve_with_attestation(
        &id,
        true,
        None,
        &crate::confirm_gate::ConfirmAttestation {
            confirm_nonce: Some(nonce.clone()),
            trusted_event: Some(true),
            input_origin: Some("mouse".into()),
        },
        &gate,
    );
    assert!(matches!(r2, ResolveResult::Rejected(_)));

    // Attempt 3: wrong nonce -> Rejected AND auto-denies the waiting call
    gate.clear_synthetic_input_for_test();
    let r3 = hub.resolve_with_attestation(
        &id,
        true,
        None,
        &crate::confirm_gate::ConfirmAttestation {
            confirm_nonce: Some("wrong-nonce".into()),
            trusted_event: Some(true),
            input_origin: Some("mouse".into()),
        },
        &gate,
    );
    assert!(matches!(r3, ResolveResult::Rejected(_)));

    let outcome = waiter.await.unwrap();
    assert!(!outcome.approved);
    assert_eq!(outcome.status, "denied");
    assert!(!hub.has_pending_confirm_gate());

    // Second prompt: valid physical attestation approves cleanly
    let hub_bg2 = hub.clone();
    let waiter2 = tokio::spawn(async move {
        hub_bg2
            .request_confirm_gate(
                "scoped-bot",
                "desktop_act",
                "[destructive_desktop_key] ctrl+shift+delete",
                Some(5_000),
                false,
            )
            .await
            .unwrap()
    });
    let mut pending2 = Vec::new();
    for _ in 0..40 {
        pending2 = hub.list_pending();
        if !pending2.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let id2 = pending2[0].id.clone();
    let nonce2 = pending2[0].confirm_nonce.clone().unwrap();
    let ok = hub.resolve_with_attestation(
        &id2,
        true,
        None,
        &crate::confirm_gate::ConfirmAttestation {
            confirm_nonce: Some(nonce2),
            trusted_event: Some(true),
            input_origin: Some("keyboard".into()),
        },
        &gate,
    );
    assert_eq!(ok, ResolveResult::Resolved);
    let outcome2 = waiter2.await.unwrap();
    assert!(outcome2.approved);
    assert_eq!(outcome2.status, "approved");
}

#[test]
fn applescript_escape_handles_quotes_backslashes_newlines_and_controls() {
    let raw = "Approve \"deploy\"\npath\\to\\file\r\tnow\x00\x07\u{2028}ok\u{2029}✓";
    let escaped = notify::escape_applescript_string(raw);
    assert_eq!(
        escaped,
        "Approve \\\"deploy\\\" path\\\\to\\\\file  now ok ✓"
    );
    assert!(!escaped.contains('\n'));
    assert!(!escaped.contains('\r'));
    assert!(!escaped.contains('\0'));
    assert!(!escaped.contains('\u{2028}'));
    assert!(!escaped.contains('\u{2029}'));
}

#[test]
fn linux_notification_arg_strips_nul_and_controls() {
    let raw = "-u critical\nApprove\x00now\x07\u{2028}ok";
    let clean = notify::sanitize_linux_notification_arg(raw);
    assert_eq!(clean, "-u critical Approvenow ok");
    assert!(!clean.contains('\0'));
    assert!(!clean.contains('\n'));
}

#[test]
fn macos_notification_script_truncates_and_escapes_cleanly() {
    let long_msg = format!("Line1\n\"{}\"", "a".repeat(200));
    let script = notify::build_macos_notification_script("agent\"1", &long_msg);
    assert!(script.starts_with("display notification \"Line1 \\\""));
    assert!(script.ends_with("with title \"computer-use-mini (agent\\\"1): Action Required\""));
    assert!(!script.contains('\n'));
}
