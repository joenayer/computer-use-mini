use super::*;
use futures_util::{SinkExt, StreamExt};

#[test]
fn status_defaults_when_disconnected() {
    let bridge = ExtensionBridge::new();
    assert!(!bridge.is_connected());
    assert_eq!(
        bridge.status(),
        json!({
            "connected": false,
            "browser": null,
            "version": null,
            "agent_windows": 0,
            "connected_since": null,
        })
    );
}

#[tokio::test]
async fn call_errors_when_disconnected() {
    let bridge = ExtensionBridge::new();
    let err = bridge
        .call("tabs.list", json!({}), 500)
        .await
        .expect_err("expected call to fail when disconnected");
    assert!(err.to_string().contains("not connected"));
}

#[tokio::test]
async fn disconnect_mid_flight_fails_pending_callers_immediately() {
    let bridge = ExtensionBridge::new();
    let (conn_id, _tx, mut rx, _shutdown_rx) = bridge.register_connection().await;

    let bridge_call = bridge.clone();
    let call_task =
        tokio::spawn(async move { bridge_call.call("tabs.list", json!({}), 30_000).await });

    // Wait until the request is actually sent out on the channel.
    let outbound = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for outbound RPC")
        .expect("outbound channel closed");
    let parsed: Value = serde_json::from_str(&outbound).unwrap();
    assert_eq!(parsed["method"], "tabs.list");

    let start = std::time::Instant::now();
    bridge
        .disconnect_connection(conn_id, "extension disconnected")
        .await;

    let err = tokio::time::timeout(Duration::from_secs(2), call_task)
        .await
        .expect("pending call hung instead of failing fast on disconnect")
        .expect("call task panicked")
        .expect_err("expected pending call to fail on disconnect");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "disconnect fail-fast took too long: {:?}",
        start.elapsed()
    );
    assert!(err.to_string().contains("extension disconnected"));
    assert!(!bridge.is_connected());
    assert!(bridge.pending.lock().unwrap().is_empty());
}

#[tokio::test]
async fn reconnection_replaces_stale_connection_without_leaking_pending() {
    let bridge = ExtensionBridge::new();
    let (conn1, tx1, mut rx1, mut shutdown1) = bridge.register_connection().await;
    bridge.handle_inbound(
        conn1,
        &json!({"type": "hello", "browser": "Chrome", "version": "1.0", "agent_windows": 3})
            .to_string(),
        &tx1,
    );
    assert_eq!(bridge.status()["agent_windows"], 3);

    let b1 = bridge.clone();
    let pending_on_conn1 =
        tokio::spawn(async move { b1.call("tabs.list", json!({}), 30_000).await });
    let _ = rx1.recv().await.expect("expected request on conn1");

    // New extension connection replaces conn1.
    let (conn2, tx2, mut rx2, _shutdown2) = bridge.register_connection().await;

    // Conn1 must be signaled to shut down and its pending RPC must fail fast.
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut shutdown1)
            .await
            .is_ok(),
        "stale connection shutdown signal did not fire"
    );
    let err = tokio::time::timeout(Duration::from_secs(1), pending_on_conn1)
        .await
        .expect("old pending RPC hung across reconnection")
        .expect("task panicked")
        .expect_err("expected old pending RPC to fail on reconnect");
    assert!(err.to_string().contains("extension reconnected"));
    assert!(bridge.pending.lock().unwrap().is_empty());

    // Conn2 hello sets fresh metadata; stale frame from conn1 must be ignored.
    bridge.handle_inbound(
        conn2,
        &json!({"type": "hello", "browser": "Edge", "version": "2.0", "agent_windows": 2})
            .to_string(),
        &tx2,
    );
    bridge.handle_inbound(
        conn1,
        &json!({"type": "status", "agent_windows": 99}).to_string(),
        &tx1,
    );
    assert_eq!(bridge.status()["agent_windows"], 2);
    assert_eq!(bridge.status()["browser"], "Edge");

    // Late disconnect of conn1 must NOT tear down conn2.
    bridge
        .disconnect_connection(conn1, "extension disconnected")
        .await;
    assert!(bridge.is_connected());
    assert_eq!(bridge.status()["agent_windows"], 2);

    // New RPC on conn2 succeeds cleanly.
    let b2 = bridge.clone();
    let call2 = tokio::spawn(async move { b2.call("tabs.list", json!({}), 5_000).await });
    let req2 = rx2.recv().await.expect("expected request on conn2");
    let req2_val: Value = serde_json::from_str(&req2).unwrap();
    let req2_id = req2_val["id"].as_u64().unwrap();
    bridge.handle_inbound(
        conn2,
        &json!({"id": req2_id, "result": {"ok": true}}).to_string(),
        &tx2,
    );
    let res = call2.await.unwrap().expect("expected conn2 RPC to succeed");
    assert_eq!(res, json!({"ok": true}));
}

#[tokio::test]
async fn malformed_and_oversized_frames_are_safely_ignored() {
    let bridge = ExtensionBridge::new();
    let (conn_id, tx, mut rx, _shutdown_rx) = bridge.register_connection().await;

    bridge.handle_inbound(
        conn_id,
        &json!({"type": "hello", "browser": "Chrome", "version": "0.5", "agent_windows": 2})
            .to_string(),
        &tx,
    );

    // Invalid JSON, non-object JSON, negative counters, unknown IDs, oversized frame.
    bridge.handle_inbound(conn_id, "{not valid json", &tx);
    bridge.handle_inbound(conn_id, "", &tx);
    bridge.handle_inbound(conn_id, "null", &tx);
    bridge.handle_inbound(conn_id, "[1, 2, 3]", &tx);
    bridge.handle_inbound(conn_id, "42", &tx);
    bridge.handle_inbound(
        conn_id,
        &json!({"type": "status", "agent_windows": -5}).to_string(),
        &tx,
    );
    bridge.handle_inbound(
        conn_id,
        &json!({"id": 999_999, "result": {"ghost": true}}).to_string(),
        &tx,
    );
    let oversized = "a".repeat(MAX_INBOUND_FRAME_BYTES + 1);
    bridge.handle_inbound(conn_id, &oversized, &tx);

    // Bridge state remains intact and responsive.
    assert_eq!(bridge.status()["agent_windows"], 2);
    bridge.handle_inbound(conn_id, &json!({"type": "ping"}).to_string(), &tx);
    let pong = rx.recv().await.expect("expected pong response");
    assert_eq!(
        serde_json::from_str::<Value>(&pong).unwrap()["type"],
        "pong"
    );
}

#[tokio::test]
async fn status_and_agent_windows_lifecycle_accuracy() {
    let bridge = ExtensionBridge::new();
    let (conn_id, tx, _rx, _shutdown_rx) = bridge.register_connection().await;

    let st = bridge.status();
    assert_eq!(st["connected"], true);
    assert_eq!(st["agent_windows"], 0);
    assert!(st["connected_since"].is_string());

    bridge.handle_inbound(
        conn_id,
        &json!({"type": "hello", "browser": "Chrome", "version": "0.5.0", "agent_windows": 1})
            .to_string(),
        &tx,
    );
    let st = bridge.status();
    assert_eq!(st["browser"], "Chrome");
    assert_eq!(st["version"], "0.5.0");
    assert_eq!(st["agent_windows"], 1);

    bridge.handle_inbound(
        conn_id,
        &json!({"type": "status", "agent_windows": 4}).to_string(),
        &tx,
    );
    assert_eq!(bridge.status()["agent_windows"], 4);

    bridge
        .disconnect_connection(conn_id, "extension disconnected")
        .await;
    assert_eq!(
        bridge.status(),
        json!({
            "connected": false,
            "browser": null,
            "version": null,
            "agent_windows": 0,
            "connected_since": null,
        })
    );
}

#[tokio::test]
async fn websocket_end_to_end_disconnect_failfast() {
    use axum::{extract::ws::WebSocketUpgrade, routing::get, Router};
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let bridge = ExtensionBridge::new();
    let router_bridge = bridge.clone();
    let app = Router::new().route(
        "/ws",
        get(move |ws: WebSocketUpgrade| {
            let b = router_bridge.clone();
            async move { ws.on_upgrade(move |sock| ExtensionBridge::handle_ws(sock, b)) }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (mut client, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
        .await
        .unwrap();

    // Send hello and wait briefly for bridge to process it.
    client
        .send(WsMsg::Text(
            json!({"type": "hello", "browser": "Chrome", "version": "1.0", "agent_windows": 1})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

    for _ in 0..50 {
        if bridge.status()["browser"] == "Chrome" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(bridge.is_connected());
    assert_eq!(bridge.status()["agent_windows"], 1);

    // Start a long-timeout call, wait for it to reach the WS client, then abruptly drop client.
    let b_call = bridge.clone();
    let call_task = tokio::spawn(async move { b_call.call("tabs.list", json!({}), 30_000).await });
    let _ = tokio::time::timeout(Duration::from_secs(2), client.next())
        .await
        .expect("client did not receive RPC frame");

    let start = std::time::Instant::now();
    drop(client);

    let err = tokio::time::timeout(Duration::from_secs(2), call_task)
        .await
        .expect("in-flight WS call hung after client disconnect")
        .expect("call task panicked")
        .expect_err("expected RPC error on WS disconnect");
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(err.to_string().contains("extension disconnected"));

    server.abort();
}

#[tokio::test]
async fn notify_and_inbound_handoff_resolve_roundtrip() {
    let bridge = ExtensionBridge::new();
    let hub = crate::handoff::HandoffHub::new();
    bridge.attach_handoffs(hub.clone());

    assert!(!bridge.notify("handoff_show", json!({"id": "x"})).await);

    let (conn_id, tx, mut rx, _shutdown_rx) = bridge.register_connection().await;
    assert!(
        bridge
            .notify("handoff_show", json!({"id": "ho-1", "message": "Sign in"}))
            .await
    );
    let frame = rx.recv().await.expect("expected notify frame");
    let parsed: Value = serde_json::from_str(&frame).unwrap();
    assert_eq!(parsed["type"], "notify");
    assert_eq!(parsed["method"], "handoff_show");
    assert_eq!(parsed["params"]["id"], "ho-1");

    let hub_bg = hub.clone();
    let waiter = tokio::spawn(async move {
        hub_bg
            .request(
                "gemini",
                Some("7".into()),
                None,
                "Finish 2FA",
                Some(5_000),
                false,
            )
            .await
            .unwrap()
    });
    let mut hid = String::new();
    for _ in 0..40 {
        if let Some(first) = hub.list_pending().first() {
            hid = first.id.clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!hid.is_empty());
    bridge.handle_inbound(
        conn_id,
        &json!({"type": "handoff_resolve", "id": hid, "approved": true, "reply": "signed in"})
            .to_string(),
        &tx,
    );
    let outcome = waiter.await.unwrap();
    assert_eq!(outcome.status, "resolved");
    assert!(outcome.approved);
    assert_eq!(outcome.user_reply.as_deref(), Some("signed in"));
}

#[tokio::test]
async fn dropped_call_future_cleans_up_pending_map() {
    let bridge = ExtensionBridge::new();
    let (_conn_id, _tx, mut rx, _shutdown_rx) = bridge.register_connection().await;

    let b = bridge.clone();
    let handle = tokio::spawn(async move {
        let _ = b
            .call("browser_tabs", json!({"action": "list"}), 30_000)
            .await;
    });

    // Wait until the outbound RPC frame has been sent (guaranteeing pending entry exists).
    let _frame = rx.recv().await.expect("expected outbound RPC frame");
    assert_eq!(bridge.pending.lock().unwrap().len(), 1);

    handle.abort();
    let _ = handle.await;
    assert_eq!(
        bridge.pending.lock().unwrap().len(),
        0,
        "aborted call() future must remove its pending entry via PendingGuard"
    );
}

#[tokio::test]
async fn saturated_outbound_queue_fails_fast_cleans_pending_and_disconnects_without_deadlock() {
    let bridge = ExtensionBridge::new();
    let (conn_id, tx, _rx, _shutdown_rx) = bridge.register_connection().await;

    for i in 0..MAX_OUTBOUND_QUEUE {
        tx.try_send(format!("{{\"fill\":{i}}}"))
            .expect("queue should accept up to MAX_OUTBOUND_QUEUE");
    }

    // notify() returns false immediately when outbound queue is full.
    assert!(!bridge.notify("handoff_show", json!({"id": "bp"})).await);

    // Redundant pong frame is dropped without blocking when queue is full.
    bridge.handle_inbound(conn_id, &json!({"type": "ping"}).to_string(), &tx);

    // call() fails fast with backpressure and PendingGuard leaves pending empty.
    let start = std::time::Instant::now();
    let err = bridge
        .call("tabs.list", json!({}), 5_000)
        .await
        .expect_err("expected backpressure error when outbound queue is full");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "call() did not fail fast under backpressure: {:?}",
        start.elapsed()
    );
    assert!(
        err.to_string()
            .contains("extension outbound queue full (backpressure)"),
        "unexpected error: {err}"
    );
    assert!(
        bridge.pending.lock().unwrap().is_empty(),
        "PendingGuard must leave pending map empty after backpressure error"
    );

    // disconnect_connection() completes immediately without deadlock.
    tokio::time::timeout(
        Duration::from_secs(1),
        bridge.disconnect_connection(conn_id, "extension disconnected"),
    )
    .await
    .expect("disconnect_connection deadlocked under backpressure");
    assert!(!bridge.is_connected());
}
