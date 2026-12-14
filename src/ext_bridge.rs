use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, RwLock};
use tracing::{info, warn};

pub(crate) const MAX_INBOUND_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_OUTBOUND_QUEUE: usize = 256;
const MAX_PENDING_RPCS: usize = 256;

#[derive(Debug, Default, Clone)]
struct ExtMeta {
    browser: Option<String>,
    version: Option<String>,
    agent_windows: usize,
    connected_since: Option<String>,
}

struct ActiveConn {
    conn_id: u64,
    tx: mpsc::Sender<String>,
    shutdown: Option<oneshot::Sender<()>>,
}

type PendingRpcMap = HashMap<u64, (u64, oneshot::Sender<Result<Value, String>>)>;

#[derive(Clone)]
pub struct ExtensionBridge {
    active: Arc<RwLock<Option<ActiveConn>>>,
    pending: Arc<Mutex<PendingRpcMap>>,
    next_id: Arc<AtomicU64>,
    next_conn_id: Arc<AtomicU64>,
    current_conn_id: Arc<AtomicU64>,
    connected: Arc<AtomicBool>,
    meta: Arc<Mutex<ExtMeta>>,
    handoffs: Arc<Mutex<Option<crate::handoff::HandoffHub>>>,
}

impl Default for ExtensionBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionBridge {
    pub fn new() -> Self {
        Self {
            active: Arc::new(RwLock::new(None)),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            current_conn_id: Arc::new(AtomicU64::new(0)),
            connected: Arc::new(AtomicBool::new(false)),
            meta: Arc::new(Mutex::new(ExtMeta::default())),
            handoffs: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Attach the daemon's HandoffHub so in-tab Chrome "Done / Cancel" buttons
    /// can resolve pending `browser_act(action="ask_user")` requests over WebSocket.
    pub fn attach_handoffs(&self, handoffs: crate::handoff::HandoffHub) {
        if let Ok(mut guard) = self.handoffs.lock() {
            *guard = Some(handoffs);
        }
    }

    /// Fire-and-forget one-way JSON notification pushed to the connected extension.
    pub async fn notify(&self, method: &str, params: Value) -> bool {
        let payload = json!({
            "type": "notify",
            "method": method,
            "params": params,
        })
        .to_string();
        let guard = self.active.read().await;
        if let Some(conn) = guard.as_ref() {
            conn.tx.try_send(payload).is_ok()
        } else {
            false
        }
    }

    pub fn status(&self) -> Value {
        let connected = self.is_connected();
        if !connected {
            return json!({
                "connected": false,
                "browser": null,
                "version": null,
                "agent_windows": 0,
                "connected_since": null,
            });
        }
        let (browser, version, agent_windows, connected_since) = match self.meta.lock() {
            Ok(m) => (
                m.browser.clone(),
                m.version.clone(),
                m.agent_windows,
                m.connected_since.clone(),
            ),
            Err(_) => (None, None, 0, None),
        };
        json!({
            "connected": connected,
            "browser": browser,
            "version": version,
            "agent_windows": agent_windows,
            "connected_since": connected_since,
        })
    }

    pub async fn call(
        &self,
        method: &str,
        params: Value,
        timeout_ms: u64,
    ) -> anyhow::Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = oneshot::channel();
        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();

        // RAII guard ensures `self.pending` never leaks an entry if this future is dropped/cancelled
        // mid-flight (e.g., MCP client disconnects or an outer `select!` cancels the RPC).
        struct PendingGuard<'a> {
            pending: &'a Mutex<PendingRpcMap>,
            id: u64,
            armed: bool,
        }
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    if let Ok(mut map) = self.pending.lock() {
                        map.remove(&self.id);
                    }
                }
            }
        }

        let mut pending_guard = PendingGuard {
            pending: &self.pending,
            id,
            armed: false,
        };

        // Hold active.read() across pending registration and channel send so a concurrent
        // disconnect or reconnection replacement (which acquires active.write()) cannot
        // miss this request in `fail_pending_for_conn`.
        {
            let guard = self.active.read().await;
            let Some(conn) = guard.as_ref() else {
                anyhow::bail!("Browser extension is not connected");
            };
            {
                let mut map = self
                    .pending
                    .lock()
                    .map_err(|_| anyhow::anyhow!("pending RPC map lock poisoned"))?;
                if map.len() >= MAX_PENDING_RPCS {
                    anyhow::bail!(
                        "extension pending RPC limit reached ({MAX_PENDING_RPCS} in flight)"
                    );
                }
                map.insert(id, (conn.conn_id, resp_tx));
                pending_guard.armed = true;
            }
            match conn.tx.try_send(payload) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    anyhow::bail!("extension outbound queue full (backpressure)");
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    anyhow::bail!("extension disconnected");
                }
            }
        }

        let dur = Duration::from_millis(timeout_ms.max(1));
        match tokio::time::timeout(dur, resp_rx).await {
            Ok(Ok(Ok(val))) => {
                pending_guard.armed = false;
                Ok(val)
            }
            Ok(Ok(Err(err_msg))) => {
                pending_guard.armed = false;
                anyhow::bail!("Extension RPC error ({method}): {err_msg}")
            }
            Ok(Err(_)) => {
                pending_guard.armed = false;
                anyhow::bail!("Extension RPC channel closed ({method})")
            }
            Err(_) => {
                anyhow::bail!("Extension RPC timed out after {timeout_ms}ms ({method})")
            }
        }
    }

    async fn register_connection(
        &self,
    ) -> (
        u64,
        mpsc::Sender<String>,
        mpsc::Receiver<String>,
        oneshot::Receiver<()>,
    ) {
        let (tx, rx) = mpsc::channel::<String>(MAX_OUTBOUND_QUEUE);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);

        let old_conn = {
            let mut guard = self.active.write().await;
            let prev = guard.replace(ActiveConn {
                conn_id,
                tx: tx.clone(),
                shutdown: Some(shutdown_tx),
            });
            if let Ok(mut meta) = self.meta.lock() {
                meta.browser = None;
                meta.version = None;
                meta.agent_windows = 0;
                meta.connected_since = Some(crate::time_util::now_rfc3339());
            }
            self.current_conn_id.store(conn_id, Ordering::SeqCst);
            self.connected.store(true, Ordering::SeqCst);
            if let Some(ref prev_conn) = prev {
                self.fail_pending_for_conn(prev_conn.conn_id, "extension reconnected");
            }
            prev
        };

        if let Some(mut old) = old_conn {
            if let Some(sh) = old.shutdown.take() {
                let _ = sh.send(());
            }
            info!("Replaced previous browser extension WebSocket connection");
        }

        (conn_id, tx, rx, shutdown_rx)
    }

    fn conn_meta(&self) -> (Option<String>, Option<String>) {
        match self.meta.lock() {
            Ok(m) => (m.browser.clone(), m.version.clone()),
            Err(_) => (None, None),
        }
    }

    async fn disconnect_connection(&self, conn_id: u64, reason: &str) {
        let (is_current, browser, version) = {
            let mut guard = self.active.write().await;
            self.fail_pending_for_conn(conn_id, reason);
            if guard.as_ref().is_some_and(|c| c.conn_id == conn_id) {
                *guard = None;
                self.current_conn_id.store(0, Ordering::SeqCst);
                self.connected.store(false, Ordering::SeqCst);
                let (b, v) = if let Ok(mut meta) = self.meta.lock() {
                    let prev = (meta.browser.take(), meta.version.take());
                    meta.agent_windows = 0;
                    meta.connected_since = None;
                    prev
                } else {
                    (None, None)
                };
                (true, b, v)
            } else {
                (false, None, None)
            }
        };

        if is_current {
            info!(
                conn_id,
                browser = ?browser,
                version = ?version,
                "Browser extension WebSocket disconnected"
            );
        }
    }

    pub async fn handle_ws(socket: WebSocket, bridge: ExtensionBridge) {
        let (mut ws_tx, mut ws_rx) = socket.split();
        let (conn_id, tx, mut rx, mut shutdown_rx) = bridge.register_connection().await;
        info!(conn_id, "Browser extension WebSocket connected");

        let mut writer = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let Err(e) = ws_tx.send(Message::Text(msg.into())).await {
                    return Some(e.to_string());
                }
            }
            None
        });

        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown_rx => {
                    break;
                }
                res = &mut writer => {
                    let (browser, version) = bridge.conn_meta();
                    match res {
                        Ok(Some(err)) => {
                            warn!(
                                conn_id,
                                browser = ?browser,
                                version = ?version,
                                error = %err,
                                "Browser extension WebSocket writer error"
                            );
                        }
                        Ok(None) => {
                            warn!(
                                conn_id,
                                browser = ?browser,
                                version = ?version,
                                "Browser extension WebSocket writer exited"
                            );
                        }
                        Err(e) => {
                            warn!(
                                conn_id,
                                browser = ?browser,
                                version = ?version,
                                error = %e,
                                "Browser extension WebSocket writer task failed"
                            );
                        }
                    }
                    break;
                }
                frame = ws_rx.next() => {
                    match frame {
                        Some(Ok(Message::Text(text))) => {
                            bridge.handle_inbound(conn_id, &text, &tx);
                        }
                        Some(Ok(Message::Close(close_frame))) => {
                            let (browser, version) = bridge.conn_meta();
                            let close_code = close_frame.as_ref().map(|f| f.code);
                            let close_reason = close_frame.as_ref().map(|f| f.reason.as_str());
                            info!(
                                conn_id,
                                browser = ?browser,
                                version = ?version,
                                close_code = ?close_code,
                                close_reason = ?close_reason,
                                "Browser extension WebSocket closed by peer"
                            );
                            break;
                        }
                        None => break,
                        Some(Ok(_)) => {}
                        Some(Err(e)) => {
                            let (browser, version) = bridge.conn_meta();
                            warn!(
                                conn_id,
                                browser = ?browser,
                                version = ?version,
                                error = %e,
                                "Browser extension WebSocket read error"
                            );
                            break;
                        }
                    }
                }
            }
        }

        writer.abort();
        bridge
            .disconnect_connection(conn_id, "extension disconnected")
            .await;
    }

    fn handle_inbound(&self, conn_id: u64, text: &str, tx: &mpsc::Sender<String>) {
        if self.current_conn_id.load(Ordering::SeqCst) != conn_id {
            return;
        }
        if text.len() > MAX_INBOUND_FRAME_BYTES {
            warn!(
                "Ignoring oversized JSON frame from browser extension ({} bytes > {} max)",
                text.len(),
                MAX_INBOUND_FRAME_BYTES
            );
            return;
        }

        let Ok(val) = serde_json::from_str::<Value>(text) else {
            warn!("Ignoring invalid JSON frame from browser extension");
            return;
        };

        if let Some(msg_type) = val.get("type").and_then(|v| v.as_str()) {
            match msg_type {
                "hello" => {
                    if let Ok(mut meta) = self.meta.lock() {
                        if self.current_conn_id.load(Ordering::SeqCst) != conn_id {
                            return;
                        }
                        if let Some(browser) = val.get("browser").and_then(|v| v.as_str()) {
                            meta.browser = Some(browser.to_string());
                        }
                        if let Some(version) = val.get("version").and_then(|v| v.as_str()) {
                            meta.version = Some(version.to_string());
                        }
                        if let Some(windows) = val.get("agent_windows").and_then(|v| v.as_u64()) {
                            meta.agent_windows = usize::try_from(windows).unwrap_or(usize::MAX);
                        }
                        info!(
                            "Browser extension hello: browser={:?} version={:?} agent_windows={}",
                            meta.browser, meta.version, meta.agent_windows
                        );
                    }
                    return;
                }
                "status" => {
                    if let Some(windows) = val.get("agent_windows").and_then(|v| v.as_u64()) {
                        if let Ok(mut meta) = self.meta.lock() {
                            if self.current_conn_id.load(Ordering::SeqCst) != conn_id {
                                return;
                            }
                            meta.agent_windows = usize::try_from(windows).unwrap_or(usize::MAX);
                        }
                    }
                    return;
                }
                "ping" => {
                    let _ = tx.try_send(json!({"type": "pong"}).to_string());
                    return;
                }
                "handoff_resolve" => {
                    if let Some(id) = val.get("id").and_then(|v| v.as_str()) {
                        let approved = val
                            .get("approved")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                        let reply = val.get("reply").and_then(|v| v.as_str()).map(String::from);
                        let hub = self.handoffs.lock().ok().and_then(|g| g.clone());
                        if let Some(hub) = hub {
                            let ok = hub.resolve(id, approved, reply);
                            info!("In-tab extension handoff_resolve id={id} approved={approved} matched={ok}");
                        }
                    }
                    return;
                }
                _ => {}
            }
        }

        if let Some(id) = val.get("id").and_then(|v| v.as_u64()) {
            let waiter = self.pending.lock().ok().and_then(|mut map| {
                if map.get(&id).is_some_and(|(cid, _)| *cid == conn_id) {
                    map.remove(&id).map(|(_, resp_tx)| resp_tx)
                } else {
                    None
                }
            });
            if let Some(resp_tx) = waiter {
                if let Some(err) = val.get("error") {
                    if !err.is_null() {
                        let msg = err
                            .as_str()
                            .map(|s| s.to_string())
                            .or_else(|| {
                                err.get("message")
                                    .and_then(|m| m.as_str())
                                    .map(|s| s.to_string())
                            })
                            .unwrap_or_else(|| err.to_string());
                        let _ = resp_tx.send(Err(msg));
                        return;
                    }
                }
                let result = val.get("result").cloned().unwrap_or(Value::Null);
                let _ = resp_tx.send(Ok(result));
            }
        }
    }

    fn fail_pending_for_conn(&self, conn_id: u64, reason: &str) {
        if let Ok(mut map) = self.pending.lock() {
            let ids: Vec<u64> = map
                .iter()
                .filter_map(|(&id, (cid, _))| if *cid == conn_id { Some(id) } else { None })
                .collect();
            for id in ids {
                if let Some((_, tx)) = map.remove(&id) {
                    let _ = tx.send(Err(reason.to_string()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let call_task =
            tokio::spawn(async move { b_call.call("tabs.list", json!({}), 30_000).await });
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
}
