use super::{ActiveConn, ExtensionBridge, MAX_INBOUND_FRAME_BYTES, MAX_OUTBOUND_QUEUE};
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

/// Extension sends a keepalive ping every 25s; if no frame arrives for 90s,
/// treat the TCP connection as half-open/dead and drop it cleanly.
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

impl ExtensionBridge {
    pub(super) async fn register_connection(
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

    pub(super) async fn disconnect_connection(&self, conn_id: u64, reason: &str) {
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
                frame = tokio::time::timeout(WS_IDLE_TIMEOUT, ws_rx.next()) => {
                    match frame {
                        Err(_) => {
                            let (browser, version) = bridge.conn_meta();
                            warn!(
                                conn_id,
                                browser = ?browser,
                                version = ?version,
                                idle_secs = WS_IDLE_TIMEOUT.as_secs(),
                                "Browser extension WebSocket idle timeout (half-open peer); closing"
                            );
                            break;
                        }
                        Ok(Some(Ok(Message::Text(text)))) => {
                            bridge.handle_inbound(conn_id, &text, &tx);
                        }
                        Ok(Some(Ok(Message::Close(close_frame)))) => {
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
                        Ok(None) => break,
                        Ok(Some(Ok(_))) => {}
                        Ok(Some(Err(e))) => {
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

    pub(super) fn handle_inbound(&self, conn_id: u64, text: &str, tx: &mpsc::Sender<String>) {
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
                    let _ = tx.try_send(r#"{"type":"pong"}"#.to_string());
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
