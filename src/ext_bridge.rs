use axum::extract::ws::{Message, WebSocket};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, RwLock};
use tracing::{info, warn};

#[derive(Debug, Default, Clone)]
struct ExtMeta {
    browser: Option<String>,
    version: Option<String>,
    agent_windows: usize,
    connected_since: Option<String>,
}

type PendingRpcMap = HashMap<u64, oneshot::Sender<Result<Value, String>>>;

#[derive(Clone)]
pub struct ExtensionBridge {
    sender: Arc<RwLock<Option<mpsc::UnboundedSender<String>>>>,
    pending: Arc<Mutex<PendingRpcMap>>,
    next_id: Arc<AtomicU64>,
    connected: Arc<AtomicBool>,
    meta: Arc<Mutex<ExtMeta>>,
}

impl Default for ExtensionBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionBridge {
    pub fn new() -> Self {
        Self {
            sender: Arc::new(RwLock::new(None)),
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            connected: Arc::new(AtomicBool::new(false)),
            meta: Arc::new(Mutex::new(ExtMeta::default())),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> Value {
        let connected = self.is_connected();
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
        let tx = {
            let guard = self.sender.read().await;
            guard.clone()
        };
        let Some(tx) = tx else {
            anyhow::bail!("Browser extension is not connected");
        };

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut map = self
                .pending
                .lock()
                .map_err(|_| anyhow::anyhow!("pending RPC map lock poisoned"))?;
            map.insert(id, resp_tx);
        }

        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();

        if tx.send(payload).is_err() {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&id);
            }
            anyhow::bail!("extension disconnected");
        }

        let dur = Duration::from_millis(timeout_ms.max(1));
        match tokio::time::timeout(dur, resp_rx).await {
            Ok(Ok(Ok(val))) => Ok(val),
            Ok(Ok(Err(err_msg))) => anyhow::bail!("Extension RPC error ({method}): {err_msg}"),
            Ok(Err(_)) => anyhow::bail!("Extension RPC channel closed ({method})"),
            Err(_) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&id);
                }
                anyhow::bail!("Extension RPC timed out after {timeout_ms}ms ({method})");
            }
        }
    }

    pub async fn handle_ws(socket: WebSocket, bridge: ExtensionBridge) {
        let (mut ws_tx, mut ws_rx) = socket.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();

        {
            let mut guard = bridge.sender.write().await;
            *guard = Some(tx.clone());
        }
        bridge.connected.store(true, Ordering::SeqCst);
        if let Ok(mut meta) = bridge.meta.lock() {
            meta.browser = None;
            meta.version = None;
            meta.agent_windows = 0;
            meta.connected_since = Some(Utc::now().to_rfc3339());
        }
        info!("Browser extension WebSocket connected");

        let writer = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if ws_tx.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
        });

        while let Some(frame) = ws_rx.next().await {
            match frame {
                Ok(Message::Text(text)) => {
                    bridge.handle_inbound(&text, &tx);
                }
                Ok(Message::Close(_)) => break,
                Ok(_) => {}
                Err(e) => {
                    warn!("Browser extension WebSocket read error: {e}");
                    break;
                }
            }
        }

        writer.abort();

        let is_current = {
            let mut guard = bridge.sender.write().await;
            if guard.as_ref().is_some_and(|s| s.same_channel(&tx)) {
                *guard = None;
                true
            } else {
                false
            }
        };

        if is_current {
            bridge.connected.store(false, Ordering::SeqCst);
            if let Ok(mut meta) = bridge.meta.lock() {
                meta.browser = None;
                meta.version = None;
                meta.agent_windows = 0;
                meta.connected_since = None;
            }
            bridge.fail_all_pending("extension disconnected");
            info!("Browser extension WebSocket disconnected");
        }
    }

    fn handle_inbound(&self, text: &str, tx: &mpsc::UnboundedSender<String>) {
        let Ok(val) = serde_json::from_str::<Value>(text) else {
            warn!("Ignoring invalid JSON frame from browser extension");
            return;
        };

        if let Some(msg_type) = val.get("type").and_then(|v| v.as_str()) {
            match msg_type {
                "hello" => {
                    if let Ok(mut meta) = self.meta.lock() {
                        if let Some(browser) = val.get("browser").and_then(|v| v.as_str()) {
                            meta.browser = Some(browser.to_string());
                        }
                        if let Some(version) = val.get("version").and_then(|v| v.as_str()) {
                            meta.version = Some(version.to_string());
                        }
                        if let Some(windows) = val.get("agent_windows").and_then(|v| v.as_u64()) {
                            meta.agent_windows = windows as usize;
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
                            meta.agent_windows = windows as usize;
                        }
                    }
                    return;
                }
                "ping" => {
                    let _ = tx.send(json!({"type": "pong"}).to_string());
                    return;
                }
                _ => {}
            }
        }

        if let Some(id) = val.get("id").and_then(|v| v.as_u64()) {
            let waiter = self.pending.lock().ok().and_then(|mut map| map.remove(&id));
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

    fn fail_all_pending(&self, reason: &str) {
        if let Ok(mut map) = self.pending.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(reason.to_string()));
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
}
