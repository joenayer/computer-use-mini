mod ws;

#[cfg(test)]
mod tests;

use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, RwLock};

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
}
