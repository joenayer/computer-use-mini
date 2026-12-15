use super::events::{record_event, EventSinks, MAX_RING_EVENTS};
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_tungstenite::tungstenite::Message;

pub(super) fn is_cdp_disconnect_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("CDP session disconnected")
        || msg.contains("CDP session channel closed")
        || msg.contains("CDP WebSocket closed")
}

pub(in crate::browser) fn is_cdp_timeout_error(err: &anyhow::Error) -> bool {
    err.to_string().contains("timed out after")
}

/// RAII guard that removes a pending CDP request ID on drop (timeout, dialog
/// interrupt, disconnect, or future cancellation), preventing map leaks.
struct PendingGuard<'a> {
    pending: &'a Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

const MAX_CDP_OUTBOUND_QUEUE: usize = 256;

pub(in crate::browser) struct TabSession {
    tx: mpsc::Sender<String>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    pub(in crate::browser) console_logs: Arc<Mutex<VecDeque<Value>>>,
    pub(in crate::browser) network_events: Arc<Mutex<VecDeque<Value>>>,
    pub(in crate::browser) pending_dialog: Arc<Mutex<Option<Value>>>,
    dialog_notify: Arc<Notify>,
    pub(in crate::browser) load_gen: Arc<AtomicU64>,
    load_notify: Arc<Notify>,
}

impl TabSession {
    pub(in crate::browser) async fn connect(ws_url: &str) -> Result<Arc<Self>> {
        let (ws_stream, _) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(ws_url),
        )
        .await
        .map_err(|_| anyhow!("CDP WebSocket connect timed out for {ws_url}"))??;

        let (mut write, mut read) = ws_stream.split();
        let (tx, mut rx) = mpsc::channel::<String>(MAX_CDP_OUTBOUND_QUEUE);
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let console_logs: Arc<Mutex<VecDeque<Value>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(MAX_RING_EVENTS)));
        let network_events: Arc<Mutex<VecDeque<Value>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(MAX_RING_EVENTS)));
        let pending_dialog: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let dialog_notify = Arc::new(Notify::new());
        let load_gen = Arc::new(AtomicU64::new(0));
        let load_notify = Arc::new(Notify::new());

        let pending_bg = pending.clone();
        let alive_bg = alive.clone();
        let console_bg = console_logs.clone();
        let net_bg = network_events.clone();
        let dialog_bg = pending_dialog.clone();
        let dialog_notify_bg = dialog_notify.clone();
        let load_gen_bg = load_gen.clone();
        let load_notify_bg = load_notify.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_out = rx.recv() => {
                        match maybe_out {
                            Some(txt) => {
                                if write.send(Message::Text(txt.into())).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    maybe_in = read.next() => {
                        match maybe_in {
                            Some(Ok(Message::Text(txt))) => {
                                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                                    if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
                                        if let Some(ch) = pending_bg
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .remove(&id)
                                        {
                                            let _ = ch.send(v);
                                        }
                                    } else if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
                                        let params = v.get("params").unwrap_or(&Value::Null);
                                        record_event(
                                            method,
                                            params,
                                            &EventSinks {
                                                console: &console_bg,
                                                network: &net_bg,
                                                dialog: &dialog_bg,
                                                dialog_notify: &dialog_notify_bg,
                                                load_gen: &load_gen_bg,
                                                load_notify: &load_notify_bg,
                                            },
                                        );
                                    }
                                }
                            }
                            Some(Ok(Message::Ping(payload))) => {
                                let _ = write.send(Message::Pong(payload)).await;
                            }
                            Some(Err(e)) => {
                                tracing::warn!(error = %e, "CDP tab WebSocket read error");
                                break;
                            }
                            Some(Ok(Message::Close(_))) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            alive_bg.store(false, Ordering::SeqCst);
            dialog_notify_bg.notify_waiters();
            load_notify_bg.notify_waiters();
            let mut map = pending_bg.lock().unwrap_or_else(|e| e.into_inner());
            map.clear();
        });

        let sess = Arc::new(Self {
            tx,
            pending,
            next_id: AtomicU64::new(1),
            alive,
            console_logs,
            network_events,
            pending_dialog,
            dialog_notify,
            load_gen,
            load_notify,
        });

        // Enable core CDP domains concurrently once per persistent session.
        // Use a short bounded timeout so attaching to a tab with an already-open
        // native JS dialog (which pauses Runtime.enable / DOM.enable) never stalls 25s.
        let init_timeout = Duration::from_secs(3);
        let _ = tokio::join!(
            sess.call_with_timeout("Page.enable", json!({}), init_timeout),
            sess.call_dialog_aware_timeout("Runtime.enable", json!({}), init_timeout),
            sess.call_with_timeout("Network.enable", json!({}), init_timeout),
            sess.call_dialog_aware_timeout("DOM.enable", json!({}), init_timeout),
        );

        Ok(sess)
    }

    pub(in crate::browser) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub(in crate::browser) fn pending_dialog_snapshot(&self) -> Option<Value> {
        self.pending_dialog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(in crate::browser) fn clear_pending_dialog(&self) {
        *self
            .pending_dialog
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub(in crate::browser) async fn wait_for_load_after(
        &self,
        before_gen: u64,
        timeout: Duration,
    ) -> bool {
        if self.load_gen.load(Ordering::SeqCst) > before_gen {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.load_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.load_gen.load(Ordering::SeqCst) > before_gen {
                return true;
            }
            if !self.is_alive() {
                return false;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout(remaining, &mut notified)
                .await
                .is_err()
            {
                return self.load_gen.load(Ordering::SeqCst) > before_gen;
            }
        }
    }

    pub(in crate::browser) async fn call_dialog_aware(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.call_dialog_aware_timeout(method, params, Duration::from_secs(25))
            .await
    }

    pub(in crate::browser) async fn call_dialog_aware_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        if !self.is_alive() {
            return Err(anyhow!("CDP session disconnected"));
        }
        if let Some(dlg) = self.pending_dialog_snapshot() {
            return Ok(json!({"dialog_opened": dlg}));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, mut resp_rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, resp_tx);
        let _guard = PendingGuard {
            pending: &self.pending,
            id,
        };

        let payload = json!({"id": id, "method": method, "params": params}).to_string();
        match self.tx.try_send(payload) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(anyhow!("CDP outbound queue full (backpressure)"));
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.alive.store(false, Ordering::SeqCst);
                return Err(anyhow!("CDP session channel closed"));
            }
        }

        let timeout_ms = timeout.as_millis();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.dialog_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some(dlg) = self.pending_dialog_snapshot() {
                return Ok(json!({"dialog_opened": dlg}));
            }

            if !self.is_alive() {
                return Err(anyhow!("CDP WebSocket closed before response to {method}"));
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("CDP {method} timed out after {timeout_ms}ms"));
            }

            tokio::select! {
                res = tokio::time::timeout(remaining, &mut resp_rx) => {
                    let resp_val = match res {
                        Ok(Ok(v)) => v,
                        Ok(Err(_)) => {
                            self.alive.store(false, Ordering::SeqCst);
                            return Err(anyhow!("CDP WebSocket closed before response to {method}"));
                        }
                        Err(_) => {
                            return Err(anyhow!("CDP {method} timed out after {timeout_ms}ms"));
                        }
                    };
                    if let Some(err) = resp_val.get("error") {
                        return Err(anyhow!("CDP {method} error: {err}"));
                    }
                    return Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})));
                }
                _ = &mut notified => {
                    if let Some(dlg) = self.pending_dialog_snapshot() {
                        return Ok(json!({"dialog_opened": dlg}));
                    }
                    if !self.is_alive() {
                        return Err(anyhow!("CDP WebSocket closed before response to {method}"));
                    }
                }
            }
        }
    }

    pub(in crate::browser) async fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.call_with_timeout(method, params, Duration::from_secs(25))
            .await
    }

    pub(in crate::browser) async fn call_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        if !self.is_alive() {
            return Err(anyhow!("CDP session disconnected"));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, resp_tx);
        let _guard = PendingGuard {
            pending: &self.pending,
            id,
        };

        let payload = json!({"id": id, "method": method, "params": params}).to_string();
        match self.tx.try_send(payload) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(anyhow!("CDP outbound queue full (backpressure)"));
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.alive.store(false, Ordering::SeqCst);
                return Err(anyhow!("CDP session channel closed"));
            }
        }

        let timeout_ms = timeout.as_millis();
        let resp_val = match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(v)) => v,
            Ok(Err(_)) => {
                self.alive.store(false, Ordering::SeqCst);
                return Err(anyhow!("CDP WebSocket closed before response to {method}"));
            }
            Err(_) => {
                return Err(anyhow!("CDP {method} timed out after {timeout_ms}ms"));
            }
        };

        if let Some(err) = resp_val.get("error") {
            return Err(anyhow!("CDP {method} error: {err}"));
        }
        Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_session() -> (Arc<TabSession>, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel(16);
        let sess = Arc::new(TabSession {
            tx,
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
            alive: Arc::new(AtomicBool::new(true)),
            console_logs: Arc::new(Mutex::new(VecDeque::new())),
            network_events: Arc::new(Mutex::new(VecDeque::new())),
            pending_dialog: Arc::new(Mutex::new(None)),
            dialog_notify: Arc::new(Notify::new()),
            load_gen: Arc::new(AtomicU64::new(0)),
            load_notify: Arc::new(Notify::new()),
        });
        (sess, rx)
    }

    #[test]
    fn pending_guard_removes_entry_on_drop() {
        let pending: Mutex<HashMap<u64, oneshot::Sender<Value>>> = Mutex::new(HashMap::new());
        {
            let (tx, _rx) = oneshot::channel();
            pending.lock().unwrap().insert(42, tx);
            let _guard = PendingGuard {
                pending: &pending,
                id: 42,
            };
            assert!(pending.lock().unwrap().contains_key(&42));
        }
        assert!(
            !pending.lock().unwrap().contains_key(&42),
            "PendingGuard must remove pending entry when dropped (e.g. future cancelled)"
        );
    }

    #[tokio::test]
    async fn call_dialog_aware_timeout_short_circuits_immediately_when_dialog_open() {
        let (sess, mut rx) = mock_session();
        *sess.pending_dialog.lock().unwrap() = Some(json!({
            "type": "alert",
            "message": "Session expired"
        }));

        let start = tokio::time::Instant::now();
        let res = sess
            .call_dialog_aware_timeout(
                "Runtime.evaluate",
                json!({"expression": "1+1"}),
                Duration::from_secs(4),
            )
            .await
            .expect("should short-circuit with dialog_opened");
        assert!(start.elapsed() < Duration::from_millis(200));
        assert_eq!(res["dialog_opened"]["type"], "alert");
        assert_eq!(res["dialog_opened"]["message"], "Session expired");
        assert!(
            rx.try_recv().is_err(),
            "short-circuit should not send outbound CDP request"
        );
    }

    #[tokio::test]
    async fn call_dialog_aware_timeout_interrupts_inflight_call_on_dialog_opening_and_clears() {
        let (sess, _rx) = mock_session();
        let sess_bg = sess.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            *sess_bg.pending_dialog.lock().unwrap() = Some(json!({
                "type": "confirm",
                "message": "Proceed with refund?"
            }));
            sess_bg.dialog_notify.notify_waiters();
        });

        let start = tokio::time::Instant::now();
        let res = sess
            .call_dialog_aware_timeout(
                "Runtime.evaluate",
                json!({"expression": "document.title"}),
                Duration::from_secs(4),
            )
            .await
            .expect("should wake on dialog_notify");
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(res["dialog_opened"]["type"], "confirm");
        assert_eq!(res["dialog_opened"]["message"], "Proceed with refund?");
        assert!(sess.pending.lock().unwrap().is_empty());

        sess.clear_pending_dialog();
        assert!(sess.pending_dialog_snapshot().is_none());
    }

    #[tokio::test]
    async fn call_dialog_aware_timeout_bounds_stalled_eval_fast() {
        let (sess, _rx) = mock_session();
        let start = tokio::time::Instant::now();
        let err = sess
            .call_dialog_aware_timeout(
                "Runtime.evaluate",
                json!({"expression": "document.body.innerText"}),
                Duration::from_millis(80),
            )
            .await
            .expect_err("stalled eval should time out cleanly");
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(is_cdp_timeout_error(&err), "unexpected error: {err}");
        assert!(sess.pending.lock().unwrap().is_empty());
    }
}
