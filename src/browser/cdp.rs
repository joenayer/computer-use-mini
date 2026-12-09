use super::BrowserEngine;
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_tungstenite::tungstenite::Message;

const DEFAULT_CDP_PORT: u16 = 9222;
const MAX_RING_EVENTS: usize = 200;
const PROFILE_CACHE_TTL: Duration = Duration::from_secs(10);
const MAX_CONSOLE_TEXT_CHARS: usize = 512;
const MAX_NETWORK_URL_CHARS: usize = 240;

fn is_cdp_disconnect_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("CDP session disconnected")
        || msg.contains("CDP session channel closed")
        || msg.contains("CDP WebSocket closed")
}

fn truncate_text(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars || s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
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

#[derive(Clone, Debug)]
pub(super) struct ActiveProfile {
    pub(super) kind: &'static str,        // "user" | "agent"
    pub(super) attach_mode: &'static str, // "devtools_active_port_http" | "devtools_active_port_ws" | "cdp_port"
    pub(super) http_base: Option<String>,
    pub(super) browser_ws: Option<String>,
    pub(super) cdp_port: u16,
}

pub(super) struct TabSession {
    tx: mpsc::UnboundedSender<String>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    pub(super) console_logs: Arc<Mutex<VecDeque<Value>>>,
    pub(super) network_events: Arc<Mutex<VecDeque<Value>>>,
    pub(super) pending_dialog: Arc<Mutex<Option<Value>>>,
    dialog_notify: Arc<Notify>,
    pub(super) load_gen: Arc<AtomicU64>,
    load_notify: Arc<Notify>,
}

impl TabSession {
    pub(super) async fn connect(ws_url: &str) -> Result<Arc<Self>> {
        let (ws_stream, _) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(ws_url),
        )
        .await
        .map_err(|_| anyhow!("CDP WebSocket connect timed out for {ws_url}"))??;

        let (mut write, mut read) = ws_stream.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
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
                                        Self::record_event(
                                            method,
                                            params,
                                            &console_bg,
                                            &net_bg,
                                            &dialog_bg,
                                            &dialog_notify_bg,
                                            &load_gen_bg,
                                            &load_notify_bg,
                                        );
                                    }
                                }
                            }
                            Some(Ok(Message::Ping(payload))) => {
                                let _ = write.send(Message::Pong(payload)).await;
                            }
                            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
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

        // Enable core CDP domains concurrently once per persistent session
        let _ = tokio::join!(
            sess.call("Page.enable", json!({})),
            sess.call("Runtime.enable", json!({})),
            sess.call("Network.enable", json!({})),
            sess.call("DOM.enable", json!({})),
        );

        Ok(sess)
    }

    fn push_ring(ring: &Arc<Mutex<VecDeque<Value>>>, item: Value) {
        let mut q = ring.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_RING_EVENTS {
            q.pop_front();
        }
        q.push_back(item);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_event(
        method: &str,
        params: &Value,
        console: &Arc<Mutex<VecDeque<Value>>>,
        network: &Arc<Mutex<VecDeque<Value>>>,
        dialog: &Arc<Mutex<Option<Value>>>,
        dialog_notify: &Arc<Notify>,
        load_gen: &Arc<AtomicU64>,
        load_notify: &Arc<Notify>,
    ) {
        match method {
            "Runtime.consoleAPICalled" => {
                let kind = params.get("type").and_then(|v| v.as_str()).unwrap_or("log");
                let args: Vec<String> = params
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .map(|a| {
                                a.get("value")
                                    .map(|v| match v {
                                        Value::String(s) => s.clone(),
                                        other => other.to_string(),
                                    })
                                    .or_else(|| {
                                        a.get("description")
                                            .and_then(|d| d.as_str())
                                            .map(|s| s.to_string())
                                    })
                                    .unwrap_or_else(|| a.to_string())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let text = truncate_text(&args.join(" "), MAX_CONSOLE_TEXT_CHARS);
                Self::push_ring(console, json!({"level": kind, "text": text}));
            }
            "Runtime.exceptionThrown" => {
                let details = params.get("exceptionDetails").unwrap_or(&Value::Null);
                let raw_text = details
                    .pointer("/exception/description")
                    .or_else(|| details.get("text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("uncaught exception");
                let text = truncate_text(raw_text, MAX_CONSOLE_TEXT_CHARS);
                Self::push_ring(console, json!({"level": "exception", "text": text}));
            }
            "Network.requestWillBeSent" => {
                let raw_url = params
                    .pointer("/request/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !raw_url.starts_with("data:") {
                    let url = truncate_text(raw_url, MAX_NETWORK_URL_CHARS);
                    Self::push_ring(
                        network,
                        json!({
                            "event": "request",
                            "request_id": params["requestId"],
                            "method": params.pointer("/request/method"),
                            "url": url,
                            "type": params["type"]
                        }),
                    );
                }
            }
            "Network.responseReceived" => {
                let raw_url = params
                    .pointer("/response/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !raw_url.starts_with("data:") {
                    let url = truncate_text(raw_url, MAX_NETWORK_URL_CHARS);
                    let req_id = params.get("requestId").and_then(|v| v.as_str());
                    let mut q = network.lock().unwrap_or_else(|e| e.into_inner());
                    let merged = if let Some(rid) = req_id {
                        if let Some(existing) = q
                            .iter_mut()
                            .rev()
                            .find(|e| e.get("request_id").and_then(|v| v.as_str()) == Some(rid))
                        {
                            existing["event"] = json!("completed");
                            if let Some(status) = params.pointer("/response/status") {
                                existing["status"] = status.clone();
                            }
                            if let Some(mime) = params.pointer("/response/mimeType") {
                                existing["mime"] = mime.clone();
                            }
                            if !url.is_empty() {
                                existing["url"] = json!(url);
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if !merged {
                        if q.len() >= MAX_RING_EVENTS {
                            q.pop_front();
                        }
                        q.push_back(json!({
                            "event": "response",
                            "request_id": params["requestId"],
                            "status": params.pointer("/response/status"),
                            "url": url,
                            "mime": params.pointer("/response/mimeType")
                        }));
                    }
                }
            }
            "Network.loadingFailed" => {
                let req_id = params.get("requestId").and_then(|v| v.as_str());
                let mut q = network.lock().unwrap_or_else(|e| e.into_inner());
                let merged = if let Some(rid) = req_id {
                    if let Some(existing) = q
                        .iter_mut()
                        .rev()
                        .find(|e| e.get("request_id").and_then(|v| v.as_str()) == Some(rid))
                    {
                        existing["event"] = json!("failed");
                        if let Some(err) = params.get("errorText") {
                            existing["error"] = err.clone();
                        }
                        if let Some(canceled) = params.get("canceled") {
                            existing["canceled"] = canceled.clone();
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !merged {
                    if q.len() >= MAX_RING_EVENTS {
                        q.pop_front();
                    }
                    q.push_back(json!({
                        "event": "failed",
                        "request_id": params["requestId"],
                        "error": params["errorText"],
                        "canceled": params["canceled"]
                    }));
                }
            }
            "Page.javascriptDialogOpening" => {
                *dialog.lock().unwrap_or_else(|e| e.into_inner()) = Some(json!({
                    "type": params["type"],
                    "message": params["message"],
                    "default_prompt": params["defaultPrompt"],
                    "url": params["url"]
                }));
                dialog_notify.notify_waiters();
            }
            "Page.javascriptDialogClosed" => {
                *dialog.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            "Page.loadEventFired" | "Page.domContentEventFired" => {
                load_gen.fetch_add(1, Ordering::SeqCst);
                load_notify.notify_waiters();
            }
            _ => {}
        }
    }

    pub(super) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub(super) async fn wait_for_load_after(&self, before_gen: u64, timeout: Duration) -> bool {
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

    pub(super) async fn call_dialog_aware(&self, method: &str, params: Value) -> Result<Value> {
        if !self.is_alive() {
            return Err(anyhow!("CDP session disconnected"));
        }
        if let Some(dlg) = self
            .pending_dialog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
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
        if self.tx.send(payload).is_err() {
            self.alive.store(false, Ordering::SeqCst);
            return Err(anyhow!("CDP session channel closed"));
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        loop {
            let notified = self.dialog_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some(dlg) = self
                .pending_dialog
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                return Ok(json!({"dialog_opened": dlg}));
            }

            if !self.is_alive() {
                return Err(anyhow!("CDP WebSocket closed before response to {method}"));
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("CDP {method} timed out after 25s"));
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
                            return Err(anyhow!("CDP {method} timed out after 25s"));
                        }
                    };
                    if let Some(err) = resp_val.get("error") {
                        return Err(anyhow!("CDP {method} error: {err}"));
                    }
                    return Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})));
                }
                _ = &mut notified => {
                    if let Some(dlg) = self
                        .pending_dialog
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                    {
                        return Ok(json!({"dialog_opened": dlg}));
                    }
                    if !self.is_alive() {
                        return Err(anyhow!("CDP WebSocket closed before response to {method}"));
                    }
                }
            }
        }
    }

    pub(super) async fn call(&self, method: &str, params: Value) -> Result<Value> {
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
        if self.tx.send(payload).is_err() {
            self.alive.store(false, Ordering::SeqCst);
            return Err(anyhow!("CDP session channel closed"));
        }

        let resp_val = match tokio::time::timeout(Duration::from_secs(25), resp_rx).await {
            Ok(Ok(v)) => v,
            Ok(Err(_)) => {
                self.alive.store(false, Ordering::SeqCst);
                return Err(anyhow!("CDP WebSocket closed before response to {method}"));
            }
            Err(_) => {
                return Err(anyhow!("CDP {method} timed out after 25s"));
            }
        };

        if let Some(err) = resp_val.get("error") {
            return Err(anyhow!("CDP {method} error: {err}"));
        }
        Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})))
    }
}

impl BrowserEngine {
    pub(super) async fn invalidate_profile_cache(&self) {
        *self.cached_profile.lock().await = None;
    }

    fn home_dir() -> PathBuf {
        crate::guard::user_home_dir()
    }

    fn detect_browser_bin() -> String {
        if let Ok(bin) = std::env::var("MINI_MCP_BROWSER_BIN") {
            if !bin.trim().is_empty() {
                return bin;
            }
        }
        #[cfg(target_os = "macos")]
        {
            for path in [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ] {
                if std::path::Path::new(path).exists() {
                    return path.to_string();
                }
            }
        }
        #[cfg(unix)]
        {
            for candidate in [
                "google-chrome",
                "chromium",
                "chromium-browser",
                "brave-browser",
            ] {
                if std::process::Command::new("which")
                    .arg(candidate)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {
                    return candidate.to_string();
                }
            }
            "google-chrome".to_string()
        }
        #[cfg(windows)]
        {
            let roots = [
                std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
                std::env::var("ProgramFiles(x86)")
                    .unwrap_or_else(|_| r"C:\Program Files (x86)".into()),
                std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
                    Self::home_dir()
                        .join("AppData")
                        .join("Local")
                        .to_string_lossy()
                        .to_string()
                }),
            ];
            let rels = [
                r"Google\Chrome\Application\chrome.exe",
                r"Microsoft\Edge\Application\msedge.exe",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
            ];
            for root in &roots {
                for rel in &rels {
                    let p = PathBuf::from(root).join(rel);
                    if p.exists() {
                        return p.to_string_lossy().to_string();
                    }
                }
            }
            "chrome.exe".to_string()
        }
    }

    async fn probe_http_cdp(&self, base: &str) -> bool {
        match self
            .http
            .get(format!("{base}/json/version"))
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        }
    }

    pub(super) async fn browser_ws_call(
        &self,
        ws_url: &str,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let (mut ws, _) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(ws_url),
        )
        .await
        .map_err(|_| anyhow!("browser WS connect timed out"))??;

        let req = json!({"id": 1, "method": method, "params": params});
        ws.send(Message::Text(req.to_string().into())).await?;

        let resp_val = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(msg) = ws.next().await {
                let msg = msg?;
                match msg {
                    Message::Text(txt) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                            if v.get("id").and_then(|i| i.as_u64()) == Some(1) {
                                return Ok::<Value, anyhow::Error>(v);
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Err(anyhow!("browser WS closed before response to {method}"))
        })
        .await
        .map_err(|_| anyhow!("browser WS {method} timed out after 10s"))??;

        let _ = ws.close(None).await;
        if let Some(err) = resp_val.get("error") {
            return Err(anyhow!("browser WS {method} error: {err}"));
        }
        Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})))
    }

    async fn probe_user_chrome(&self) -> Option<ActiveProfile> {
        #[cfg(unix)]
        let active_port_file = Self::home_dir()
            .join(".config")
            .join("google-chrome")
            .join("DevToolsActivePort");
        #[cfg(windows)]
        let active_port_file = std::env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| Self::home_dir().join("AppData").join("Local"))
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("DevToolsActivePort");
        let content = fs::read_to_string(&active_port_file).ok()?;
        let mut lines = content.lines();
        let port: u16 = lines.next()?.trim().parse().ok()?;
        let ws_path = lines
            .next()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let base = format!("http://127.0.0.1:{port}");
        if self.probe_http_cdp(&base).await {
            let browser_ws = if ws_path.starts_with('/') {
                Some(format!("ws://127.0.0.1:{port}{ws_path}"))
            } else {
                None
            };
            return Some(ActiveProfile {
                kind: "user",
                attach_mode: "devtools_active_port_http",
                http_base: Some(base),
                browser_ws,
                cdp_port: port,
            });
        }

        // Chrome 136+ chrome://inspect/#remote-debugging may expose browser WS without HTTP /json/version
        if ws_path.starts_with('/') {
            let ws_url = format!("ws://127.0.0.1:{port}{ws_path}");
            if self
                .browser_ws_call(&ws_url, "Browser.getVersion", json!({}))
                .await
                .is_ok()
            {
                return Some(ActiveProfile {
                    kind: "user",
                    attach_mode: "devtools_active_port_ws",
                    http_base: None,
                    browser_ws: Some(ws_url),
                    cdp_port: port,
                });
            }
        }
        None
    }

    pub(super) async fn ensure_agent_browser(&self) -> Result<ActiveProfile> {
        let port: u16 = std::env::var("MINI_MCP_CDP_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_CDP_PORT);
        let base = format!("http://127.0.0.1:{port}");

        if self.probe_http_cdp(&base).await {
            return Ok(ActiveProfile {
                kind: "agent",
                attach_mode: "cdp_port",
                http_base: Some(base),
                browser_ws: None,
                cdp_port: port,
            });
        }

        // Serialize launch to prevent concurrent races
        let _guard = self.launch_lock.lock().await;
        if self.probe_http_cdp(&base).await {
            return Ok(ActiveProfile {
                kind: "agent",
                attach_mode: "cdp_port",
                http_base: Some(base),
                browser_ws: None,
                cdp_port: port,
            });
        }

        let profile_dir = std::env::var("MINI_MCP_CHROME_PROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                #[cfg(unix)]
                {
                    Self::home_dir().join(".config").join("google-chrome-mcp")
                }
                #[cfg(windows)]
                {
                    std::env::var("LOCALAPPDATA")
                        .map(PathBuf::from)
                        .unwrap_or_else(|_| Self::home_dir().join("AppData").join("Local"))
                        .join("computer-use-mini")
                        .join("chrome-agent")
                }
            });
        let _ = fs::create_dir_all(&profile_dir);

        // Clear stale SingletonLock only after failed probe
        let lock_file = profile_dir.join("SingletonLock");
        if lock_file.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&lock_file);
        }

        // Clean up any previously tracked exited/stale agent browser child before spawning
        {
            let mut slot = self.agent_child.lock().await;
            if let Some(mut old) = slot.take() {
                let _ = old.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), old.wait()).await;
            }
        }

        let bin = Self::detect_browser_bin();
        let mut cmd = Command::new(&bin);
        cmd.args([
            "--headless=new",
            &format!("--remote-debugging-port={port}"),
            "--remote-debugging-address=127.0.0.1",
            &format!("--user-data-dir={}", profile_dir.display()),
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1440,900",
            "--disable-background-timer-throttling",
            "--password-store=basic",
            "--use-mock-keychain",
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("failed to launch agent browser '{bin}': {e}"))?;

        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if let Ok(Some(status)) = child.try_wait() {
                return Err(anyhow!(
                    "Agent browser '{bin}' exited early with status {status} before CDP became ready on {base}"
                ));
            }
            if self.probe_http_cdp(&base).await {
                *self.agent_child.lock().await = Some(child);
                return Ok(ActiveProfile {
                    kind: "agent",
                    attach_mode: "cdp_port",
                    http_base: Some(base),
                    browser_ws: None,
                    cdp_port: port,
                });
            }
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        Err(anyhow!(
            "Agent browser '{bin}' CDP did not become ready on {base} within 6s"
        ))
    }

    pub(super) async fn resolve_profile(&self, args: &Value) -> Result<ActiveProfile> {
        let req = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        {
            let cache = self.cached_profile.lock().await;
            if let Some((ref cached_req, ref profile, ts)) = *cache {
                if cached_req == req && ts.elapsed() < PROFILE_CACHE_TTL {
                    return Ok(profile.clone());
                }
            }
        }
        let resolved = match req {
            "user" => self.probe_user_chrome().await.ok_or_else(|| {
                anyhow!(
                    "User Chrome profile is not reachable via ~/.config/google-chrome/DevToolsActivePort. Enable chrome://inspect/#remote-debugging in your Chrome, use desktop_advanced(op='browser_prepare'), or pass profile='agent'."
                )
            })?,
            "agent" => self.ensure_agent_browser().await?,
            "auto" => {
                if let Some(p) = self.probe_user_chrome().await {
                    p
                } else {
                    self.ensure_agent_browser().await?
                }
            }
            other => {
                return Err(anyhow!(
                    "unknown profile '{other}'; use auto, user, or agent"
                ))
            }
        };
        *self.cached_profile.lock().await =
            Some((req.to_string(), resolved.clone(), Instant::now()));
        Ok(resolved)
    }

    async fn prune_dead_sessions(&self, profile: &ActiveProfile, live_target_ids: &[String]) {
        let prefix = format!("{}:", profile.kind);
        let live_set: HashSet<&str> = live_target_ids.iter().map(|s| s.as_str()).collect();
        {
            let mut map = self.sessions.lock().await;
            map.retain(|k, sess| {
                if !sess.is_alive() {
                    return false;
                }
                if let Some(tid) = k.strip_prefix(&prefix) {
                    return live_set.contains(tid);
                }
                true
            });
        }
        {
            let mut snaps = self
                .last_snapshots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            snaps.retain(|k, _| {
                if let Some(tid) = k.strip_prefix(&prefix) {
                    return live_set.contains(tid);
                }
                true
            });
        }
    }

    pub(super) async fn list_raw_targets(&self, profile: &ActiveProfile) -> Result<Vec<Value>> {
        let targets: Vec<Value> = if let Some(ref base) = profile.http_base {
            let resp = match self.http.get(format!("{base}/json/list")).send().await {
                Ok(r) => r,
                Err(e) => {
                    self.invalidate_profile_cache().await;
                    return Err(e.into());
                }
            };
            if !resp.status().is_success() {
                self.invalidate_profile_cache().await;
                return Err(anyhow!("CDP /json/list HTTP {}", resp.status()));
            }
            let raw: Vec<Value> = resp.json().await?;
            raw.into_iter()
                .filter(|t| t.get("type").and_then(|v| v.as_str()) == Some("page"))
                .collect()
        } else if let Some(ref bws) = profile.browser_ws {
            let res = match self
                .browser_ws_call(bws, "Target.getTargets", json!({}))
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    self.invalidate_profile_cache().await;
                    return Err(e);
                }
            };
            let infos = res
                .get("targetInfos")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let port = profile.cdp_port;
            infos
                .into_iter()
                .filter(|t| t.get("type").and_then(|v| v.as_str()) == Some("page"))
                .map(|t| {
                    let tid = t["targetId"].as_str().unwrap_or("");
                    json!({
                        "id": tid,
                        "title": t["title"],
                        "url": t["url"],
                        "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/{tid}")
                    })
                })
                .collect()
        } else {
            return Err(anyhow!("no CDP endpoint available"));
        };

        let live_ids: Vec<String> = targets
            .iter()
            .filter_map(|t| t.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect();
        self.prune_dead_sessions(profile, &live_ids).await;
        Ok(targets)
    }

    async fn call_tab_cdp_inner(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
        dialog_aware: bool,
    ) -> Result<Value> {
        let first = if dialog_aware {
            sess.call_dialog_aware(method, params.clone()).await
        } else {
            sess.call(method, params.clone()).await
        };
        match first {
            Ok(v) => Ok(v),
            Err(e) if is_cdp_disconnect_error(&e) => {
                self.invalidate_profile_cache().await;
                let key = format!("{}:{tab_id}", profile.kind);
                self.sessions.lock().await.remove(&key);
                let (_, fresh) = self.get_tab_session(profile, Some(tab_id)).await?;
                *sess = fresh;
                if dialog_aware {
                    sess.call_dialog_aware(method, params).await
                } else {
                    sess.call(method, params).await
                }
            }
            Err(e) => Err(e),
        }
    }

    pub(super) async fn call_tab_cdp(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.call_tab_cdp_inner(profile, tab_id, sess, method, params, false)
            .await
    }

    pub(super) async fn call_tab_cdp_dialog_aware(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.call_tab_cdp_inner(profile, tab_id, sess, method, params, true)
            .await
    }

    pub(super) async fn get_tab_session(
        &self,
        profile: &ActiveProfile,
        tab_id: Option<&str>,
    ) -> Result<(String, Arc<TabSession>)> {
        if let Some(id) = tab_id {
            let key = format!("{}:{id}", profile.kind);
            let map = self.sessions.lock().await;
            if let Some(existing) = map.get(&key) {
                if existing.is_alive() {
                    return Ok((id.to_string(), existing.clone()));
                }
            }
        }

        let targets = self.list_raw_targets(profile).await?;
        let target = if let Some(id) = tab_id {
            targets
                .into_iter()
                .find(|t| t.get("id").and_then(|v| v.as_str()) == Some(id))
                .ok_or_else(|| anyhow!("tab '{id}' not found in profile '{}'", profile.kind))?
        } else {
            targets
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no open browser tabs; use browser_tabs action='open'"))?
        };
        let id = target
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let ws_url = target
            .get("webSocketDebuggerUrl")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("tab '{id}' has no webSocketDebuggerUrl"))?
            .to_string();

        let key = format!("{}:{id}", profile.kind);
        {
            let map = self.sessions.lock().await;
            if let Some(existing) = map.get(&key) {
                if existing.is_alive() {
                    return Ok((id, existing.clone()));
                }
            }
        }

        let new_sess = match TabSession::connect(&ws_url).await {
            Ok(s) => s,
            Err(e) => {
                self.invalidate_profile_cache().await;
                return Err(e);
            }
        };
        self.sessions.lock().await.insert(key, new_sess.clone());
        Ok((id, new_sess))
    }

    pub(super) async fn evict_tab(&self, profile: &ActiveProfile, tab_id: &str) {
        let key = format!("{}:{tab_id}", profile.kind);
        self.sessions.lock().await.remove(&key);
        self.last_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    pub(super) fn profile_meta(profile: &ActiveProfile) -> Value {
        json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_event_merges_network_lifecycle_and_truncates_url() {
        let console = Arc::new(Mutex::new(VecDeque::new()));
        let network = Arc::new(Mutex::new(VecDeque::new()));
        let dialog = Arc::new(Mutex::new(None));
        let dialog_notify = Arc::new(Notify::new());
        let load_gen = Arc::new(AtomicU64::new(0));
        let load_notify = Arc::new(Notify::new());

        let long_url = format!("https://example.com/{}", "a".repeat(300));
        TabSession::record_event(
            "Network.requestWillBeSent",
            &json!({
                "requestId": "req-1",
                "type": "XHR",
                "request": {"method": "GET", "url": long_url}
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Network.responseReceived",
            &json!({
                "requestId": "req-1",
                "response": {
                    "url": long_url,
                    "status": 200,
                    "mimeType": "application/json"
                }
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );

        TabSession::record_event(
            "Network.requestWillBeSent",
            &json!({
                "requestId": "req-2",
                "type": "Fetch",
                "request": {"method": "POST", "url": "https://example.com/fail"}
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Network.loadingFailed",
            &json!({
                "requestId": "req-2",
                "errorText": "net::ERR_FAILED",
                "canceled": false
            }),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );

        let evs = network.lock().unwrap();
        assert_eq!(
            evs.len(),
            2,
            "response/failure should merge into existing request entries"
        );
        assert_eq!(evs[0]["request_id"], "req-1");
        assert_eq!(evs[0]["event"], "completed");
        assert_eq!(evs[0]["status"], 200);
        assert_eq!(evs[0]["mime"], "application/json");
        assert_eq!(evs[0]["method"], "GET");
        let recorded_url = evs[0]["url"].as_str().unwrap();
        assert_eq!(recorded_url.chars().count(), MAX_NETWORK_URL_CHARS);
        assert!(recorded_url.ends_with("..."));

        assert_eq!(evs[1]["request_id"], "req-2");
        assert_eq!(evs[1]["event"], "failed");
        assert_eq!(evs[1]["error"], "net::ERR_FAILED");
        assert_eq!(evs[1]["canceled"], false);
    }

    #[test]
    fn record_event_truncates_console_and_tracks_dialog_and_load_gen() {
        let console = Arc::new(Mutex::new(VecDeque::new()));
        let network = Arc::new(Mutex::new(VecDeque::new()));
        let dialog = Arc::new(Mutex::new(None));
        let dialog_notify = Arc::new(Notify::new());
        let load_gen = Arc::new(AtomicU64::new(0));
        let load_notify = Arc::new(Notify::new());

        let long_msg = "x".repeat(900);
        TabSession::record_event(
            "Runtime.consoleAPICalled",
            &json!({"type": "error", "args": [{"value": long_msg}]}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Runtime.exceptionThrown",
            &json!({"exceptionDetails": {"text": "y".repeat(700)}}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Page.javascriptDialogOpening",
            &json!({"type": "confirm", "message": "Delete?", "defaultPrompt": "", "url": "https://example.com"}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Page.domContentEventFired",
            &json!({}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Page.loadEventFired",
            &json!({}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );

        let logs = console.lock().unwrap();
        assert_eq!(logs.len(), 2);
        let t0 = logs[0]["text"].as_str().unwrap();
        assert_eq!(t0.chars().count(), MAX_CONSOLE_TEXT_CHARS);
        assert!(t0.ends_with("..."));
        let t1 = logs[1]["text"].as_str().unwrap();
        assert_eq!(t1.chars().count(), MAX_CONSOLE_TEXT_CHARS);
        assert!(t1.ends_with("..."));

        assert_eq!(
            dialog.lock().unwrap().as_ref().unwrap()["message"],
            "Delete?"
        );
        assert_eq!(load_gen.load(Ordering::SeqCst), 2);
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

    #[test]
    fn truncate_text_handles_fast_path_and_multibyte_utf8() {
        assert_eq!(truncate_text("hello", 10), "hello");
        assert_eq!(truncate_text("hello", 5), "hello");
        assert_eq!(truncate_text("hello world", 8), "hello...");
        assert_eq!(truncate_text("🚀🔥✨🎉", 4), "🚀🔥✨🎉");
        assert_eq!(truncate_text("🚀🔥✨🎉!", 4), "🚀...");
        assert_eq!(truncate_text("abcdef", 3), "abc");
    }
}
