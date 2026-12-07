use crate::guard;
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio_tungstenite::tungstenite::Message;

const DEFAULT_CDP_PORT: u16 = 9222;
const MAX_RING_EVENTS: usize = 200;

#[derive(Clone, Debug)]
struct ActiveProfile {
    kind: &'static str,        // "user" | "agent"
    attach_mode: &'static str, // "devtools_active_port_http" | "devtools_active_port_ws" | "cdp_port"
    http_base: Option<String>,
    browser_ws: Option<String>,
    cdp_port: u16,
}

struct TabSession {
    tx: mpsc::UnboundedSender<String>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    console_logs: Arc<Mutex<VecDeque<Value>>>,
    network_events: Arc<Mutex<VecDeque<Value>>>,
    pending_dialog: Arc<Mutex<Option<Value>>>,
}

impl TabSession {
    async fn connect(ws_url: &str) -> Result<Arc<Self>> {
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

        let pending_bg = pending.clone();
        let alive_bg = alive.clone();
        let console_bg = console_logs.clone();
        let net_bg = network_events.clone();
        let dialog_bg = pending_dialog.clone();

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
                                        if let Some(ch) = pending_bg.lock().unwrap().remove(&id) {
                                            let _ = ch.send(v);
                                        }
                                    } else if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
                                        let params = v.get("params").cloned().unwrap_or(Value::Null);
                                        Self::record_event(method, params, &console_bg, &net_bg, &dialog_bg);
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
            let mut map = pending_bg.lock().unwrap();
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
        });

        // Enable core CDP domains once per persistent session
        let _ = sess.call("Page.enable", json!({})).await;
        let _ = sess.call("Runtime.enable", json!({})).await;
        let _ = sess.call("Network.enable", json!({})).await;
        let _ = sess.call("DOM.enable", json!({})).await;

        Ok(sess)
    }

    fn push_ring(ring: &Arc<Mutex<VecDeque<Value>>>, item: Value) {
        let mut q = ring.lock().unwrap();
        if q.len() >= MAX_RING_EVENTS {
            q.pop_front();
        }
        q.push_back(item);
    }

    fn record_event(
        method: &str,
        params: Value,
        console: &Arc<Mutex<VecDeque<Value>>>,
        network: &Arc<Mutex<VecDeque<Value>>>,
        dialog: &Arc<Mutex<Option<Value>>>,
    ) {
        match method {
            "Runtime.consoleAPICalled" => {
                let kind = params
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("log");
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
                Self::push_ring(
                    console,
                    json!({"level": kind, "text": args.join(" ")}),
                );
            }
            "Runtime.exceptionThrown" => {
                let details = params.get("exceptionDetails").cloned().unwrap_or(Value::Null);
                let text = details
                    .pointer("/exception/description")
                    .or_else(|| details.get("text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("uncaught exception");
                Self::push_ring(console, json!({"level": "exception", "text": text}));
            }
            "Network.requestWillBeSent" => {
                let url = params
                    .pointer("/request/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !url.starts_with("data:") {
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
                let url = params
                    .pointer("/response/url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !url.starts_with("data:") {
                    Self::push_ring(
                        network,
                        json!({
                            "event": "response",
                            "request_id": params["requestId"],
                            "status": params.pointer("/response/status"),
                            "url": url,
                            "mime": params.pointer("/response/mimeType")
                        }),
                    );
                }
            }
            "Network.loadingFailed" => {
                Self::push_ring(
                    network,
                    json!({
                        "event": "failed",
                        "request_id": params["requestId"],
                        "error": params["errorText"],
                        "canceled": params["canceled"]
                    }),
                );
            }
            "Page.javascriptDialogOpening" => {
                *dialog.lock().unwrap() = Some(json!({
                    "type": params["type"],
                    "message": params["message"],
                    "default_prompt": params["defaultPrompt"],
                    "url": params["url"]
                }));
            }
            "Page.javascriptDialogClosed" => {
                *dialog.lock().unwrap() = None;
            }
            _ => {}
        }
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        if !self.is_alive() {
            return Err(anyhow!("CDP session disconnected"));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, resp_tx);

        let payload = json!({"id": id, "method": method, "params": params}).to_string();
        if self.tx.send(payload).is_err() {
            self.pending.lock().unwrap().remove(&id);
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
                self.pending.lock().unwrap().remove(&id);
                return Err(anyhow!("CDP {method} timed out after 25s"));
            }
        };

        if let Some(err) = resp_val.get("error") {
            return Err(anyhow!("CDP {method} error: {err}"));
        }
        Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})))
    }
}

#[derive(Clone)]
pub struct BrowserEngine {
    http: Client,
    sessions: Arc<AsyncMutex<HashMap<String, Arc<TabSession>>>>,
    last_snapshots: Arc<Mutex<HashMap<String, Vec<String>>>>,
    launch_lock: Arc<AsyncMutex<()>>,
}

impl BrowserEngine {
    pub fn new() -> Self {
        Self {
            http: Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
            sessions: Arc::new(AsyncMutex::new(HashMap::new())),
            last_snapshots: Arc::new(Mutex::new(HashMap::new())),
            launch_lock: Arc::new(AsyncMutex::new(())),
        }
    }

    pub async fn active_session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }

    fn home_dir() -> PathBuf {
        PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/home/user".into()))
    }

    fn detect_browser_bin() -> String {
        if let Ok(bin) = std::env::var("MINI_MCP_BROWSER_BIN") {
            if !bin.trim().is_empty() {
                return bin;
            }
        }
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

    async fn browser_ws_call(&self, ws_url: &str, method: &str, params: Value) -> Result<Value> {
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
                if let Message::Text(txt) = msg {
                    if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                        if v.get("id").and_then(|i| i.as_u64()) == Some(1) {
                            return Ok::<Value, anyhow::Error>(v);
                        }
                    }
                }
            }
            Err(anyhow!("browser WS closed before response to {method}"))
        })
        .await??;

        let _ = ws.close(None).await;
        if let Some(err) = resp_val.get("error") {
            return Err(anyhow!("browser WS {method} error: {err}"));
        }
        Ok(resp_val.get("result").cloned().unwrap_or_else(|| json!({})))
    }

    async fn probe_user_chrome(&self) -> Option<ActiveProfile> {
        let active_port_file = Self::home_dir()
            .join(".config")
            .join("google-chrome")
            .join("DevToolsActivePort");
        let content = fs::read_to_string(&active_port_file).ok()?;
        let mut lines = content.lines();
        let port: u16 = lines.next()?.trim().parse().ok()?;
        let ws_path = lines.next().map(|s| s.trim().to_string()).unwrap_or_default();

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

    async fn ensure_agent_browser(&self) -> Result<ActiveProfile> {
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
            .unwrap_or_else(|_| Self::home_dir().join(".config").join("google-chrome-mcp"));
        let _ = fs::create_dir_all(&profile_dir);

        // Clear stale SingletonLock only after failed probe
        let lock_file = profile_dir.join("SingletonLock");
        if lock_file.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&lock_file);
        }

        let bin = Self::detect_browser_bin();
        let mut child = Command::new(&bin)
            .args([
                "--headless=new",
                &format!("--remote-debugging-port={port}"),
                "--remote-debugging-address=127.0.0.1",
                &format!("--user-data-dir={}", profile_dir.display()),
                "--no-first-run",
                "--no-default-browser-check",
                "--window-size=1440,900",
                "--disable-background-timer-throttling",
                "about:blank",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| anyhow!("failed to launch agent browser '{bin}': {e}"))?;

        // Reap child process asynchronously to prevent zombies
        tokio::spawn(async move {
            let _ = child.wait().await;
        });

        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if self.probe_http_cdp(&base).await {
                return Ok(ActiveProfile {
                    kind: "agent",
                    attach_mode: "cdp_port",
                    http_base: Some(base),
                    browser_ws: None,
                    cdp_port: port,
                });
            }
        }

        Err(anyhow!(
            "Agent browser '{bin}' CDP did not become ready on {base} within 6s"
        ))
    }

    async fn resolve_profile(&self, args: &Value) -> Result<ActiveProfile> {
        let req = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        match req {
            "user" => self.probe_user_chrome().await.ok_or_else(|| {
                anyhow!(
                    "User Chrome profile is not reachable via ~/.config/google-chrome/DevToolsActivePort. Enable chrome://inspect/#remote-debugging in Joel's Chrome, use desktop_advanced(op='browser_prepare'), or pass profile='agent'."
                )
            }),
            "agent" => self.ensure_agent_browser().await,
            "auto" => {
                if let Some(p) = self.probe_user_chrome().await {
                    Ok(p)
                } else {
                    self.ensure_agent_browser().await
                }
            }
            other => Err(anyhow!(
                "unknown profile '{other}'; use auto, user, or agent"
            )),
        }
    }

    async fn list_raw_targets(&self, profile: &ActiveProfile) -> Result<Vec<Value>> {
        if let Some(ref base) = profile.http_base {
            let resp = self.http.get(format!("{base}/json/list")).send().await?;
            if !resp.status().is_success() {
                return Err(anyhow!("CDP /json/list HTTP {}", resp.status()));
            }
            let targets: Vec<Value> = resp.json().await?;
            return Ok(targets
                .into_iter()
                .filter(|t| t.get("type").and_then(|v| v.as_str()) == Some("page"))
                .collect());
        }
        if let Some(ref bws) = profile.browser_ws {
            let res = self
                .browser_ws_call(bws, "Target.getTargets", json!({}))
                .await?;
            let infos = res
                .get("targetInfos")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let port = profile.cdp_port;
            return Ok(infos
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
                .collect());
        }
        Err(anyhow!("no CDP endpoint available"))
    }

    async fn get_tab_session(
        &self,
        profile: &ActiveProfile,
        tab_id: Option<&str>,
    ) -> Result<(String, Arc<TabSession>)> {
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

        let new_sess = TabSession::connect(&ws_url).await?;
        self.sessions
            .lock()
            .await
            .insert(key, new_sess.clone());
        Ok((id, new_sess))
    }

    async fn evict_tab(&self, profile: &ActiveProfile, tab_id: &str) {
        let key = format!("{}:{tab_id}", profile.kind);
        self.sessions.lock().await.remove(&key);
        self.last_snapshots.lock().unwrap().remove(&key);
    }

    fn profile_meta(profile: &ActiveProfile) -> Value {
        json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port
        })
    }

    /// Helper used by fs_write(action='write_pdf') to render HTML/Markdown to PDF bytes.
    pub async fn print_html_to_pdf(&self, html_or_text: &str) -> Result<Vec<u8>> {
        let profile = self.ensure_agent_browser().await?;
        let html = if html_or_text.trim_start().starts_with('<') {
            html_or_text.to_string()
        } else {
            let escaped = html_or_text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            format!(
                "<!doctype html><html><head><meta charset='utf-8'><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:800px;margin:40px auto;line-height:1.5;white-space:pre-wrap;}}</style></head><body>{escaped}</body></html>"
            )
        };
        let encoded = utf8_percent_encode(&html, NON_ALPHANUMERIC).to_string();
        let data_url = format!("data:text/html;charset=utf-8,{encoded}");

        let open_res = self
            .tabs(&json!({"action": "open", "profile": "agent", "url": "about:blank"}))
            .await?;
        let tid = open_res["tab_id"]
            .as_str()
            .ok_or_else(|| anyhow!("failed to open temp PDF tab"))?
            .to_string();

        let (_, sess) = self.get_tab_session(&profile, Some(&tid)).await?;
        sess.call("Page.navigate", json!({"url": data_url})).await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let pdf_res = sess
            .call("Page.printToPDF", json!({"printBackground": true}))
            .await;
        let _ = self
            .tabs(&json!({"action": "close", "profile": "agent", "tab_id": tid}))
            .await;
        let pdf_val = pdf_res?;
        let b64 = pdf_val
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("no PDF data returned"))?;
        let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)?;
        Ok(bytes)
    }

    /// Tool: browser_tabs
    pub async fn tabs(&self, args: &Value) -> Result<Value> {
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("list");
        let profile = self.resolve_profile(args).await?;

        match action {
            "list" => {
                let targets = self.list_raw_targets(&profile).await?;
                let list: Vec<Value> = targets
                    .into_iter()
                    .map(|t| {
                        json!({
                            "tab_id": t["id"],
                            "title": t["title"],
                            "url": t["url"]
                        })
                    })
                    .collect();
                Ok(json!({
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "count": list.len(),
                    "tabs": list
                }))
            }
            "open" => {
                let url = args
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("about:blank");
                if let Some(ref base) = profile.http_base {
                    let encoded = utf8_percent_encode(url, NON_ALPHANUMERIC).to_string();
                    let resp = self
                        .http
                        .put(format!("{base}/json/new?{encoded}"))
                        .send()
                        .await?;
                    if !resp.status().is_success() {
                        return Err(anyhow!("CDP /json/new HTTP {}", resp.status()));
                    }
                    let v: Value = resp.json().await?;
                    return Ok(json!({
                        "opened": true,
                        "profile": profile.kind,
                        "attach_mode": profile.attach_mode,
                        "cdp_port": profile.cdp_port,
                        "tab_id": v["id"],
                        "url": v["url"],
                        "title": v["title"]
                    }));
                }
                if let Some(ref bws) = profile.browser_ws {
                    let v = self
                        .browser_ws_call(bws, "Target.createTarget", json!({"url": url}))
                        .await?;
                    return Ok(json!({
                        "opened": true,
                        "profile": profile.kind,
                        "attach_mode": profile.attach_mode,
                        "cdp_port": profile.cdp_port,
                        "tab_id": v["targetId"],
                        "url": url
                    }));
                }
                Err(anyhow!("no CDP endpoint available"))
            }
            "navigate" => {
                let url = args
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'url' for navigate"))?;
                let (tab_id, sess) = self
                    .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
                    .await?;
                let res = sess.call("Page.navigate", json!({"url": url})).await?;
                let wait_ms = args
                    .get("wait_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2000)
                    .min(15_000);
                if wait_ms > 0 {
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
                    // Brief yield for navigation commit, then poll readyState
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    while tokio::time::Instant::now() < deadline {
                        if let Ok(r) = sess
                            .call(
                                "Runtime.evaluate",
                                json!({"expression": "document.readyState", "returnByValue": true}),
                            )
                            .await
                        {
                            if r.pointer("/result/value").and_then(|v| v.as_str()) == Some("complete") {
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                Ok(json!({
                    "navigated": true,
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "tab_id": tab_id,
                    "url": url,
                    "frame_id": res.get("frameId")
                }))
            }
            "focus" => {
                let tab_id = args
                    .get("tab_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'tab_id'"))?;
                if let Some(ref base) = profile.http_base {
                    let resp = self
                        .http
                        .get(format!("{base}/json/activate/{tab_id}"))
                        .send()
                        .await?;
                    if !resp.status().is_success() {
                        return Err(anyhow!("CDP /json/activate HTTP {}", resp.status()));
                    }
                }
                if let Ok((_, sess)) = self.get_tab_session(&profile, Some(tab_id)).await {
                    let _ = sess.call("Page.bringToFront", json!({})).await;
                }
                Ok(json!({
                    "focused": true,
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "tab_id": tab_id
                }))
            }
            "close" => {
                let tab_id = args
                    .get("tab_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'tab_id'"))?;
                if let Some(ref base) = profile.http_base {
                    let resp = self
                        .http
                        .get(format!("{base}/json/close/{tab_id}"))
                        .send()
                        .await?;
                    if !resp.status().is_success() {
                        return Err(anyhow!("CDP /json/close HTTP {}", resp.status()));
                    }
                } else if let Some(ref bws) = profile.browser_ws {
                    self.browser_ws_call(bws, "Target.closeTarget", json!({"targetId": tab_id}))
                        .await?;
                }
                self.evict_tab(&profile, tab_id).await;
                Ok(json!({
                    "closed": true,
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "tab_id": tab_id
                }))
            }
            other => Err(anyhow!(
                "unknown action '{other}'; use list, open, navigate, focus, or close"
            )),
        }
    }

    /// Tool: browser_snapshot (Shadow DOM + same-origin iframe walker + diff + native MCP image)
    pub async fn snapshot(&self, args: &Value) -> Result<Value> {
        let profile = self.resolve_profile(args).await?;
        let (tab_id, sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;
        let max_elements = args
            .get("max_elements")
            .and_then(|v| v.as_u64())
            .unwrap_or(150);
        let query = args
            .get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        let diff_mode = args.get("since").and_then(|v| v.as_str()) == Some("latest");
        let include_screenshot = args
            .get("include_screenshot")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let js = format!(
            r#"(() => {{
                const q = {q_json};
                const maxEl = {max_elements};
                const sel = 'a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[contenteditable="true"],[onclick]';
                const refMap = {{}};
                window.__mcpRefMap = refMap;
                const rows = [];
                let refIdx = 0;

                function walkRoot(root, ox, oy, prefix) {{
                    if (!root) return;
                    const prevTagged = root.querySelectorAll ? root.querySelectorAll('[data-mcp-ref]') : [];
                    for (const p of prevTagged) p.removeAttribute('data-mcp-ref');

                    const all = root.querySelectorAll ? root.querySelectorAll('*') : [];
                    for (const el of all) {{
                        if (el.matches && el.matches(sel)) {{
                            const rect = el.getBoundingClientRect();
                            const style = (el.ownerDocument.defaultView || window).getComputedStyle(el);
                            if (style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0) {{
                                refIdx++;
                                el.setAttribute('data-mcp-ref', String(refIdx));
                                refMap[refIdx] = {{ el, ox, oy }};
                                const tag = el.tagName.toLowerCase();
                                const role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'button' ? 'button' : tag === 'input' ? (el.type || 'input') : tag);
                                const label = (el.getAttribute('aria-label') || el.innerText || el.placeholder || el.title || el.name || el.value || '').replace(/\s+/g, ' ').trim().slice(0, 80);
                                const val = (tag === 'input' || tag === 'textarea' || tag === 'select') ? String(el.value || '').slice(0, 60) : '';
                                const href = tag === 'a' ? (el.getAttribute('href') || '').slice(0, 80) : '';
                                const line = `[${{refIdx}}]${{prefix}} ${{role}} "${{label}}"${{val ? ' val="' + val + '"' : ''}}${{href ? ' href="' + href + '"' : ''}}`;
                                if (!q || line.toLowerCase().includes(q)) {{
                                    if (rows.length < maxEl) rows.push(line);
                                }}
                            }}
                        }}
                        if (el.shadowRoot) {{
                            walkRoot(el.shadowRoot, ox, oy, prefix + '(shadow)');
                        }}
                        if (el.tagName === 'IFRAME') {{
                            try {{
                                const fdoc = el.contentDocument;
                                if (fdoc) {{
                                    const fr = el.getBoundingClientRect();
                                    walkRoot(fdoc, ox + fr.left, oy + fr.top, prefix + '(iframe)');
                                }}
                            }} catch (_) {{}}
                        }}
                    }}
                }}

                walkRoot(document, 0, 0, '');
                return {{
                    url: location.href,
                    title: document.title,
                    viewport: {{w: window.innerWidth, h: window.innerHeight, scrollY: Math.round(window.scrollY)}},
                    total_interactive: refIdx,
                    rows
                }};
            }})()"#,
            q_json = serde_json::to_string(&query)?,
            max_elements = max_elements
        );

        let eval_res = sess
            .call(
                "Runtime.evaluate",
                json!({"expression": js, "returnByValue": true}),
            )
            .await?;
        let val = eval_res
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let rows: Vec<String> = val
            .get("rows")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let cache_key = format!("{}:{tab_id}", profile.kind);
        let rendered_tree = if diff_mode {
            let mut map = self.last_snapshots.lock().unwrap();
            let prev = map.get(&cache_key).cloned().unwrap_or_default();
            let mut diff_lines = Vec::new();
            for r in &rows {
                if !prev.contains(r) {
                    diff_lines.push(format!("+ {r}"));
                }
            }
            for p in &prev {
                if !rows.contains(p) {
                    diff_lines.push(format!("- {p}"));
                }
            }
            map.insert(cache_key, rows);
            if diff_lines.is_empty() {
                "no change".to_string()
            } else {
                diff_lines.join("\n")
            }
        } else {
            self.last_snapshots
                .lock()
                .unwrap()
                .insert(cache_key, rows.clone());
            rows.join("\n")
        };

        let pending_dialog = sess.pending_dialog.lock().unwrap().clone();

        let mut meta = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "url": val["url"],
            "title": val["title"],
            "viewport": val["viewport"],
            "total_interactive": val["total_interactive"],
            "diff": diff_mode,
            "tree": rendered_tree
        });
        if let Some(dlg) = pending_dialog {
            meta["pending_dialog"] = dlg;
        }

        if include_screenshot {
            let shot = sess
                .call(
                    "Page.captureScreenshot",
                    json!({"format": "jpeg", "quality": 75}),
                )
                .await?;
            if let Some(b64) = shot.get("data").and_then(|v| v.as_str()) {
                return Ok(json!({
                    "content": [
                        {"type": "text", "text": meta.to_string()},
                        {"type": "image", "data": b64, "mimeType": "image/jpeg"}
                    ],
                    "isError": false
                }));
            }
        }

        Ok(meta)
    }

    fn key_info(key: &str) -> (i64, &'static str) {
        match key {
            "Enter" => (13, "Enter"),
            "Tab" => (9, "Tab"),
            "Escape" => (27, "Escape"),
            "Backspace" => (8, "Backspace"),
            "Delete" => (46, "Delete"),
            "ArrowUp" => (38, "ArrowUp"),
            "ArrowDown" => (40, "ArrowDown"),
            "ArrowLeft" => (37, "ArrowLeft"),
            "ArrowRight" => (39, "ArrowRight"),
            "Home" => (36, "Home"),
            "End" => (35, "End"),
            "PageUp" => (33, "PageUp"),
            "PageDown" => (34, "PageDown"),
            "Space" | " " => (32, "Space"),
            _ => (0, ""),
        }
    }

    fn modifier_mask(step: &Value) -> i64 {
        let mut mask = 0i64;
        if let Some(arr) = step.get("modifiers").and_then(|v| v.as_array()) {
            for m in arr {
                match m.as_str().unwrap_or("").to_lowercase().as_str() {
                    "alt" => mask |= 1,
                    "ctrl" | "control" => mask |= 2,
                    "meta" | "cmd" | "command" => mask |= 4,
                    "shift" => mask |= 8,
                    _ => {}
                }
            }
        }
        mask
    }

    /// Tool: browser_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let profile = self.resolve_profile(args).await?;
        let (tab_id, sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

        let steps: Vec<Value> = if let Some(arr) = args.get("steps").and_then(|v| v.as_array()) {
            arr.clone()
        } else {
            vec![args.clone()]
        };

        let mut step_results = Vec::new();

        for step in &steps {
            let action = step
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("step missing 'action'"))?;

            let target_entry_js = if let Some(r) = step.get("ref").and_then(|v| v.as_u64()) {
                format!(
                    "(window.__mcpRefMap && window.__mcpRefMap[{r}]) || (() => {{ const el = document.querySelector('[data-mcp-ref=\"{r}\"]'); return el ? {{el, ox:0, oy:0}} : null; }})()"
                )
            } else if let Some(sel) = step.get("selector").and_then(|v| v.as_str()) {
                format!(
                    "(() => {{ const el = document.querySelector({}); return el ? {{el, ox:0, oy:0}} : null; }})()",
                    serde_json::to_string(sel)?
                )
            } else {
                "null".to_string()
            };

            match action {
                "click" | "double_click" | "right_click" | "hover" => {
                    let (cx, cy) = if let (Some(x), Some(y)) = (
                        step.get("x").and_then(|v| v.as_f64()),
                        step.get("y").and_then(|v| v.as_f64()),
                    ) {
                        (x, y)
                    } else {
                        let locate_js = format!(
                            r#"(() => {{
                                const entry = {target_entry_js};
                                if (!entry || !entry.el) return null;
                                entry.el.scrollIntoView({{block:'center', inline:'center'}});
                                const r = entry.el.getBoundingClientRect();
                                return {{x: entry.ox + r.left + r.width/2, y: entry.oy + r.top + r.height/2}};
                            }})()"#
                        );
                        let res = sess
                            .call(
                                "Runtime.evaluate",
                                json!({"expression": locate_js, "returnByValue": true}),
                            )
                            .await?;
                        if let Some(exc) = res.get("exceptionDetails") {
                            return Err(anyhow!("locate failed: {exc}"));
                        }
                        let pt = res
                            .pointer("/result/value")
                            .filter(|v| !v.is_null())
                            .ok_or_else(|| anyhow!("target element not found for {action}"))?;
                        (
                            pt["x"].as_f64().unwrap_or(0.0),
                            pt["y"].as_f64().unwrap_or(0.0),
                        )
                    };

                    match action {
                        "hover" => {
                            sess.call(
                                "Input.dispatchMouseEvent",
                                json!({"type": "mouseMoved", "x": cx, "y": cy}),
                            )
                            .await?;
                        }
                        "right_click" => {
                            sess.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": cx, "y": cy})).await?;
                            sess.call("Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "right", "clickCount": 1})).await?;
                            sess.call("Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "right", "clickCount": 1})).await?;
                        }
                        "double_click" => {
                            sess.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": cx, "y": cy})).await?;
                            for count in [1, 2] {
                                sess.call("Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": count})).await?;
                                sess.call("Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": count})).await?;
                            }
                        }
                        _ => {
                            sess.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": cx, "y": cy})).await?;
                            sess.call("Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1})).await?;
                            sess.call("Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1})).await?;
                        }
                    }
                    step_results.push(json!({"action": action, "ok": true, "x": cx, "y": cy}));
                }
                "drag" => {
                    let from_x = step.get("from_x").and_then(|v| v.as_f64()).ok_or_else(|| anyhow!("missing 'from_x'"))?;
                    let from_y = step.get("from_y").and_then(|v| v.as_f64()).ok_or_else(|| anyhow!("missing 'from_y'"))?;
                    let to_x = step.get("to_x").and_then(|v| v.as_f64()).ok_or_else(|| anyhow!("missing 'to_x'"))?;
                    let to_y = step.get("to_y").and_then(|v| v.as_f64()).ok_or_else(|| anyhow!("missing 'to_y'"))?;
                    sess.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": from_x, "y": from_y})).await?;
                    sess.call("Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": from_x, "y": from_y, "button": "left", "clickCount": 1})).await?;
                    sess.call("Input.dispatchMouseEvent", json!({"type": "mouseMoved", "x": to_x, "y": to_y, "buttons": 1})).await?;
                    sess.call("Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": to_x, "y": to_y, "button": "left", "clickCount": 1})).await?;
                    step_results.push(json!({"action": "drag", "ok": true}));
                }
                "fill" | "type" => {
                    let text = step
                        .get("text")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing 'text' for {action}"))?;
                    let submit = step
                        .get("submit")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if target_entry_js != "null" {
                        // React/Vue/Angular & contenteditable-safe clear + focus
                        let focus_js = format!(
                            r#"(() => {{
                                const entry = {target_entry_js};
                                if (!entry || !entry.el) return false;
                                const el = entry.el;
                                el.scrollIntoView({{block:'center'}});
                                el.focus();
                                if ({clear}) {{
                                    if (el.isContentEditable) {{
                                        el.textContent = '';
                                    }} else if ('value' in el) {{
                                        const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                                        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                                        if (setter) setter.call(el, '');
                                        else el.value = '';
                                        el.dispatchEvent(new Event('input', {{bubbles:true}}));
                                    }}
                                }}
                                return true;
                            }})()"#,
                            clear = if action == "fill" { "true" } else { "false" }
                        );
                        let res = sess
                            .call(
                                "Runtime.evaluate",
                                json!({"expression": focus_js, "returnByValue": true}),
                            )
                            .await?;
                        if res.pointer("/result/value").and_then(|v| v.as_bool()) != Some(true) {
                            return Err(anyhow!("target element not found for {action}"));
                        }
                    }
                    sess.call("Input.insertText", json!({"text": text})).await?;
                    if submit {
                        sess.call("Input.dispatchKeyEvent", json!({"type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})).await?;
                        sess.call("Input.dispatchKeyEvent", json!({"type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})).await?;
                    }
                    step_results.push(json!({"action": action, "ok": true, "chars": text.len(), "submit": submit}));
                }
                "press_key" => {
                    let key = step
                        .get("key")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing 'key'"))?;
                    let (vk, code) = Self::key_info(key);
                    let mods = Self::modifier_mask(step);
                    let mut down = json!({"type": "keyDown", "key": key, "windowsVirtualKeyCode": vk, "modifiers": mods});
                    let mut up = json!({"type": "keyUp", "key": key, "windowsVirtualKeyCode": vk, "modifiers": mods});
                    if !code.is_empty() {
                        down["code"] = json!(code);
                        up["code"] = json!(code);
                    }
                    sess.call("Input.dispatchKeyEvent", down).await?;
                    sess.call("Input.dispatchKeyEvent", up).await?;
                    step_results.push(json!({"action": "press_key", "key": key, "modifiers": mods, "ok": true}));
                }
                "select" => {
                    let value = step
                        .get("value")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing 'value' for select"))?;
                    let sel_js = format!(
                        r#"(() => {{
                            const entry = {target_entry_js};
                            if (!entry || !entry.el) return {{ok: false, reason: 'element not found'}};
                            const el = entry.el;
                            const want = {val};
                            let matched = false;
                            if (el.options) {{
                                for (const opt of Array.from(el.options)) {{
                                    if (opt.value === want || opt.text.trim() === want) {{
                                        el.value = opt.value;
                                        matched = true;
                                        break;
                                    }}
                                }}
                            }} else {{
                                el.value = want;
                                matched = true;
                            }}
                            if (!matched) return {{ok: false, reason: 'option not found: ' + want}};
                            el.dispatchEvent(new Event('input', {{bubbles:true}}));
                            el.dispatchEvent(new Event('change', {{bubbles:true}}));
                            return {{ok: true, value: el.value}};
                        }})()"#,
                        val = serde_json::to_string(value)?
                    );
                    let res = sess
                        .call(
                            "Runtime.evaluate",
                            json!({"expression": sel_js, "returnByValue": true}),
                        )
                        .await?;
                    let out_v = res.pointer("/result/value").cloned().unwrap_or_else(|| json!({}));
                    if out_v.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                        return Err(anyhow!(
                            "select failed: {}",
                            out_v.get("reason").and_then(|v| v.as_str()).unwrap_or("unknown")
                        ));
                    }
                    step_results.push(json!({"action": "select", "value": out_v["value"], "ok": true}));
                }
                "upload" => {
                    let files: Vec<String> = step
                        .get("files")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .ok_or_else(|| anyhow!("missing 'files' array for upload"))?;
                    let eval_obj = sess
                        .call(
                            "Runtime.evaluate",
                            json!({"expression": format!("(() => {{ const e = {target_entry_js}; return e ? e.el : null; }})()")}),
                        )
                        .await?;
                    let obj_id = eval_obj
                        .pointer("/result/objectId")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("file input element not found for upload"))?;
                    sess.call(
                        "DOM.setFileInputFiles",
                        json!({"objectId": obj_id, "files": files}),
                    )
                    .await?;
                    step_results.push(json!({"action": "upload", "files": files.len(), "ok": true}));
                }
                "dialog" => {
                    let accept = step.get("accept").and_then(|v| v.as_bool()).unwrap_or(true);
                    let mut p = json!({"accept": accept});
                    if let Some(pt) = step.get("prompt_text").and_then(|v| v.as_str()) {
                        p["promptText"] = json!(pt);
                    }
                    sess.call("Page.handleJavaScriptDialog", p).await?;
                    *sess.pending_dialog.lock().unwrap() = None;
                    step_results.push(json!({"action": "dialog", "accept": accept, "ok": true}));
                }
                "scroll" => {
                    let dx = step.get("delta_x").and_then(|v| v.as_i64()).unwrap_or(0);
                    let dy = step.get("delta_y").and_then(|v| v.as_i64()).unwrap_or(500);
                    let js = format!("window.scrollBy({dx}, {dy}); Math.round(window.scrollY)");
                    let res = sess
                        .call(
                            "Runtime.evaluate",
                            json!({"expression": js, "returnByValue": true}),
                        )
                        .await?;
                    step_results.push(json!({"action": "scroll", "scrollY": res.pointer("/result/value"), "ok": true}));
                }
                "wait_ms" => {
                    let ms = step
                        .get("ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(500)
                        .min(15_000);
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    step_results.push(json!({"action": "wait_ms", "ms": ms, "ok": true}));
                }
                "wait_for" => {
                    let timeout_ms = step
                        .get("ms")
                        .or_else(|| step.get("timeout_ms"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(5000)
                        .min(20_000);
                    let sel = step.get("selector").and_then(|v| v.as_str());
                    let text = step.get("text").and_then(|v| v.as_str());
                    if sel.is_none() && text.is_none() {
                        return Err(anyhow!("wait_for requires 'selector' or 'text'"));
                    }
                    let check_js = if let Some(s) = sel {
                        format!(
                            r#"(() => {{
                                function find(root) {{
                                    if (!root) return false;
                                    const el = root.querySelector && root.querySelector({s_json});
                                    if (el) {{
                                        const r = el.getBoundingClientRect();
                                        if (r.width > 0 && r.height > 0) return true;
                                    }}
                                    for (const node of (root.querySelectorAll ? root.querySelectorAll('*') : [])) {{
                                        if (node.shadowRoot && find(node.shadowRoot)) return true;
                                    }}
                                    return false;
                                }}
                                return find(document);
                            }})()"#,
                            s_json = serde_json::to_string(s)?
                        )
                    } else {
                        format!(
                            "(document.body && document.body.innerText.includes({t_json})) || false",
                            t_json = serde_json::to_string(text.unwrap())?
                        )
                    };
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
                    let mut found = false;
                    while tokio::time::Instant::now() < deadline {
                        if let Ok(r) = sess
                            .call(
                                "Runtime.evaluate",
                                json!({"expression": check_js, "returnByValue": true}),
                            )
                            .await
                        {
                            if r.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                                found = true;
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    if !found {
                        return Err(anyhow!("wait_for timed out after {timeout_ms}ms"));
                    }
                    step_results.push(json!({"action": "wait_for", "ok": true}));
                }
                "emulate" => {
                    if let (Some(w), Some(h)) = (
                        step.get("width").and_then(|v| v.as_i64()),
                        step.get("height").and_then(|v| v.as_i64()),
                    ) {
                        let mobile = step.get("mobile").and_then(|v| v.as_bool()).unwrap_or(false);
                        let dsf = step.get("device_scale_factor").and_then(|v| v.as_f64()).unwrap_or(1.0);
                        sess.call(
                            "Emulation.setDeviceMetricsOverride",
                            json!({"width": w, "height": h, "deviceScaleFactor": dsf, "mobile": mobile}),
                        )
                        .await?;
                    }
                    let mut features = Vec::new();
                    if let Some(dark) = step.get("dark_mode").and_then(|v| v.as_bool()) {
                        features.push(json!({"name": "prefers-color-scheme", "value": if dark { "dark" } else { "light" }}));
                    }
                    if let Some(rm) = step.get("reduced_motion").and_then(|v| v.as_bool()) {
                        features.push(json!({"name": "prefers-reduced-motion", "value": if rm { "reduce" } else { "no-preference" }}));
                    }
                    if !features.is_empty() {
                        sess.call("Emulation.setEmulatedMedia", json!({"features": features}))
                            .await?;
                    }
                    step_results.push(json!({"action": "emulate", "ok": true}));
                }
                "block_urls" => {
                    let patterns: Vec<String> = step
                        .get("patterns")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    sess.call("Network.setBlockedURLs", json!({"urls": patterns}))
                        .await?;
                    step_results.push(json!({"action": "block_urls", "count": patterns.len(), "ok": true}));
                }
                other => return Err(anyhow!("unknown browser action '{other}'")),
            }
        }

        let mut out = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "steps": step_results
        });
        if args.get("observe").and_then(|v| v.as_bool()).unwrap_or(false) {
            out["snapshot"] = self
                .snapshot(&json!({
                    "profile": profile.kind,
                    "tab_id": tab_id,
                    "since": "latest"
                }))
                .await?;
        }
        Ok(out)
    }

    /// Tool: browser_eval
    pub async fn eval(&self, args: &Value) -> Result<Value> {
        let profile = self.resolve_profile(args).await?;
        let (tab_id, sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

        if let Some(fetch_url) = args.get("fetch_url").and_then(|v| v.as_str()) {
            let method = args
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("GET");
            let body_js = match args.get("body").and_then(|v| v.as_str()) {
                Some(b) => format!(", body: {}", serde_json::to_string(b)?),
                None => String::new(),
            };
            let expr = format!(
                r#"(async () => {{
                    const r = await fetch({url}, {{ method: {method}, credentials: 'include'{body_js} }});
                    const txt = await r.text();
                    return {{ status: r.status, ok: r.ok, body: txt.slice(0, 24000) }};
                }})()"#,
                url = serde_json::to_string(fetch_url)?,
                method = serde_json::to_string(method)?,
                body_js = body_js
            );
            let res = sess
                .call(
                    "Runtime.evaluate",
                    json!({"expression": expr, "awaitPromise": true, "returnByValue": true}),
                )
                .await?;
            return Ok(json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "fetch": res.pointer("/result/value")
            }));
        }

        let expression = args
            .get("expression")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("provide 'expression' or 'fetch_url'"))?;

        let res = sess
            .call(
                "Runtime.evaluate",
                json!({"expression": expression, "awaitPromise": true, "returnByValue": true}),
            )
            .await?;

        if let Some(exc) = res.get("exceptionDetails") {
            return Ok(json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "exception": exc
            }));
        }
        Ok(json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "result": res.pointer("/result/value")
        }))
    }

    /// Tool: browser_inspect
    pub async fn inspect(&self, args: &Value) -> Result<Value> {
        let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("text");
        if mode == "fast_fetch" {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing 'url' for mode='fast_fetch'"))?;
            let max_chars = args
                .get("max_chars")
                .and_then(|v| v.as_u64())
                .unwrap_or(24_000) as usize;
            let resp = self
                .http
                .get(url)
                .header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/156.0.0.0 Safari/537.36")
                .timeout(Duration::from_secs(15))
                .send()
                .await?;
            let status = resp.status().as_u16();
            let final_url = resp.url().to_string();
            let raw_bytes = resp.bytes().await?;
            let html = String::from_utf8_lossy(&raw_bytes[..raw_bytes.len().min(3 * 1024 * 1024)]).to_string();
            let (title, clean_text, spa_hint) = tokio::task::spawn_blocking(move || {
                let title_re = regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap();
                let title = title_re
                    .captures(&html)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
                let strip_blocks = regex::Regex::new(r"(?is)<(script|style|svg|noscript)[^>]*>.*?</(script|style|svg|noscript)>").unwrap();
                let no_blocks = strip_blocks.replace_all(&html, " ");
                let tag_re = regex::Regex::new(r"(?s)<[^>]+>").unwrap();
                let plain = tag_re.replace_all(&no_blocks, "\n");
                let ws_re = regex::Regex::new(r"[ \t]+").unwrap();
                let nl_re = regex::Regex::new(r"\n{3,}").unwrap();
                let collapsed = nl_re.replace_all(&ws_re.replace_all(&plain, " "), "\n\n").trim().to_string();
                let spa_hint = collapsed.len() < 120 && (html.contains("__NEXT_DATA__") || html.contains("id=\"root\"") || html.contains("id=\"app\""));
                let mut end = collapsed.len().min(max_chars);
                while end > 0 && !collapsed.is_char_boundary(end) {
                    end -= 1;
                }
                (title, collapsed[..end].to_string(), spa_hint)
            })
            .await?;
            return Ok(json!({
                "mode": "fast_fetch",
                "browser_launched": false,
                "status": status,
                "url": final_url,
                "title": title,
                "likely_spa_needs_browser": spa_hint,
                "text": clean_text
            }));
        }

        let profile = self.resolve_profile(args).await?;
        let (tab_id, sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;
        let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);
        let filter = args.get("filter").and_then(|v| v.as_str()).unwrap_or("");
        let mut base = Self::profile_meta(&profile);
        base["tab_id"] = json!(tab_id);

        match mode {
            "text" => {
                let max_chars = args
                    .get("max_chars")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(24_000);
                let expr = format!(
                    "({{url: location.href, title: document.title, text: (document.body ? document.body.innerText : '').slice(0, {max_chars})}})"
                );
                let res = sess
                    .call(
                        "Runtime.evaluate",
                        json!({"expression": expr, "returnByValue": true}),
                    )
                    .await?;
                base["page"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                Ok(base)
            }
            "console" => {
                let mut logs = sess.console_logs.lock().unwrap();
                let items: Vec<Value> = logs
                    .iter()
                    .filter(|e| filter.is_empty() || e.to_string().contains(filter))
                    .cloned()
                    .collect();
                if clear {
                    logs.clear();
                }
                base["count"] = json!(items.len());
                base["console"] = Value::Array(items);
                Ok(base)
            }
            "network" => {
                let mut evs = sess.network_events.lock().unwrap();
                let items: Vec<Value> = evs
                    .iter()
                    .filter(|e| filter.is_empty() || e.to_string().contains(filter))
                    .cloned()
                    .collect();
                if clear {
                    evs.clear();
                }
                base["count"] = json!(items.len());
                base["network"] = Value::Array(items);
                Ok(base)
            }
            "cookies" => {
                let res = sess.call("Network.getCookies", json!({})).await?;
                base["cookies"] = res.get("cookies").cloned().unwrap_or(Value::Null);
                Ok(base)
            }
            "pdf" => {
                let output_path = args
                    .get("output_path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'output_path' for mode='pdf'"))?;
                let confirm = args
                    .get("confirm_destructive")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if let Some(reason) = guard::check_path_guard(output_path, confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                let res = sess
                    .call("Page.printToPDF", json!({"printBackground": true}))
                    .await?;
                let b64 = res
                    .get("data")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("no PDF data returned"))?;
                let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)?;
                let out_p = output_path.to_string();
                let len = bytes.len();
                tokio::task::spawn_blocking(move || fs::write(&out_p, &bytes)).await??;
                base["saved_pdf"] = json!(output_path);
                base["bytes"] = json!(len);
                Ok(base)
            }
            other => Err(anyhow!(
                "unknown mode '{other}'; use text, console, network, cookies, or pdf"
            )),
        }
    }
}
