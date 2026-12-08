use crate::guard;
use anyhow::{anyhow, Result};
use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify};
use tokio_tungstenite::tungstenite::Message;

const DEFAULT_CDP_PORT: u16 = 9222;
const MAX_RING_EVENTS: usize = 200;
const MAX_FAST_FETCH_BYTES: usize = 3 * 1024 * 1024;
const MAX_FAST_FETCH_REDIRECTS: usize = 5;
const MAX_FAST_FETCH_URLS: usize = 8;
const PROFILE_CACHE_TTL: Duration = Duration::from_secs(10);
const MAX_CONSOLE_TEXT_CHARS: usize = 512;
const MAX_NETWORK_URL_CHARS: usize = 240;

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
            let is_this_network = octets[0] == 0;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
                || is_this_network
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if is_blocked_ip(IpAddr::V4(v4)) {
                    return true;
                }
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

async fn validate_fetch_url(url_str: &str) -> Result<reqwest::Url> {
    let parsed =
        reqwest::Url::parse(url_str).map_err(|e| anyhow!("invalid URL '{url_str}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(anyhow!(
            "fast_fetch only allows http/https URLs (got scheme '{}')",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL '{url_str}' is missing a host"))?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(anyhow!(
                "SSRF protection blocked direct IP '{ip}' for URL '{url_str}'"
            ));
        }
        return Ok(parsed);
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|e| anyhow!("DNS resolution failed for '{host_clean}': {e}"))?;
    let mut resolved_any = false;
    for addr in addrs {
        resolved_any = true;
        if is_blocked_ip(addr.ip()) {
            return Err(anyhow!(
                "SSRF protection blocked host '{host_clean}' resolving to restricted IP {}",
                addr.ip()
            ));
        }
    }
    if !resolved_any {
        return Err(anyhow!(
            "DNS resolution returned no addresses for '{host_clean}'"
        ));
    }
    Ok(parsed)
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn clean_html_for_fast_fetch(html: &str, max_chars: usize) -> (String, String, bool) {
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static STYLE_RE: OnceLock<Regex> = OnceLock::new();
    static SVG_RE: OnceLock<Regex> = OnceLock::new();
    static NOSCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();
    static NL_RE: OnceLock<Regex> = OnceLock::new();

    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    let script_re =
        SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").unwrap());
    let style_re = STYLE_RE.get_or_init(|| Regex::new(r"(?is)<style\b[^>]*>.*?</style>").unwrap());
    let svg_re = SVG_RE.get_or_init(|| Regex::new(r"(?is)<svg\b[^>]*>.*?</svg>").unwrap());
    let noscript_re =
        NOSCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<noscript\b[^>]*>.*?</noscript>").unwrap());
    let tag_re = TAG_RE.get_or_init(|| Regex::new(r"(?s)<[^>]+>").unwrap());
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"[ \t]+").unwrap());
    let nl_re = NL_RE.get_or_init(|| Regex::new(r"\n{3,}").unwrap());

    let raw_title = title_re
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim())
        .unwrap_or("");
    let title = ws_re
        .replace_all(
            &decode_html_entities(&tag_re.replace_all(raw_title, " ")),
            " ",
        )
        .trim()
        .to_string();

    let s1 = script_re.replace_all(html, " ");
    let s2 = style_re.replace_all(&s1, " ");
    let s3 = svg_re.replace_all(&s2, " ");
    let s4 = noscript_re.replace_all(&s3, " ");
    let plain = tag_re.replace_all(&s4, "\n");
    let decoded = decode_html_entities(&plain);
    let collapsed = nl_re
        .replace_all(&ws_re.replace_all(&decoded, " "), "\n\n")
        .trim()
        .to_string();
    let spa_hint = collapsed.len() < 120
        && (html.contains("__NEXT_DATA__")
            || html.contains("id=\"root\"")
            || html.contains("id=\"app\""));
    let mut end = collapsed.len().min(max_chars);
    while end > 0 && !collapsed.is_char_boundary(end) {
        end -= 1;
    }
    (title, collapsed[..end].to_string(), spa_hint)
}

fn is_cdp_disconnect_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("CDP session disconnected")
        || msg.contains("CDP session channel closed")
        || msg.contains("CDP WebSocket closed")
}

fn truncate_text(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn strip_ref_prefix(row: &str) -> &str {
    if let Some(rest) = row.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            if close > 0 && rest[..close].bytes().all(|b| b.is_ascii_digit()) {
                let after = &rest[close + 1..];
                return after.strip_prefix(' ').unwrap_or(after);
            }
        }
    }
    row
}

fn diff_snapshot_rows(prev: &[String], curr: &[String]) -> String {
    let mut remaining_prev: HashMap<&str, usize> = HashMap::new();
    for p in prev {
        *remaining_prev.entry(strip_ref_prefix(p)).or_insert(0) += 1;
    }
    let mut remaining_curr: HashMap<&str, usize> = HashMap::new();
    for c in curr {
        *remaining_curr.entry(strip_ref_prefix(c)).or_insert(0) += 1;
    }

    let mut diff_lines = Vec::new();
    for r in curr {
        let key = strip_ref_prefix(r);
        if let Some(cnt) = remaining_prev.get_mut(key) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        diff_lines.push(format!("+ {r}"));
    }
    for p in prev {
        let key = strip_ref_prefix(p);
        if let Some(cnt) = remaining_curr.get_mut(key) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        diff_lines.push(format!("- {p}"));
    }
    if diff_lines.is_empty() {
        "no change".to_string()
    } else {
        diff_lines.join("\n")
    }
}

fn filter_cookies_by_domain(cookies: Vec<Value>, domain: Option<&str>) -> Vec<Value> {
    let Some(d) = domain.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
        return cookies;
    };
    let needle = d.to_ascii_lowercase();
    cookies
        .into_iter()
        .filter(|c| {
            c.get("domain")
                .and_then(|v| v.as_str())
                .map(|cd| cd.to_ascii_lowercase().contains(&needle))
                .unwrap_or(false)
        })
        .collect()
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("mcp"),
        &uuid::Uuid::new_v4().to_string()[..8]
    );
    let tmp_path = path.with_file_name(tmp_name);
    match fs::write(&tmp_path, bytes) {
        Ok(()) => {
            if fs::rename(&tmp_path, path).is_ok() {
                return Ok(());
            }
            let _ = fs::remove_file(&tmp_path);
            fs::write(path, bytes)?;
            Ok(())
        }
        Err(_) => {
            fs::write(path, bytes)?;
            Ok(())
        }
    }
}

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
    dialog_notify: Arc<Notify>,
    load_gen: Arc<AtomicU64>,
    load_notify: Arc<Notify>,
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
                                        let params = v.get("params").cloned().unwrap_or(Value::Null);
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
        params: Value,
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
                let details = params
                    .get("exceptionDetails")
                    .cloned()
                    .unwrap_or(Value::Null);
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

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    async fn wait_for_load_after(&self, before_gen: u64, timeout: Duration) -> bool {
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

    async fn call_dialog_aware(&self, method: &str, params: Value) -> Result<Value> {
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

        let payload = json!({"id": id, "method": method, "params": params}).to_string();
        if self.tx.send(payload).is_err() {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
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
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                return Ok(json!({"dialog_opened": dlg}));
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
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
                            self.pending
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&id);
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
                        self.pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        return Ok(json!({"dialog_opened": dlg}));
                    }
                    if !self.is_alive() {
                        self.pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        return Err(anyhow!("CDP WebSocket closed before response to {method}"));
                    }
                }
            }
        }
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        if !self.is_alive() {
            return Err(anyhow!("CDP session disconnected"));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, resp_tx);

        let payload = json!({"id": id, "method": method, "params": params}).to_string();
        if self.tx.send(payload).is_err() {
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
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
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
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
    fetch_http: Client,
    ext_bridge: crate::ext_bridge::ExtensionBridge,
    sessions: Arc<AsyncMutex<HashMap<String, Arc<TabSession>>>>,
    last_snapshots: Arc<Mutex<HashMap<String, Vec<String>>>>,
    launch_lock: Arc<AsyncMutex<()>>,
    agent_child: Arc<AsyncMutex<Option<Child>>>,
    cached_profile: Arc<AsyncMutex<Option<(String, ActiveProfile, Instant)>>>,
}

impl BrowserEngine {
    pub fn with_extension(ext_bridge: crate::ext_bridge::ExtensionBridge) -> Self {
        Self {
            http: Client::builder()
                .no_proxy()
                .tcp_nodelay(true)
                .pool_max_idle_per_host(8)
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
            fetch_http: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .tcp_nodelay(true)
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            ext_bridge,
            sessions: Arc::new(AsyncMutex::new(HashMap::new())),
            last_snapshots: Arc::new(Mutex::new(HashMap::new())),
            launch_lock: Arc::new(AsyncMutex::new(())),
            agent_child: Arc::new(AsyncMutex::new(None)),
            cached_profile: Arc::new(AsyncMutex::new(None)),
        }
    }

    fn should_use_extension(&self, args: &Value) -> bool {
        let transport = args
            .get("transport")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        let profile = args
            .get("profile")
            .and_then(|v| v.as_str())
            .unwrap_or("auto");
        match transport {
            "extension" => true,
            "cdp" => false,
            _ => profile != "agent" && self.ext_bridge.is_connected(),
        }
    }

    fn wrap_extension_response(mut val: Value) -> Value {
        if let Some(obj) = val.as_object_mut() {
            obj.entry("transport".to_string())
                .or_insert_with(|| json!("extension"));
        }
        let maybe_b64 = val
            .as_object_mut()
            .and_then(|obj| obj.remove("screenshot_jpeg_b64"))
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .filter(|s| !s.is_empty());
        if let Some(b64) = maybe_b64 {
            return json!({
                "content": [
                    {"type": "text", "text": val.to_string()},
                    {"type": "image", "data": b64, "mimeType": "image/jpeg"}
                ],
                "isError": false
            });
        }
        val
    }

    async fn call_extension(&self, method: &str, args: &Value) -> Result<Value> {
        let res = self.ext_bridge.call(method, args.clone(), 25_000).await?;
        Ok(Self::wrap_extension_response(res))
    }

    pub async fn shutdown(&self) {
        self.sessions.lock().await.clear();
        *self.cached_profile.lock().await = None;
        self.last_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let mut slot = self.agent_child.lock().await;
        if let Some(mut child) = slot.take() {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        }
    }

    async fn invalidate_profile_cache(&self) {
        *self.cached_profile.lock().await = None;
    }

    pub async fn active_session_count(&self) -> usize {
        self.sessions.lock().await.len()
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

    async fn resolve_profile(&self, args: &Value) -> Result<ActiveProfile> {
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
                    "User Chrome profile is not reachable via ~/.config/google-chrome/DevToolsActivePort. Enable chrome://inspect/#remote-debugging in Joel's Chrome, use desktop_advanced(op='browser_prepare'), or pass profile='agent'."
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

    async fn list_raw_targets(&self, profile: &ActiveProfile) -> Result<Vec<Value>> {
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

    async fn call_tab_cdp(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        match sess.call(method, params.clone()).await {
            Ok(v) => Ok(v),
            Err(e) if is_cdp_disconnect_error(&e) => {
                self.invalidate_profile_cache().await;
                let key = format!("{}:{tab_id}", profile.kind);
                self.sessions.lock().await.remove(&key);
                let (_, fresh) = self.get_tab_session(profile, Some(tab_id)).await?;
                *sess = fresh;
                sess.call(method, params).await
            }
            Err(e) => Err(e),
        }
    }

    async fn call_tab_cdp_dialog_aware(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        match sess.call_dialog_aware(method, params.clone()).await {
            Ok(v) => Ok(v),
            Err(e) if is_cdp_disconnect_error(&e) => {
                self.invalidate_profile_cache().await;
                let key = format!("{}:{tab_id}", profile.kind);
                self.sessions.lock().await.remove(&key);
                let (_, fresh) = self.get_tab_session(profile, Some(tab_id)).await?;
                *sess = fresh;
                sess.call_dialog_aware(method, params).await
            }
            Err(e) => Err(e),
        }
    }

    async fn get_tab_session(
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

    async fn evict_tab(&self, profile: &ActiveProfile, tab_id: &str) {
        let key = format!("{}:{tab_id}", profile.kind);
        self.sessions.lock().await.remove(&key);
        self.last_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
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

        let pdf_res: Result<Value> = async {
            let (_, mut sess) = self.get_tab_session(&profile, Some(&tid)).await?;
            self.call_tab_cdp(
                &profile,
                &tid,
                &mut sess,
                "Page.navigate",
                json!({"url": data_url}),
            )
            .await?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            self.call_tab_cdp(
                &profile,
                &tid,
                &mut sess,
                "Page.printToPDF",
                json!({"printBackground": true}),
            )
            .await
        }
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
        if self.should_use_extension(args) {
            return self.call_extension("tabs", args).await;
        }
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
                let wait_for_load = args
                    .get("wait_for_load")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let wait_ms = args
                    .get("wait_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2500)
                    .min(15_000);
                let (tid, mut title, mut final_url, ws_url_opt) =
                    if let Some(ref base) = profile.http_base {
                        // Create a blank tab first, then navigate via Page.navigate after
                        // attaching Page.enable so URL encoding never breaks and load events
                        // cannot race ahead of session attach.
                        let resp = match self.http.put(format!("{base}/json/new")).send().await {
                            Ok(r) => r,
                            Err(e) => {
                                self.invalidate_profile_cache().await;
                                return Err(e.into());
                            }
                        };
                        if !resp.status().is_success() {
                            self.invalidate_profile_cache().await;
                            return Err(anyhow!("CDP /json/new HTTP {}", resp.status()));
                        }
                        let v: Value = resp.json().await?;
                        (
                            v["id"].as_str().unwrap_or_default().to_string(),
                            v["title"].as_str().unwrap_or_default().to_string(),
                            v["url"].as_str().unwrap_or(url).to_string(),
                            v["webSocketDebuggerUrl"].as_str().map(|s| s.to_string()),
                        )
                    } else if let Some(ref bws) = profile.browser_ws {
                        let v = match self
                            .browser_ws_call(bws, "Target.createTarget", json!({"url": url}))
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => {
                                self.invalidate_profile_cache().await;
                                return Err(e);
                            }
                        };
                        let tid = v["targetId"].as_str().unwrap_or_default().to_string();
                        let ws_url = if !tid.is_empty() {
                            Some(format!(
                                "ws://127.0.0.1:{}/devtools/page/{tid}",
                                profile.cdp_port
                            ))
                        } else {
                            None
                        };
                        (tid, String::new(), url.to_string(), ws_url)
                    } else {
                        return Err(anyhow!("no CDP endpoint available"));
                    };

                // Connect/register TabSession directly when webSocketDebuggerUrl is available
                // to avoid an extra /json/list round-trip.
                let mut direct_sess: Option<Arc<TabSession>> = None;
                if !tid.is_empty() {
                    if let Some(ref ws_url) = ws_url_opt {
                        if let Ok(new_sess) = TabSession::connect(ws_url).await {
                            let key = format!("{}:{tid}", profile.kind);
                            self.sessions.lock().await.insert(key, new_sess.clone());
                            direct_sess = Some(new_sess);
                        }
                    }
                }

                let mut ready_state: Option<String> = None;
                let mut nav_error: Option<String> = None;
                if !tid.is_empty() && url != "about:blank" {
                    let sess_maybe = match direct_sess {
                        Some(s) => Some(s),
                        None => self
                            .get_tab_session(&profile, Some(&tid))
                            .await
                            .ok()
                            .map(|(_, s)| s),
                    };
                    if let Some(mut sess) = sess_maybe {
                        let before_gen = sess.load_gen.load(Ordering::SeqCst);
                        // If tab was created via HTTP /json/new (blank), navigate cleanly via CDP
                        if profile.http_base.is_some() {
                            match self
                                .call_tab_cdp(
                                    &profile,
                                    &tid,
                                    &mut sess,
                                    "Page.navigate",
                                    json!({"url": url}),
                                )
                                .await
                            {
                                Ok(nav_res) => {
                                    if let Some(et) =
                                        nav_res.get("errorText").and_then(|v| v.as_str())
                                    {
                                        if !et.is_empty() {
                                            nav_error = Some(et.to_string());
                                        }
                                    }
                                }
                                Err(e) => {
                                    nav_error = Some(e.to_string());
                                }
                            }
                        }
                        if wait_for_load && wait_ms > 0 && nav_error.is_none() {
                            sess.wait_for_load_after(before_gen, Duration::from_millis(wait_ms))
                                .await;
                            if let Ok(r) = self
                                .call_tab_cdp(
                                    &profile,
                                    &tid,
                                    &mut sess,
                                    "Runtime.evaluate",
                                    json!({
                                        "expression": "({readyState: document.readyState, title: document.title, url: location.href})",
                                        "returnByValue": true
                                    }),
                                )
                                .await
                            {
                                if let Some(val) = r.pointer("/result/value") {
                                    let rs = val["readyState"].as_str().unwrap_or_default();
                                    let cur_url = val["url"].as_str().unwrap_or_default();
                                    if !cur_url.is_empty() {
                                        final_url = cur_url.to_string();
                                    }
                                    if let Some(t) = val["title"].as_str() {
                                        if !t.is_empty() {
                                            title = t.to_string();
                                        }
                                    }
                                    if !rs.is_empty() {
                                        ready_state = Some(rs.to_string());
                                    }
                                }
                            }
                        }
                    }
                }

                Ok(json!({
                    "opened": true,
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "tab_id": tid,
                    "url": final_url,
                    "title": title,
                    "ready_state": ready_state
                }))
            }
            "navigate" => {
                let url = args
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'url' for navigate"))?;
                let (tab_id, mut sess) = self
                    .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
                    .await?;
                let sess_before = sess.clone();
                let mut before = sess.load_gen.load(Ordering::SeqCst);
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.navigate",
                        json!({"url": url}),
                    )
                    .await?;
                if !Arc::ptr_eq(&sess_before, &sess) {
                    before = 0;
                }
                let wait_for_load = args
                    .get("wait_for_load")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let wait_ms = args
                    .get("wait_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2000)
                    .min(15_000);
                let nav_err = res
                    .get("errorText")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                if wait_for_load && wait_ms > 0 && nav_err.is_none() {
                    sess.wait_for_load_after(before, Duration::from_millis(wait_ms))
                        .await;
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
                    let resp = match self
                        .http
                        .get(format!("{base}/json/activate/{tab_id}"))
                        .send()
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            self.invalidate_profile_cache().await;
                            return Err(e.into());
                        }
                    };
                    if !resp.status().is_success() {
                        self.invalidate_profile_cache().await;
                        return Err(anyhow!("CDP /json/activate HTTP {}", resp.status()));
                    }
                }
                if let Ok((_, mut sess)) = self.get_tab_session(&profile, Some(tab_id)).await {
                    let _ = self
                        .call_tab_cdp(&profile, tab_id, &mut sess, "Page.bringToFront", json!({}))
                        .await;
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
                    let resp = match self
                        .http
                        .get(format!("{base}/json/close/{tab_id}"))
                        .send()
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            self.invalidate_profile_cache().await;
                            return Err(e.into());
                        }
                    };
                    if !resp.status().is_success() {
                        self.invalidate_profile_cache().await;
                        return Err(anyhow!("CDP /json/close HTTP {}", resp.status()));
                    }
                } else if let Some(ref bws) = profile.browser_ws {
                    if let Err(e) = self
                        .browser_ws_call(bws, "Target.closeTarget", json!({"targetId": tab_id}))
                        .await
                    {
                        self.invalidate_profile_cache().await;
                        return Err(e);
                    }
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

    /// Tool: browser_snapshot (Shadow DOM + same-origin iframe walker + diff + Set-of-Mark hybrid + native MCP image)
    pub async fn snapshot(&self, args: &Value) -> Result<Value> {
        if self.should_use_extension(args) {
            return self.call_extension("snapshot", args).await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;
        self.snapshot_on_session(&profile, &tab_id, &mut sess, args)
            .await
    }

    async fn snapshot_on_session(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        args: &Value,
    ) -> Result<Value> {
        // Short-circuit immediately when a JS dialog is blocking page execution
        if let Some(dlg) = sess
            .pending_dialog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Ok(json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "pending_dialog": dlg,
                "tree": "",
                "note": "A JavaScript dialog is currently open and blocking page execution. Handle it with browser_act(action='dialog', accept=true|false) before taking a snapshot."
            }));
        }

        let mode = match args
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("semantic")
            .to_ascii_lowercase()
            .as_str()
        {
            "hybrid" => "hybrid",
            "visual" => "visual",
            _ => "semantic",
        };
        let quality = args
            .get("quality")
            .or_else(|| args.get("screenshot_quality"))
            .and_then(|v| v.as_u64())
            .unwrap_or(55)
            .clamp(20, 95);

        if mode == "visual" {
            let shot = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": "jpeg", "quality": quality}),
                )
                .await?;
            let meta = json!({
                "profile": profile.kind,
                "attach_mode": profile.attach_mode,
                "cdp_port": profile.cdp_port,
                "tab_id": tab_id,
                "mode": "visual",
                "quality": quality
            });
            if let Some(b64) = shot.get("data").and_then(|v| v.as_str()) {
                return Ok(json!({
                    "content": [
                        {"type": "text", "text": meta.to_string()},
                        {"type": "image", "data": b64, "mimeType": "image/jpeg"}
                    ],
                    "isError": false
                }));
            }
            return Ok(meta);
        }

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
        let viewport_only = args
            .get("viewport_only")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let include_screenshot = args
            .get("include_screenshot")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let annotate = args
            .get("annotate")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let use_som_hybrid = mode == "hybrid" || (annotate && include_screenshot);
        let screenshot_format = match args
            .get("screenshot_format")
            .and_then(|v| v.as_str())
            .unwrap_or("jpeg")
            .to_ascii_lowercase()
            .as_str()
        {
            "webp" => "webp",
            _ => "jpeg",
        };
        let screenshot_mime = if screenshot_format == "webp" {
            "image/webp"
        } else {
            "image/jpeg"
        };

        let js = format!(
            r#"(() => {{
                const q = {q_json};
                const maxEl = {max_elements};
                const viewportOnly = {viewport_only};
                const sel = 'a,button,input,textarea,select,[role="button"],[role="link"],[role="textbox"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[contenteditable="true"],[onclick]';
                const refMap = {{}};
                window.__mcpRefMap = refMap;
                const rows = [];
                const staleRefs = [];
                const toTag = [];
                let refIdx = 0;

                // Pure read-only pass (zero DOM mutations while reading layout/style)
                function walkRoot(root, ox, oy, prefix) {{
                    if (!root || (!q && rows.length >= maxEl)) return;
                    const prevTagged = root.querySelectorAll ? root.querySelectorAll('[data-mcp-ref]') : [];
                    for (const p of prevTagged) staleRefs.push(p);

                    const all = root.querySelectorAll ? root.querySelectorAll('*') : [];
                    for (const el of all) {{
                        if (!q && rows.length >= maxEl) break;
                        if (el.matches && el.matches(sel)) {{
                            const rect = el.getBoundingClientRect();
                            const style = (el.ownerDocument.defaultView || window).getComputedStyle(el);
                            if (style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0) {{
                                const r = {{ left: ox + rect.left, right: ox + rect.right, top: oy + rect.top, bottom: oy + rect.bottom }};
                                const outOfViewport = viewportOnly && (r.bottom < 0 || r.top > window.innerHeight || r.right < 0 || r.left > window.innerWidth);
                                if (!outOfViewport) {{
                                    refIdx++;
                                    refMap[refIdx] = {{ el, ox, oy }};
                                    toTag.push([el, String(refIdx)]);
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
                        }}
                        if (!q && rows.length >= maxEl) break;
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
                // Batched DOM write pass after all layout reads complete
                for (const p of staleRefs) p.removeAttribute('data-mcp-ref');
                for (const [el, id] of toTag) el.setAttribute('data-mcp-ref', id);

                return {{
                    url: location.href,
                    title: document.title,
                    viewport: {{w: window.innerWidth, h: window.innerHeight, scrollY: Math.round(window.scrollY)}},
                    total_interactive: refIdx,
                    rows
                }};
            }})()"#,
            q_json = serde_json::to_string(&query)?,
            max_elements = max_elements,
            viewport_only = viewport_only
        );

        let eval_res = self
            .call_tab_cdp(
                profile,
                tab_id,
                sess,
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

        let should_cache = query.is_empty() && !viewport_only;
        let cache_key = format!("{}:{tab_id}", profile.kind);
        let rendered_tree = if diff_mode {
            let mut map = self
                .last_snapshots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let prev = map.get(&cache_key).cloned().unwrap_or_default();
            let diff_str = diff_snapshot_rows(&prev, &rows);
            if should_cache {
                map.insert(cache_key, rows);
            }
            diff_str
        } else {
            if should_cache {
                self.last_snapshots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(cache_key, rows.clone());
            }
            rows.join("\n")
        };

        let pending_dialog = sess
            .pending_dialog
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let mut meta = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "mode": mode,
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

        if use_som_hybrid {
            let inject_som_js = r#"(() => {
                document.querySelectorAll('[data-mcp-som]').forEach(n => n.remove());
                const refMap = window.__mcpRefMap || {};
                const overlay = document.createElement('div');
                overlay.setAttribute('data-mcp-som', '1');
                overlay.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;overflow:hidden;';
                const frag = document.createDocumentFragment();
                const vw = window.innerWidth;
                const vh = window.innerHeight;
                for (const [id, entry] of Object.entries(refMap)) {
                    if (!entry || !entry.el || !entry.el.isConnected) continue;
                    const r = entry.el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) continue;
                    const left = (entry.ox || 0) + r.left;
                    const top = (entry.oy || 0) + r.top;
                    const right = (entry.ox || 0) + r.right;
                    const bottom = (entry.oy || 0) + r.bottom;
                    if (bottom < 0 || top > vh || right < 0 || left > vw) continue;
                    const badge = document.createElement('span');
                    badge.textContent = '[' + id + ']';
                    const bx = Math.max(0, Math.min(left, vw - 28));
                    const by = Math.max(0, Math.min(top, vh - 16));
                    badge.style.cssText = 'position:fixed;left:' + bx + 'px;top:' + by + 'px;background:#e11d48;color:#fff;font:700 10px/12px ui-monospace,monospace;padding:1px 3px;border-radius:2px;box-shadow:0 1px 2px rgba(0,0,0,.6);white-space:nowrap;';
                    frag.appendChild(badge);
                }
                overlay.appendChild(frag);
                (document.documentElement || document.body).appendChild(overlay);
                return true;
            })()"#;
            let _ = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": inject_som_js, "returnByValue": true}),
                )
                .await;
            let shot_res = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": "jpeg", "quality": quality}),
                )
                .await;
            let _ = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({
                        "expression": "(() => { document.querySelectorAll('[data-mcp-som]').forEach(n => n.remove()); return true; })()",
                        "returnByValue": true
                    }),
                )
                .await;
            let shot = shot_res?;
            meta["annotated"] = json!(true);
            meta["quality"] = json!(quality);
            if let Some(b64) = shot.get("data").and_then(|v| v.as_str()) {
                return Ok(json!({
                    "content": [
                        {"type": "text", "text": meta.to_string()},
                        {"type": "image", "data": b64, "mimeType": "image/jpeg"}
                    ],
                    "isError": false
                }));
            }
        } else if include_screenshot {
            let shot = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Page.captureScreenshot",
                    json!({"format": screenshot_format, "quality": quality}),
                )
                .await?;
            if let Some(b64) = shot.get("data").and_then(|v| v.as_str()) {
                return Ok(json!({
                    "content": [
                        {"type": "text", "text": meta.to_string()},
                        {"type": "image", "data": b64, "mimeType": screenshot_mime}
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
        if self.should_use_extension(args) {
            return self.call_extension("act", args).await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

        let steps: Vec<Value> = if let Some(arr) = args.get("steps").and_then(|v| v.as_array()) {
            arr.clone()
        } else {
            vec![args.clone()]
        };

        let mut step_results = Vec::new();
        let mut dialog_blocked = false;
        let mut last_action: Option<&str> = None;

        for step in &steps {
            let action = step
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("step missing 'action'"))?;

            if dialog_blocked && action != "dialog" {
                break;
            }
            last_action = Some(action);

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
                    let coords: Option<(f64, f64)> = if let (Some(x), Some(y)) = (
                        step.get("x").and_then(|v| v.as_f64()),
                        step.get("y").and_then(|v| v.as_f64()),
                    ) {
                        Some((x, y))
                    } else {
                        let locate_js = format!(
                            r#"(() => {{
                                const entry = {target_entry_js};
                                if (!entry || !entry.el) return null;
                                const el = entry.el;
                                el.scrollIntoView({{block:'center', inline:'center'}});
                                const r = el.getBoundingClientRect();
                                let ox = 0, oy = 0;
                                let w = el.ownerDocument.defaultView;
                                while (w && w !== window.top && w.frameElement) {{
                                    try {{
                                        const fr = w.frameElement.getBoundingClientRect();
                                        ox += fr.left;
                                        oy += fr.top;
                                        w = w.parent;
                                    }} catch (_) {{
                                        break;
                                    }}
                                }}
                                return {{x: ox + r.left + r.width/2, y: oy + r.top + r.height/2}};
                            }})()"#
                        );
                        let res = self
                            .call_tab_cdp_dialog_aware(
                                &profile,
                                &tab_id,
                                &mut sess,
                                "Runtime.evaluate",
                                json!({"expression": locate_js, "returnByValue": true}),
                            )
                            .await?;
                        if res.get("dialog_opened").is_some() {
                            None
                        } else {
                            if let Some(exc) = res.get("exceptionDetails") {
                                return Err(anyhow!("locate failed: {exc}"));
                            }
                            let pt = res
                                .pointer("/result/value")
                                .filter(|v| !v.is_null())
                                .ok_or_else(|| anyhow!("target element not found for {action}"))?;
                            Some((
                                pt["x"].as_f64().unwrap_or(0.0),
                                pt["y"].as_f64().unwrap_or(0.0),
                            ))
                        }
                    };

                    if let Some((cx, cy)) = coords {
                        match action {
                            "hover" => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                            }
                            "right_click" => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "right", "clickCount": 1})).await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "right", "clickCount": 1})).await?;
                            }
                            "double_click" => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                                for count in [1, 2] {
                                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": count})).await?;
                                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": count})).await?;
                                }
                            }
                            _ => {
                                self.call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Input.dispatchMouseEvent",
                                    json!({"type": "mouseMoved", "x": cx, "y": cy}),
                                )
                                .await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1})).await?;
                                self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1})).await?;
                            }
                        }
                        step_results.push(json!({"action": action, "ok": true, "x": cx, "y": cy}));
                    } else {
                        step_results.push(
                            json!({"action": action, "ok": false, "blocked_by_dialog": true}),
                        );
                    }
                }
                "drag" => {
                    let from_x = step
                        .get("from_x")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'from_x'"))?;
                    let from_y = step
                        .get("from_y")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'from_y'"))?;
                    let to_x = step
                        .get("to_x")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'to_x'"))?;
                    let to_y = step
                        .get("to_y")
                        .and_then(|v| v.as_f64())
                        .ok_or_else(|| anyhow!("missing 'to_y'"))?;
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchMouseEvent",
                        json!({"type": "mouseMoved", "x": from_x, "y": from_y}),
                    )
                    .await?;
                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mousePressed", "x": from_x, "y": from_y, "button": "left", "clickCount": 1})).await?;
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchMouseEvent",
                        json!({"type": "mouseMoved", "x": to_x, "y": to_y, "buttons": 1}),
                    )
                    .await?;
                    self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchMouseEvent", json!({"type": "mouseReleased", "x": to_x, "y": to_y, "button": "left", "clickCount": 1})).await?;
                    step_results.push(json!({"action": "drag", "ok": true}));
                }
                "fill" | "type" => {
                    let text = step
                        .get("text")
                        .or_else(|| step.get("value"))
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("missing 'text' or 'value' for {action}"))?;
                    let submit = step
                        .get("submit")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let mut blocked_before_insert = false;
                    if target_entry_js != "null" {
                        // React/Vue/Angular & cross-realm iframe/contenteditable-safe clear + focus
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
                                        const win = el.ownerDocument.defaultView || window;
                                        const proto = el.tagName === 'TEXTAREA'
                                            ? win.HTMLTextAreaElement.prototype
                                            : win.HTMLInputElement.prototype;
                                        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                                        if (setter) setter.call(el, '');
                                        else el.value = '';
                                        el.dispatchEvent(new win.Event('input', {{bubbles:true}}));
                                    }}
                                }}
                                return true;
                            }})()"#,
                            clear = if action == "fill" { "true" } else { "false" }
                        );
                        let res = self
                            .call_tab_cdp_dialog_aware(
                                &profile,
                                &tab_id,
                                &mut sess,
                                "Runtime.evaluate",
                                json!({"expression": focus_js, "returnByValue": true}),
                            )
                            .await?;
                        if res.get("dialog_opened").is_some() {
                            blocked_before_insert = true;
                        } else if res.pointer("/result/value").and_then(|v| v.as_bool())
                            != Some(true)
                        {
                            return Err(anyhow!("target element not found for {action}"));
                        }
                    }
                    if blocked_before_insert {
                        step_results.push(
                            json!({"action": action, "ok": false, "blocked_by_dialog": true}),
                        );
                    } else {
                        self.call_tab_cdp_dialog_aware(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Input.insertText",
                            json!({"text": text}),
                        )
                        .await?;
                        if submit {
                            self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchKeyEvent", json!({"type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})).await?;
                            self.call_tab_cdp_dialog_aware(&profile, &tab_id, &mut sess, "Input.dispatchKeyEvent", json!({"type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})).await?;
                        }
                        step_results.push(json!({"action": action, "ok": true, "chars": text.len(), "submit": submit}));
                    }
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
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchKeyEvent",
                        down,
                    )
                    .await?;
                    self.call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Input.dispatchKeyEvent",
                        up,
                    )
                    .await?;
                    step_results.push(
                        json!({"action": "press_key", "key": key, "modifiers": mods, "ok": true}),
                    );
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
                            const win = el.ownerDocument.defaultView || window;
                            el.dispatchEvent(new win.Event('input', {{bubbles:true}}));
                            el.dispatchEvent(new win.Event('change', {{bubbles:true}}));
                            return {{ok: true, value: el.value}};
                        }})()"#,
                        val = serde_json::to_string(value)?
                    );
                    let res = self
                        .call_tab_cdp_dialog_aware(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Runtime.evaluate",
                            json!({"expression": sel_js, "returnByValue": true}),
                        )
                        .await?;
                    if res.get("dialog_opened").is_some() {
                        step_results.push(json!({"action": "select", "ok": true}));
                    } else {
                        let out_v = res
                            .pointer("/result/value")
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        if out_v.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                            return Err(anyhow!(
                                "select failed: {}",
                                out_v
                                    .get("reason")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown")
                            ));
                        }
                        step_results
                            .push(json!({"action": "select", "value": out_v["value"], "ok": true}));
                    }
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
                    let eval_obj = self
                        .call_tab_cdp_dialog_aware(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Runtime.evaluate",
                            json!({"expression": format!("(() => {{ const e = {target_entry_js}; return e ? e.el : null; }})()")}),
                        )
                        .await?;
                    if eval_obj.get("dialog_opened").is_some() {
                        step_results.push(
                            json!({"action": "upload", "ok": false, "blocked_by_dialog": true}),
                        );
                    } else {
                        let obj_id = eval_obj
                            .pointer("/result/objectId")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| anyhow!("file input element not found for upload"))?;
                        self.call_tab_cdp(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "DOM.setFileInputFiles",
                            json!({"objectId": obj_id, "files": files}),
                        )
                        .await?;
                        step_results
                            .push(json!({"action": "upload", "files": files.len(), "ok": true}));
                    }
                }
                "dialog" => {
                    let accept = step.get("accept").and_then(|v| v.as_bool()).unwrap_or(true);
                    let mut p = json!({"accept": accept});
                    if let Some(pt) = step.get("prompt_text").and_then(|v| v.as_str()) {
                        p["promptText"] = json!(pt);
                    }
                    self.call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.handleJavaScriptDialog",
                        p,
                    )
                    .await?;
                    *sess
                        .pending_dialog
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
                    step_results.push(json!({"action": "dialog", "accept": accept, "ok": true}));
                }
                "scroll" => {
                    let dx = step.get("delta_x").and_then(|v| v.as_i64()).unwrap_or(0);
                    let dy = step.get("delta_y").and_then(|v| v.as_i64()).unwrap_or(500);
                    let js = format!("window.scrollBy({dx}, {dy}); Math.round(window.scrollY)");
                    let res = self
                        .call_tab_cdp_dialog_aware(
                            &profile,
                            &tab_id,
                            &mut sess,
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
                    let mut saw_dialog = false;
                    while tokio::time::Instant::now() < deadline {
                        if let Ok(r) = self
                            .call_tab_cdp_dialog_aware(
                                &profile,
                                &tab_id,
                                &mut sess,
                                "Runtime.evaluate",
                                json!({"expression": check_js, "returnByValue": true}),
                            )
                            .await
                        {
                            if r.get("dialog_opened").is_some() {
                                saw_dialog = true;
                                break;
                            }
                            if r.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true) {
                                found = true;
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    if saw_dialog {
                        step_results.push(
                            json!({"action": "wait_for", "ok": false, "blocked_by_dialog": true}),
                        );
                    } else {
                        if !found {
                            return Err(anyhow!("wait_for timed out after {timeout_ms}ms"));
                        }
                        step_results.push(json!({"action": "wait_for", "ok": true}));
                    }
                }
                "emulate" => {
                    if let (Some(w), Some(h)) = (
                        step.get("width").and_then(|v| v.as_i64()),
                        step.get("height").and_then(|v| v.as_i64()),
                    ) {
                        let mobile = step
                            .get("mobile")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let dsf = step
                            .get("device_scale_factor")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(1.0);
                        self.call_tab_cdp(
                            &profile,
                            &tab_id,
                            &mut sess,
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
                        self.call_tab_cdp(
                            &profile,
                            &tab_id,
                            &mut sess,
                            "Emulation.setEmulatedMedia",
                            json!({"features": features}),
                        )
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
                    self.call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Network.setBlockedURLs",
                        json!({"urls": patterns}),
                    )
                    .await?;
                    step_results
                        .push(json!({"action": "block_urls", "count": patterns.len(), "ok": true}));
                }
                other => return Err(anyhow!("unknown browser action '{other}'")),
            }

            if action != "dialog" {
                if let Some(dlg) = sess
                    .pending_dialog
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                {
                    if let Some(last) = step_results.last_mut() {
                        last["pending_dialog"] = dlg;
                    }
                    dialog_blocked = true;
                }
            } else {
                dialog_blocked = false;
            }
        }

        let mut out = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "steps": step_results
        });
        if args
            .get("observe")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            if !dialog_blocked && !matches!(last_action, Some("wait_ms") | Some("wait_for")) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let mut snap = self
                .snapshot_on_session(
                    &profile,
                    &tab_id,
                    &mut sess,
                    &json!({
                        "since": "latest",
                        "max_elements": 80
                    }),
                )
                .await?;
            if let Some(obj) = snap.as_object_mut() {
                obj.remove("profile");
                obj.remove("attach_mode");
                obj.remove("cdp_port");
                obj.remove("tab_id");
            }
            out["snapshot"] = snap;
        }
        Ok(out)
    }

    /// Tool: browser_eval
    pub async fn eval(&self, args: &Value) -> Result<Value> {
        if self.should_use_extension(args) {
            return self.call_extension("eval", args).await;
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;

        if let Some(fetch_url) = args.get("fetch_url").and_then(|v| v.as_str()) {
            let method = args.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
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
            let res = self
                .call_tab_cdp(
                    &profile,
                    &tab_id,
                    &mut sess,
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

        let res = self
            .call_tab_cdp(
                &profile,
                &tab_id,
                &mut sess,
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

    async fn fast_fetch_one(&self, url: &str, max_chars: usize) -> Result<Value> {
        let mut current_url = url.to_string();
        let mut resp_opt = None;

        for hop in 0..=MAX_FAST_FETCH_REDIRECTS {
            let parsed = validate_fetch_url(&current_url).await?;
            let resp = self
                .fetch_http
                .get(parsed.as_str())
                .header(
                    "User-Agent",
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/156.0.0.0 Safari/537.36",
                )
                .timeout(Duration::from_secs(15))
                .send()
                .await?;

            if resp.status().is_redirection() {
                if hop == MAX_FAST_FETCH_REDIRECTS {
                    return Err(anyhow!(
                        "too many redirects (>{MAX_FAST_FETCH_REDIRECTS}) fetching '{url}'"
                    ));
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        anyhow!(
                            "redirect HTTP {} missing Location header for '{current_url}'",
                            resp.status()
                        )
                    })?;
                let next_url = parsed
                    .join(loc)
                    .map_err(|e| anyhow!("invalid redirect Location '{loc}': {e}"))?;
                current_url = next_url.to_string();
                continue;
            }

            resp_opt = Some(resp);
            break;
        }

        let mut resp = resp_opt.ok_or_else(|| anyhow!("failed to fetch '{url}'"))?;
        let status = resp.status().as_u16();
        let final_url = resp.url().to_string();

        let mut buf: Vec<u8> = Vec::new();
        let mut truncated_bytes = false;
        while let Some(chunk) = resp.chunk().await? {
            let remaining = MAX_FAST_FETCH_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                truncated_bytes = true;
                break;
            }
            if chunk.len() > remaining {
                buf.extend_from_slice(&chunk[..remaining]);
                truncated_bytes = true;
                break;
            }
            buf.extend_from_slice(&chunk);
        }

        let html = String::from_utf8_lossy(&buf).into_owned();
        let (title, clean_text, spa_hint) =
            tokio::task::spawn_blocking(move || clean_html_for_fast_fetch(&html, max_chars))
                .await?;

        Ok(json!({
            "mode": "fast_fetch",
            "browser_launched": false,
            "status": status,
            "url": final_url,
            "title": title,
            "likely_spa_needs_browser": spa_hint,
            "truncated_bytes": truncated_bytes,
            "text": clean_text
        }))
    }

    /// Tool: browser_inspect
    pub async fn inspect(&self, args: &Value) -> Result<Value> {
        let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("text");
        if mode == "fast_fetch" {
            let max_chars = args
                .get("max_chars")
                .and_then(|v| v.as_u64())
                .unwrap_or(24_000) as usize;
            if let Some(urls_arr) = args.get("urls").and_then(|v| v.as_array()) {
                let url_list: Vec<String> = urls_arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .take(MAX_FAST_FETCH_URLS)
                    .collect();
                if url_list.is_empty() {
                    return Err(anyhow!("'urls' array is empty for mode='fast_fetch'"));
                }
                let futs = url_list.into_iter().map(|u| async move {
                    match self.fast_fetch_one(&u, max_chars).await {
                        Ok(v) => v,
                        Err(e) => json!({
                            "url": u,
                            "error": e.to_string()
                        }),
                    }
                });
                let results = join_all(futs).await;
                return Ok(json!({
                    "mode": "fast_fetch",
                    "browser_launched": false,
                    "count": results.len(),
                    "results": results
                }));
            }
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing 'url' or 'urls' for mode='fast_fetch'"))?;
            return self.fast_fetch_one(url, max_chars).await;
        }

        if matches!(mode, "text" | "cookies" | "perf") && self.should_use_extension(args) {
            return self.call_extension("inspect", args).await;
        }

        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, args.get("tab_id").and_then(|v| v.as_str()))
            .await?;
        let clear = args.get("clear").and_then(|v| v.as_bool()).unwrap_or(false);
        let filter_lc = args
            .get("filter")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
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
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": expr, "returnByValue": true}),
                    )
                    .await?;
                base["page"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                Ok(base)
            }
            "console" => {
                let mut logs = sess.console_logs.lock().unwrap_or_else(|e| e.into_inner());
                let mut items: Vec<Value> = logs
                    .iter()
                    .filter(|e| {
                        filter_lc.is_empty()
                            || e.to_string().to_ascii_lowercase().contains(&filter_lc)
                    })
                    .cloned()
                    .collect();
                let total_matched = items.len();
                if limit > 0 && items.len() > limit {
                    items = items.split_off(items.len() - limit);
                } else if limit == 0 {
                    items.clear();
                }
                if clear {
                    logs.clear();
                }
                base["count"] = json!(items.len());
                base["total_matched"] = json!(total_matched);
                base["console"] = Value::Array(items);
                Ok(base)
            }
            "network" => {
                let mut evs = sess
                    .network_events
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let mut items: Vec<Value> = evs
                    .iter()
                    .filter(|e| {
                        filter_lc.is_empty()
                            || e.to_string().to_ascii_lowercase().contains(&filter_lc)
                    })
                    .cloned()
                    .collect();
                let total_matched = items.len();
                if limit > 0 && items.len() > limit {
                    items = items.split_off(items.len() - limit);
                } else if limit == 0 {
                    items.clear();
                }
                if clear {
                    evs.clear();
                }
                base["count"] = json!(items.len());
                base["total_matched"] = json!(total_matched);
                base["network"] = Value::Array(items);
                Ok(base)
            }
            "cookies" => {
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Network.getCookies",
                        json!({}),
                    )
                    .await?;
                let domain = args.get("domain").and_then(|v| v.as_str());
                let cookies = res
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let filtered = filter_cookies_by_domain(cookies, domain);
                base["count"] = json!(filtered.len());
                base["cookies"] = Value::Array(filtered);
                Ok(base)
            }
            "set_cookies" => {
                let cookies = args
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| anyhow!("missing 'cookies' array for mode='set_cookies'"))?;
                let count = cookies.len();
                self.call_tab_cdp(
                    &profile,
                    &tab_id,
                    &mut sess,
                    "Network.setCookies",
                    json!({"cookies": cookies}),
                )
                .await?;
                base["set"] = json!(count);
                Ok(base)
            }
            "sync_cookies" => {
                let source_req = args
                    .get("source_profile")
                    .and_then(|v| v.as_str())
                    .unwrap_or("user");
                if !matches!(source_req, "user" | "agent") {
                    return Err(anyhow!(
                        "unknown source_profile '{source_req}'; use user or agent"
                    ));
                }
                let src_profile = self
                    .resolve_profile(&json!({"profile": source_req}))
                    .await?;
                let (src_tab_id, mut src_sess) = self.get_tab_session(&src_profile, None).await?;
                let res = self
                    .call_tab_cdp(
                        &src_profile,
                        &src_tab_id,
                        &mut src_sess,
                        "Network.getCookies",
                        json!({}),
                    )
                    .await?;
                let domain = args.get("domain").and_then(|v| v.as_str());
                let cookies = res
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let filtered = filter_cookies_by_domain(cookies, domain);
                let count = filtered.len();
                if !filtered.is_empty() {
                    self.call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Network.setCookies",
                        json!({"cookies": filtered}),
                    )
                    .await?;
                }
                base["synced"] = json!(count);
                base["source_profile"] = json!(src_profile.kind);
                base["target_profile"] = json!(profile.kind);
                Ok(base)
            }
            "perf" => {
                let expr = r#"(() => {
                    const nav = performance.getEntriesByType('navigation')[0];
                    const paints = performance.getEntriesByType('paint');
                    const fcp = paints.find(p => p.name === 'first-contentful-paint');
                    const lcpEntries = performance.getEntriesByType ? performance.getEntriesByType('largest-contentful-paint') : [];
                    const lcp = lcpEntries.length ? lcpEntries[lcpEntries.length - 1] : null;
                    const clsEntries = performance.getEntriesByType ? performance.getEntriesByType('layout-shift') : [];
                    const cls = clsEntries.reduce((s, e) => s + (e.hadRecentInput ? 0 : (e.value || 0)), 0);
                    const mem = performance.memory ? +(performance.memory.usedJSHeapSize / 1048576).toFixed(2) : null;
                    return {
                        url: location.href,
                        title: document.title,
                        ready_state: document.readyState,
                        ttfb_ms: nav ? Math.round(nav.responseStart - nav.requestStart) : null,
                        dom_interactive_ms: nav ? Math.round(nav.domInteractive) : null,
                        dom_content_loaded_ms: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
                        load_ms: nav ? Math.round(nav.loadEventEnd) : null,
                        fcp_ms: fcp ? Math.round(fcp.startTime) : null,
                        lcp_ms: lcp ? Math.round(lcp.startTime) : null,
                        cls: +cls.toFixed(4),
                        dom_nodes: document.getElementsByTagName('*').length,
                        resource_count: performance.getEntriesByType('resource').length,
                        js_heap_used_mb: mem
                    };
                })()"#;
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": expr, "returnByValue": true}),
                    )
                    .await?;
                base["perf"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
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
                let expanded = crate::fs_ops::expand_path(output_path);
                let expanded_str = expanded.to_string_lossy().to_string();
                if let Some(reason) = guard::check_path_guard(&expanded_str, confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.printToPDF",
                        json!({"printBackground": true}),
                    )
                    .await?;
                let b64 = res
                    .get("data")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("no PDF data returned"))?;
                let bytes =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)?;
                let out_p = expanded.clone();
                let len = bytes.len();
                tokio::task::spawn_blocking(move || atomic_write_bytes(&out_p, &bytes)).await??;
                base["saved_pdf"] = json!(expanded_str);
                base["bytes"] = json!(len);
                Ok(base)
            }
            other => Err(anyhow!(
                "unknown mode '{other}'; use text, fast_fetch, console, network, cookies, set_cookies, sync_cookies, perf, or pdf"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_fetch_cleans_html_and_decodes_entities() {
        let html = r#"
            <html>
                <head>
                    <title>Hello &amp; Welcome &mdash; Joel&#39;s Page</title>
                    <style>body { color: red; }</style>
                    <script>const x = "<style>fake</style>"; alert(1);</script>
                </head>
                <body>
                    <svg><path d="M0 0"/></svg>
                    <noscript>Enable JS</noscript>
                    <h1>Title &lt;1&gt;</h1>
                    <p>Tom &amp; Jerry say &quot;hi&quot;&nbsp;&nbsp;there&#39;s &amp;lt;no double&amp;gt;!</p>
                </body>
            </html>
        "#;
        let (title, text, spa_hint) = clean_html_for_fast_fetch(html, 500);
        assert_eq!(title, "Hello & Welcome &mdash; Joel's Page");
        assert!(!text.contains("alert(1)"));
        assert!(!text.contains("color: red"));
        assert!(!text.contains("M0 0"));
        assert!(!text.contains("Enable JS"));
        assert!(text.contains("Title <1>"));
        assert!(text.contains("Tom & Jerry say \"hi\" there's &lt;no double&gt;!"));
        assert!(!spa_hint);
    }

    #[test]
    fn fast_fetch_detects_spa_and_truncates_utf8() {
        let html = r#"<html><body><div id="root"></div><script>boot()</script></body></html>"#;
        let (_, text, spa_hint) = clean_html_for_fast_fetch(html, 100);
        assert!(text.is_empty());
        assert!(spa_hint);

        let utf8_html = "<p>hello 🚀 world</p>";
        let (_, truncated, _) = clean_html_for_fast_fetch(utf8_html, 8);
        assert!(truncated.len() <= 8);
        assert_eq!(truncated, "hello ");
    }

    #[test]
    fn ssrf_blocks_private_loopback_link_local_cgnat_multicast_and_v6() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
        ];
        for ip_s in blocked {
            let ip: IpAddr = ip_s.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected {ip_s} to be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ];
        for ip_s in allowed {
            let ip: IpAddr = ip_s.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected {ip_s} to be allowed");
        }
    }

    #[tokio::test]
    async fn validate_fetch_url_rejects_bad_schemes_and_private_ips() {
        assert!(validate_fetch_url("file:///etc/passwd").await.is_err());
        assert!(validate_fetch_url("ftp://example.com/file").await.is_err());
        assert!(validate_fetch_url("http://127.0.0.1:8080/").await.is_err());
        assert!(
            validate_fetch_url("http://169.254.169.254/latest/meta-data/")
                .await
                .is_err()
        );
        assert!(validate_fetch_url("http://[::1]:9222/json/list")
            .await
            .is_err());
        assert!(validate_fetch_url("https://1.1.1.1/").await.is_ok());
    }

    #[test]
    fn diff_snapshot_rows_reports_added_removed_and_no_change() {
        let prev = vec![
            "[1] button \"Save\"".to_string(),
            "[2] link \"Home\"".to_string(),
        ];
        let curr = vec![
            "[2] link \"Home\"".to_string(),
            "[3] input \"Email\"".to_string(),
        ];
        assert_eq!(
            diff_snapshot_rows(&prev, &curr),
            "+ [3] input \"Email\"\n- [1] button \"Save\""
        );
        assert_eq!(diff_snapshot_rows(&prev, &prev), "no change");
        assert_eq!(
            diff_snapshot_rows(&[], &prev),
            "+ [1] button \"Save\"\n+ [2] link \"Home\""
        );
        assert_eq!(
            diff_snapshot_rows(&prev, &[]),
            "- [1] button \"Save\"\n- [2] link \"Home\""
        );
    }

    #[test]
    fn filter_cookies_by_domain_matches_case_insensitively() {
        let cookies = vec![
            json!({"name": "a", "domain": ".Example.COM", "value": "1"}),
            json!({"name": "b", "domain": "api.example.com", "value": "2"}),
            json!({"name": "c", "domain": "other.org", "value": "3"}),
            json!({"name": "d", "value": "4"}),
        ];

        let all = filter_cookies_by_domain(cookies.clone(), None);
        assert_eq!(all.len(), 4);

        let empty = filter_cookies_by_domain(cookies.clone(), Some("   "));
        assert_eq!(empty.len(), 4);

        let matched = filter_cookies_by_domain(cookies.clone(), Some("EXAMPLE.com"));
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0]["name"], "a");
        assert_eq!(matched[1]["name"], "b");

        let none = filter_cookies_by_domain(cookies, Some("missing.io"));
        assert!(none.is_empty());
    }

    #[test]
    fn diff_snapshot_rows_is_resistant_to_ref_shifts_and_duplicates() {
        let prev = vec![
            "[1] button \"Save\"".to_string(),
            "[2](shadow) link \"Home\"".to_string(),
            "[3] button \"Delete\"".to_string(),
        ];
        // Inserting a banner at the top shifts every subsequent [N] ref by +1,
        // and adds a second identical "Delete" button.
        let curr = vec![
            "[1] link \"Banner\"".to_string(),
            "[2] button \"Save\"".to_string(),
            "[3](shadow) link \"Home\"".to_string(),
            "[4] button \"Delete\"".to_string(),
            "[5] button \"Delete\"".to_string(),
        ];
        assert_eq!(
            diff_snapshot_rows(&prev, &curr),
            "+ [1] link \"Banner\"\n+ [5] button \"Delete\""
        );
        // Pure ref renumbering with identical rows reports no change.
        let renumbered = vec![
            "[10] button \"Save\"".to_string(),
            "[11](shadow) link \"Home\"".to_string(),
            "[12] button \"Delete\"".to_string(),
        ];
        assert_eq!(diff_snapshot_rows(&prev, &renumbered), "no change");
    }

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
            json!({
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
            json!({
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
            json!({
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
            json!({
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
            json!({"type": "error", "args": [{"value": long_msg}]}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Runtime.exceptionThrown",
            json!({"exceptionDetails": {"text": "y".repeat(700)}}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Page.javascriptDialogOpening",
            json!({"type": "confirm", "message": "Delete?", "defaultPrompt": "", "url": "https://example.com"}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Page.domContentEventFired",
            json!({}),
            &console,
            &network,
            &dialog,
            &dialog_notify,
            &load_gen,
            &load_notify,
        );
        TabSession::record_event(
            "Page.loadEventFired",
            json!({}),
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
}
