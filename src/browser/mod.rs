mod cdp;
mod dom_js;
mod fetch;

use crate::guard;
use anyhow::{anyhow, Result};
use cdp::{ActiveProfile, TabSession};
use futures_util::future::join_all;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Child;
use tokio::sync::Mutex as AsyncMutex;

const SELECTOR_AUTOWAIT_DEFAULT_MS: u64 = 1500;
const SELECTOR_AUTOWAIT_MAX_MS: u64 = 10_000;
const SELECTOR_AUTOWAIT_POLL_MS: u64 = 50;

pub(crate) fn parse_observe_mode(val: Option<&Value>) -> Option<&'static str> {
    match val? {
        Value::Bool(true) => Some("diff"),
        Value::Bool(false) => None,
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "diff" => Some("diff"),
            "semantic" => Some("semantic"),
            "hybrid" => Some("hybrid"),
            _ => None,
        },
        _ => None,
    }
}

fn selector_autowait_timeout_ms(action: &str, step: &Value, top_args: &Value) -> Option<u64> {
    if !matches!(
        action,
        "click" | "double_click" | "right_click" | "fill" | "type" | "select" | "hover" | "upload"
    ) {
        return None;
    }
    if step.get("ref").and_then(|v| v.as_u64()).is_some() {
        return None;
    }
    let has_selector = step
        .get("selector")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    if !has_selector {
        return None;
    }
    let ms = step
        .get("timeout_ms")
        .or_else(|| top_args.get("timeout_ms"))
        .and_then(|v| v.as_u64())
        .unwrap_or(SELECTOR_AUTOWAIT_DEFAULT_MS)
        .min(SELECTOR_AUTOWAIT_MAX_MS);
    Some(ms)
}

fn is_selector_not_found_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("option not found") || (lower.contains("tab") && lower.contains("not found"))
    {
        return false;
    }
    lower.contains("element not found")
        || lower.contains("selector not found")
        || lower.contains("no element")
        || lower.contains("could not find element")
        || lower.contains("cannot find element")
}

fn extension_result_not_found_reason(val: &Value) -> Option<String> {
    let check_obj = |obj: &Value| -> Option<String> {
        if obj.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            let msg = obj
                .get("error")
                .or_else(|| obj.get("reason"))
                .and_then(|v| v.as_str())?;
            if is_selector_not_found_error(msg) {
                return Some(msg.to_string());
            }
        }
        None
    };
    if let Some(reason) = check_obj(val) {
        return Some(reason);
    }
    if let Some(steps) = val.get("steps").and_then(|v| v.as_array()) {
        for s in steps {
            if let Some(reason) = check_obj(s) {
                return Some(reason);
            }
        }
    }
    None
}

fn build_extension_step_args(
    step: &Value,
    top_args: &Value,
    resolved_tab_id: Option<&Value>,
) -> Value {
    let mut obj = step.as_object().cloned().unwrap_or_default();
    for key in ["transport", "profile"] {
        if !obj.contains_key(key) {
            if let Some(v) = top_args.get(key) {
                obj.insert(key.to_string(), v.clone());
            }
        }
    }
    if !obj.contains_key("tab_id") {
        if let Some(tid) = resolved_tab_id.or_else(|| top_args.get("tab_id")) {
            obj.insert("tab_id".to_string(), tid.clone());
        }
    }
    if !obj.contains_key("timeout_ms") {
        if let Some(t) = top_args.get("timeout_ms") {
            obj.insert("timeout_ms".to_string(), t.clone());
        }
    }
    obj.insert("observe".to_string(), json!(false));
    Value::Object(obj)
}

fn steps_need_selector_autowait(steps: &[Value], top_args: &Value) -> bool {
    steps.iter().any(|step| {
        step.get("action")
            .and_then(|v| v.as_str())
            .and_then(|action| selector_autowait_timeout_ms(action, step, top_args))
            .is_some_and(|ms| ms > 0)
    })
}

fn format_step_error(
    idx: usize,
    total: usize,
    action: &str,
    step: &Value,
    err: anyhow::Error,
) -> anyhow::Error {
    if total <= 1 {
        return err;
    }
    if let Some(sel) = step
        .get("selector")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        anyhow!(
            "step {}/{total} ({action} selector '{sel}'): {err}",
            idx + 1
        )
    } else {
        anyhow!("step {}/{total} ({action}): {err}", idx + 1)
    }
}

async fn poll_until_ready<T, F, Fut>(
    timeout_ms: Option<u64>,
    poll_interval_ms: u64,
    mut attempt: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, (anyhow::Error, bool)>>,
{
    let deadline = timeout_ms
        .filter(|&ms| ms > 0)
        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
    loop {
        match attempt().await {
            Ok(val) => return Ok(val),
            Err((err, retryable)) => {
                if retryable {
                    if let Some(dl) = deadline {
                        let now = tokio::time::Instant::now();
                        if now < dl {
                            let sleep_dur = Duration::from_millis(poll_interval_ms)
                                .min(dl.saturating_duration_since(now));
                            tokio::time::sleep(sleep_dur).await;
                            continue;
                        }
                    }
                }
                return Err(err);
            }
        }
    }
}

fn strip_redundant_snap_meta(val: &mut Value, has_transport: bool) {
    if let Some(obj) = val.as_object_mut() {
        obj.remove("profile");
        obj.remove("attach_mode");
        obj.remove("cdp_port");
        obj.remove("tab_id");
        if has_transport {
            obj.remove("transport");
        }
    }
}

fn unwrap_mcp_content(val: Value) -> (Value, Vec<Value>, bool) {
    if let Some(blocks) = val.get("content").and_then(|v| v.as_array()).cloned() {
        let is_err = val
            .get("isError")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut images = Vec::new();
        let mut text_meta: Option<Value> = None;
        for b in blocks {
            match b.get("type").and_then(|v| v.as_str()) {
                Some("image") => images.push(b),
                Some("text") if text_meta.is_none() => {
                    if let Some(txt) = b.get("text").and_then(|v| v.as_str()) {
                        text_meta =
                            Some(serde_json::from_str::<Value>(txt).unwrap_or_else(|_| json!(txt)));
                    }
                }
                _ => {}
            }
        }
        return (text_meta.unwrap_or_else(|| json!({})), images, is_err);
    }
    (val, Vec::new(), false)
}

fn merge_act_snapshot(out: Value, snap: Value) -> Value {
    let (mut out_meta, mut images, out_is_error) = unwrap_mcp_content(out);
    let (mut snap_meta, snap_images, snap_is_error) = unwrap_mcp_content(snap);
    let has_transport = out_meta.get("transport").is_some();
    strip_redundant_snap_meta(&mut snap_meta, has_transport);
    out_meta["snapshot"] = snap_meta;
    images.extend(snap_images);
    if !images.is_empty() {
        let mut content = vec![json!({
            "type": "text",
            "text": out_meta.to_string()
        })];
        content.extend(images);
        return json!({
            "content": content,
            "isError": out_is_error || snap_is_error
        });
    }
    out_meta
}

fn attach_snapshot_error(out: Value, err: &anyhow::Error) -> Value {
    let (mut out_meta, images, out_is_error) = unwrap_mcp_content(out);
    out_meta["snapshot_error"] = json!(err.to_string());
    if !images.is_empty() {
        let mut content = vec![json!({
            "type": "text",
            "text": out_meta.to_string()
        })];
        content.extend(images);
        return json!({
            "content": content,
            "isError": out_is_error
        });
    }
    out_meta
}

fn drain_ring_events(
    ring: &Mutex<VecDeque<Value>>,
    filter_lc: &str,
    limit: usize,
    clear: bool,
) -> (Vec<Value>, usize) {
    let mut guard = ring.lock().unwrap_or_else(|e| e.into_inner());
    let mut items: Vec<Value> = guard
        .iter()
        .filter(|e| filter_lc.is_empty() || e.to_string().to_ascii_lowercase().contains(filter_lc))
        .cloned()
        .collect();
    let total_matched = items.len();
    if limit > 0 && items.len() > limit {
        items = items.split_off(items.len() - limit);
    } else if limit == 0 {
        items.clear();
    }
    if clear {
        guard.clear();
    }
    (items, total_matched)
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

    pub async fn active_session_count(&self) -> usize {
        self.sessions.lock().await.len()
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
                                        "expression": dom_js::READY_STATE_JS,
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

        let js = dom_js::snapshot_walk_js(&query, max_elements, viewport_only)?;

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
            let diff_str = dom_js::diff_snapshot_rows(&prev, &rows);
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
            let _ = self
                .call_tab_cdp(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": dom_js::SOM_OVERLAY_INJECT_JS, "returnByValue": true}),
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
                    json!({"expression": dom_js::SOM_OVERLAY_CLEANUP_JS, "returnByValue": true}),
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

    async fn call_extension_act_with_autowait(
        &self,
        act_args: &Value,
        autowait_ms: Option<u64>,
    ) -> Result<Value> {
        let Some(ms) = autowait_ms.filter(|&m| m > 0) else {
            return self.call_extension("act", act_args).await;
        };
        let last_soft_val: Mutex<Option<Value>> = Mutex::new(None);
        match poll_until_ready(Some(ms), SELECTOR_AUTOWAIT_POLL_MS, || async {
            match self.call_extension("act", act_args).await {
                Ok(val) => {
                    if let Some(reason) = extension_result_not_found_reason(&val) {
                        *last_soft_val.lock().unwrap_or_else(|e| e.into_inner()) = Some(val);
                        Err((anyhow!("{reason}"), true))
                    } else {
                        Ok(val)
                    }
                }
                Err(e) => {
                    let retryable = is_selector_not_found_error(&e.to_string());
                    Err((e, retryable))
                }
            }
        })
        .await
        {
            Ok(val) => Ok(val),
            Err(e) => {
                if let Some(val) = last_soft_val
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                {
                    Ok(val)
                } else {
                    Err(e)
                }
            }
        }
    }

    async fn observe_extension_act(
        &self,
        act_res: Value,
        args: &Value,
        obs_mode: &str,
        dialog_blocked: bool,
        last_action: Option<&str>,
    ) -> Value {
        if !dialog_blocked && !matches!(last_action, Some("wait_ms") | Some("wait_for")) {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let max_elements = args
            .get("max_elements")
            .and_then(|v| v.as_u64())
            .unwrap_or(80);
        let mut snap_args = match obs_mode {
            "diff" => json!({
                "since": "latest",
                "max_elements": max_elements
            }),
            "semantic" => json!({
                "mode": "semantic",
                "max_elements": max_elements
            }),
            "hybrid" => json!({
                "mode": "hybrid",
                "max_elements": max_elements
            }),
            _ => json!({
                "since": "latest",
                "max_elements": max_elements
            }),
        };
        for key in ["transport", "profile", "tab_id", "quality"] {
            if let Some(v) = args.get(key) {
                snap_args[key] = v.clone();
            }
        }
        if snap_args.get("tab_id").is_none() {
            if let Some(tid) = act_res.get("tab_id") {
                snap_args["tab_id"] = tid.clone();
            }
        }
        match self.snapshot(&snap_args).await {
            Ok(snap) => merge_act_snapshot(act_res, snap),
            Err(e) => attach_snapshot_error(act_res, &e),
        }
    }

    async fn act_extension(&self, args: &Value, observe_mode: Option<&str>) -> Result<Value> {
        if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
            if steps_need_selector_autowait(steps, args) {
                let mut resolved_tab_id = args.get("tab_id").cloned();
                let mut step_results = Vec::with_capacity(steps.len());
                let mut dialog_blocked = false;
                let mut last_action: Option<&str> = None;

                for (idx, step) in steps.iter().enumerate() {
                    let action = step
                        .get("action")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| anyhow!("step missing 'action'"))?;
                    if dialog_blocked && action != "dialog" {
                        break;
                    }
                    last_action = Some(action);
                    let step_args = build_extension_step_args(step, args, resolved_tab_id.as_ref());
                    let autowait_ms = selector_autowait_timeout_ms(action, step, args);
                    let res = self
                        .call_extension_act_with_autowait(&step_args, autowait_ms)
                        .await
                        .map_err(|e| format_step_error(idx, steps.len(), action, step, e))?;

                    if resolved_tab_id.is_none() {
                        if let Some(tid) = res.get("tab_id") {
                            resolved_tab_id = Some(tid.clone());
                        }
                    }

                    let mut step_triggered_dialog = res.get("pending_dialog").is_some()
                        || res.get("blocked_by_dialog").and_then(|v| v.as_bool()) == Some(true);
                    if let Some(sub_steps) = res.get("steps").and_then(|v| v.as_array()) {
                        for s in sub_steps {
                            if s.get("pending_dialog").is_some()
                                || s.get("blocked_by_dialog").and_then(|v| v.as_bool())
                                    == Some(true)
                            {
                                step_triggered_dialog = true;
                            }
                            step_results.push(s.clone());
                        }
                    } else {
                        let mut item = res;
                        if let Some(obj) = item.as_object_mut() {
                            obj.remove("transport");
                            obj.remove("tab_id");
                        }
                        step_results.push(item);
                    }
                    if action == "dialog" {
                        dialog_blocked = false;
                    } else if step_triggered_dialog {
                        dialog_blocked = true;
                    }
                }

                let mut out = json!({
                    "transport": "extension",
                    "steps": step_results
                });
                if let Some(tid) = resolved_tab_id {
                    out["tab_id"] = tid;
                }
                if let Some(obs_mode) = observe_mode {
                    return Ok(self
                        .observe_extension_act(out, args, obs_mode, dialog_blocked, last_action)
                        .await);
                }
                return Ok(out);
            }
        }

        let autowait_ms = if args.get("steps").and_then(|v| v.as_array()).is_some() {
            None
        } else {
            args.get("action")
                .and_then(|v| v.as_str())
                .and_then(|action| selector_autowait_timeout_ms(action, args, args))
        };

        match observe_mode {
            Some("hybrid") | Some("semantic") => {
                let mut act_args = args.clone();
                if let Some(obj) = act_args.as_object_mut() {
                    obj.insert("observe".to_string(), json!(false));
                }
                let act_res = self
                    .call_extension_act_with_autowait(&act_args, autowait_ms)
                    .await?;
                let dialog_blocked = act_res.get("pending_dialog").is_some();
                let last_action = args.get("action").and_then(|v| v.as_str());
                Ok(self
                    .observe_extension_act(
                        act_res,
                        args,
                        observe_mode.unwrap(),
                        dialog_blocked,
                        last_action,
                    )
                    .await)
            }
            Some("diff") if args.get("observe").and_then(|v| v.as_str()).is_some() => {
                let mut act_args = args.clone();
                if let Some(obj) = act_args.as_object_mut() {
                    obj.insert("observe".to_string(), json!(true));
                }
                self.call_extension_act_with_autowait(&act_args, autowait_ms)
                    .await
            }
            _ => {
                self.call_extension_act_with_autowait(args, autowait_ms)
                    .await
            }
        }
    }

    /// Tool: browser_act
    pub async fn act(&self, args: &Value) -> Result<Value> {
        let observe_mode = parse_observe_mode(args.get("observe"));
        if self.should_use_extension(args) {
            return self.act_extension(args, observe_mode).await;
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

        for (idx, step) in steps.iter().enumerate() {
            let action = step
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("step missing 'action'"))?;

            if dialog_blocked && action != "dialog" {
                break;
            }
            last_action = Some(action);

            let target_entry_js = dom_js::target_entry_js(step)?;
            let autowait_ms = selector_autowait_timeout_ms(action, step, args);

            match action {
                "click" | "double_click" | "right_click" | "hover" => {
                    let coords: Option<(f64, f64)> = if let (Some(x), Some(y)) = (
                        step.get("x").and_then(|v| v.as_f64()),
                        step.get("y").and_then(|v| v.as_f64()),
                    ) {
                        Some((x, y))
                    } else {
                        let locate_js = dom_js::locate_element_center_js(&target_entry_js);
                        let deadline = autowait_ms
                            .filter(|&ms| ms > 0)
                            .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                        loop {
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
                                break None;
                            }
                            if let Some(exc) = res.get("exceptionDetails") {
                                return Err(format_step_error(
                                    idx,
                                    steps.len(),
                                    action,
                                    step,
                                    anyhow!("locate failed: {exc}"),
                                ));
                            }
                            if let Some(pt) = res.pointer("/result/value").filter(|v| !v.is_null())
                            {
                                break Some((
                                    pt["x"].as_f64().unwrap_or(0.0),
                                    pt["y"].as_f64().unwrap_or(0.0),
                                ));
                            }
                            match deadline {
                                Some(dl) if tokio::time::Instant::now() < dl => {
                                    tokio::time::sleep(Duration::from_millis(
                                        SELECTOR_AUTOWAIT_POLL_MS,
                                    ))
                                    .await;
                                }
                                _ => {
                                    return Err(format_step_error(
                                        idx,
                                        steps.len(),
                                        action,
                                        step,
                                        anyhow!("target element not found for {action}"),
                                    ));
                                }
                            }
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
                        let focus_js =
                            dom_js::focus_and_clear_js(&target_entry_js, action == "fill");
                        let deadline = autowait_ms
                            .filter(|&ms| ms > 0)
                            .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                        loop {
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
                                break;
                            }
                            if let Some(exc) = res.get("exceptionDetails") {
                                return Err(format_step_error(
                                    idx,
                                    steps.len(),
                                    action,
                                    step,
                                    anyhow!("focus failed for {action}: {exc}"),
                                ));
                            }
                            if res.pointer("/result/value").and_then(|v| v.as_bool()) == Some(true)
                            {
                                break;
                            }
                            match deadline {
                                Some(dl) if tokio::time::Instant::now() < dl => {
                                    tokio::time::sleep(Duration::from_millis(
                                        SELECTOR_AUTOWAIT_POLL_MS,
                                    ))
                                    .await;
                                }
                                _ => {
                                    return Err(format_step_error(
                                        idx,
                                        steps.len(),
                                        action,
                                        step,
                                        anyhow!("target element not found for {action}"),
                                    ));
                                }
                            }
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
                    let sel_js = dom_js::select_option_js(&target_entry_js, value)?;
                    let deadline = autowait_ms
                        .filter(|&ms| ms > 0)
                        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                    loop {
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
                            break;
                        }
                        if let Some(exc) = res.get("exceptionDetails") {
                            return Err(format_step_error(
                                idx,
                                steps.len(),
                                action,
                                step,
                                anyhow!("select failed: {exc}"),
                            ));
                        }
                        let out_v = res
                            .pointer("/result/value")
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        if out_v.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                            step_results.push(
                                json!({"action": "select", "value": out_v["value"], "ok": true}),
                            );
                            break;
                        }
                        let reason = out_v
                            .get("reason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        if reason == "element not found" {
                            if let Some(dl) = deadline {
                                if tokio::time::Instant::now() < dl {
                                    tokio::time::sleep(Duration::from_millis(
                                        SELECTOR_AUTOWAIT_POLL_MS,
                                    ))
                                    .await;
                                    continue;
                                }
                            }
                        }
                        return Err(format_step_error(
                            idx,
                            steps.len(),
                            action,
                            step,
                            anyhow!("select failed: {reason}"),
                        ));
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
                    let resolve_js = dom_js::resolve_element_js(&target_entry_js);
                    let deadline = autowait_ms
                        .filter(|&ms| ms > 0)
                        .map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms));
                    let resolved_obj_id: Option<String> = loop {
                        let eval_obj = self
                            .call_tab_cdp_dialog_aware(
                                &profile,
                                &tab_id,
                                &mut sess,
                                "Runtime.evaluate",
                                json!({"expression": resolve_js}),
                            )
                            .await?;
                        if eval_obj.get("dialog_opened").is_some() {
                            break None;
                        }
                        if let Some(exc) = eval_obj.get("exceptionDetails") {
                            return Err(format_step_error(
                                idx,
                                steps.len(),
                                action,
                                step,
                                anyhow!("upload locate failed: {exc}"),
                            ));
                        }
                        if let Some(oid) = eval_obj
                            .pointer("/result/objectId")
                            .and_then(|v| v.as_str())
                        {
                            break Some(oid.to_string());
                        }
                        match deadline {
                            Some(dl) if tokio::time::Instant::now() < dl => {
                                tokio::time::sleep(Duration::from_millis(
                                    SELECTOR_AUTOWAIT_POLL_MS,
                                ))
                                .await;
                            }
                            _ => {
                                return Err(format_step_error(
                                    idx,
                                    steps.len(),
                                    action,
                                    step,
                                    anyhow!("file input element not found for upload"),
                                ));
                            }
                        }
                    };
                    if let Some(obj_id) = resolved_obj_id {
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
                    } else {
                        step_results.push(
                            json!({"action": "upload", "ok": false, "blocked_by_dialog": true}),
                        );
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
                    let js = dom_js::scroll_by_js(dx, dy);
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
                "navigate" => {
                    let url = step
                        .get("url")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow!("navigate step requires 'url'"))?;
                    let wait_for_load = step
                        .get("wait_for_load")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let wait_ms = step
                        .get("timeout_ms")
                        .or_else(|| step.get("wait_ms"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(8_000)
                        .min(20_000);
                    self.call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.navigate",
                        json!({"url": url}),
                    )
                    .await?;
                    if wait_for_load && url != "about:blank" {
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        while tokio::time::Instant::now() < deadline {
                            if let Ok(r) = self
                                .call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tab_id,
                                    &mut sess,
                                    "Runtime.evaluate",
                                    json!({"expression": "document.readyState", "returnByValue": true}),
                                )
                                .await
                            {
                                if r.get("dialog_opened").is_some()
                                    || r.pointer("/result/value").and_then(|v| v.as_str())
                                        == Some("complete")
                                {
                                    break;
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                    }
                    self.last_snapshots
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&tab_id);
                    step_results.push(json!({"action": "navigate", "url": url, "ok": true}));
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
                    let url_contains = step.get("url_contains").and_then(|v| v.as_str());
                    if sel.is_none() && text.is_none() && url_contains.is_none() {
                        return Err(anyhow!(
                            "wait_for requires 'selector', 'text', or 'url_contains'"
                        ));
                    }
                    let mut checks: Vec<String> = Vec::new();
                    if let Some(s) = sel {
                        checks.push(dom_js::wait_for_selector_js(s)?);
                    }
                    if let Some(t) = text {
                        checks.push(dom_js::wait_for_text_js(t)?);
                    }
                    if let Some(u) = url_contains {
                        checks.push(dom_js::wait_for_url_contains_js(u)?);
                    }
                    let check_js = if checks.len() == 1 {
                        checks.remove(0)
                    } else {
                        format!(
                            "({})",
                            checks
                                .iter()
                                .map(|c| format!("Boolean({c})"))
                                .collect::<Vec<_>>()
                                .join(" && ")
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

        let out = json!({
            "profile": profile.kind,
            "attach_mode": profile.attach_mode,
            "cdp_port": profile.cdp_port,
            "tab_id": tab_id,
            "steps": step_results
        });
        if let Some(obs_mode) = observe_mode {
            if !dialog_blocked && !matches!(last_action, Some("wait_ms") | Some("wait_for")) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            let max_elements = args
                .get("max_elements")
                .and_then(|v| v.as_u64())
                .unwrap_or(80);
            let mut snap_args = match obs_mode {
                "diff" => json!({
                    "since": "latest",
                    "max_elements": max_elements
                }),
                "semantic" => json!({
                    "mode": "semantic",
                    "max_elements": max_elements
                }),
                "hybrid" => json!({
                    "mode": "hybrid",
                    "max_elements": max_elements
                }),
                _ => json!({
                    "since": "latest",
                    "max_elements": max_elements
                }),
            };
            if let Some(q) = args.get("quality") {
                snap_args["quality"] = q.clone();
            }
            return match self
                .snapshot_on_session(&profile, &tab_id, &mut sess, &snap_args)
                .await
            {
                Ok(snap) => Ok(merge_act_snapshot(out, snap)),
                Err(e) => Ok(attach_snapshot_error(out, &e)),
            };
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
            let body = args.get("body").and_then(|v| v.as_str());
            let expr = dom_js::eval_fetch_js(fetch_url, method, body)?;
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
                    .take(fetch::MAX_FAST_FETCH_URLS)
                    .collect();
                if url_list.is_empty() {
                    return Err(anyhow!("'urls' array is empty for mode='fast_fetch'"));
                }
                let futs = url_list.into_iter().map(|u| async move {
                    match fetch::fast_fetch_one(&self.fetch_http, &u, max_chars).await {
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
            return fetch::fast_fetch_one(&self.fetch_http, url, max_chars).await;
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
                let expr = dom_js::extract_text_js(max_chars);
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
                let (items, total_matched) =
                    drain_ring_events(&sess.console_logs, &filter_lc, limit, clear);
                base["count"] = json!(items.len());
                base["total_matched"] = json!(total_matched);
                base["console"] = Value::Array(items);
                Ok(base)
            }
            "network" => {
                let (items, total_matched) =
                    drain_ring_events(&sess.network_events, &filter_lc, limit, clear);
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
                let filtered = fetch::filter_cookies_by_domain(cookies, domain);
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
                let filtered = fetch::filter_cookies_by_domain(cookies, domain);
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
                let res = self
                    .call_tab_cdp(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": dom_js::PERF_METRICS_JS, "returnByValue": true}),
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
    fn parse_observe_mode_handles_bool_strings_and_invalid() {
        assert_eq!(parse_observe_mode(None), None);
        assert_eq!(parse_observe_mode(Some(&json!(false))), None);
        assert_eq!(parse_observe_mode(Some(&json!(true))), Some("diff"));
        assert_eq!(parse_observe_mode(Some(&json!("diff"))), Some("diff"));
        assert_eq!(
            parse_observe_mode(Some(&json!("semantic"))),
            Some("semantic")
        );
        assert_eq!(parse_observe_mode(Some(&json!("hybrid"))), Some("hybrid"));
        assert_eq!(parse_observe_mode(Some(&json!(" HYBRID "))), Some("hybrid"));
        assert_eq!(parse_observe_mode(Some(&json!("visual"))), None);
        assert_eq!(parse_observe_mode(Some(&json!(""))), None);
        assert_eq!(parse_observe_mode(Some(&json!(123))), None);
        assert_eq!(parse_observe_mode(Some(&Value::Null)), None);
    }

    #[test]
    fn selector_autowait_timeout_applies_only_to_selector_actions_without_ref() {
        let top = json!({});
        for action in [
            "click",
            "double_click",
            "right_click",
            "fill",
            "type",
            "select",
            "hover",
        ] {
            let step = json!({"action": action, "selector": "#btn"});
            assert_eq!(
                selector_autowait_timeout_ms(action, &step, &top),
                Some(1500)
            );
        }

        // Ref present disables CSS selector auto-wait
        assert_eq!(
            selector_autowait_timeout_ms(
                "click",
                &json!({"action": "click", "ref": 3, "selector": "#btn"}),
                &top
            ),
            None
        );

        // Missing or empty selector disables auto-wait
        assert_eq!(
            selector_autowait_timeout_ms("click", &json!({"action": "click"}), &top),
            None
        );
        assert_eq!(
            selector_autowait_timeout_ms(
                "click",
                &json!({"action": "click", "selector": ""}),
                &top
            ),
            None
        );

        // Non-selector actions do not auto-wait
        assert_eq!(
            selector_autowait_timeout_ms(
                "scroll",
                &json!({"action": "scroll", "selector": "#btn"}),
                &top
            ),
            None
        );

        // Respects step timeout_ms, falls back to top_args timeout_ms, and clamps to 10_000ms
        assert_eq!(
            selector_autowait_timeout_ms(
                "click",
                &json!({"action": "click", "selector": "#btn", "timeout_ms": 400}),
                &json!({"timeout_ms": 2000})
            ),
            Some(400)
        );
        assert_eq!(
            selector_autowait_timeout_ms(
                "fill",
                &json!({"action": "fill", "selector": "#in"}),
                &json!({"timeout_ms": 3000})
            ),
            Some(3000)
        );
        assert_eq!(
            selector_autowait_timeout_ms(
                "select",
                &json!({"action": "select", "selector": "#sel", "timeout_ms": 99_999}),
                &top
            ),
            Some(10_000)
        );
    }

    #[test]
    fn merge_act_snapshot_hoists_hybrid_image_and_strips_redundant_meta() {
        let out = json!({
            "profile": "user",
            "attach_mode": "cdp",
            "cdp_port": 9222,
            "tab_id": "t1",
            "steps": [{"action": "click", "ok": true}]
        });

        // Diff / semantic plain JSON object
        let diff_snap = json!({
            "profile": "user",
            "attach_mode": "cdp",
            "cdp_port": 9222,
            "tab_id": "t1",
            "mode": "semantic",
            "diff": true,
            "tree": "+ [1] button \"Done\""
        });
        let merged_diff = merge_act_snapshot(out.clone(), diff_snap);
        assert!(merged_diff.get("content").is_none());
        assert_eq!(merged_diff["snapshot"]["tree"], "+ [1] button \"Done\"");
        assert!(merged_diff["snapshot"].get("profile").is_none());
        assert!(merged_diff["snapshot"].get("tab_id").is_none());

        // Hybrid MCP content block with image/jpeg
        let hybrid_meta = json!({
            "profile": "user",
            "attach_mode": "cdp",
            "cdp_port": 9222,
            "tab_id": "t1",
            "mode": "hybrid",
            "annotated": true,
            "tree": "[1] button \"Submit\""
        });
        let hybrid_snap = json!({
            "content": [
                {"type": "text", "text": hybrid_meta.to_string()},
                {"type": "image", "data": "QUJDRA==", "mimeType": "image/jpeg"}
            ],
            "isError": false
        });
        let merged_hybrid = merge_act_snapshot(out, hybrid_snap);
        assert_eq!(merged_hybrid["isError"], false);
        let content = merged_hybrid["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[0]["type"], "text");
        let parsed_text: Value =
            serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_text["tab_id"], "t1");
        assert_eq!(parsed_text["steps"][0]["ok"], true);
        assert_eq!(parsed_text["snapshot"]["mode"], "hybrid");
        assert_eq!(parsed_text["snapshot"]["tree"], "[1] button \"Submit\"");
        assert!(parsed_text["snapshot"].get("profile").is_none());
        assert_eq!(content[1]["type"], "image");
        assert_eq!(content[1]["mimeType"], "image/jpeg");
        assert_eq!(content[1]["data"], "QUJDRA==");
    }

    #[test]
    fn merge_act_snapshot_preserves_wrapped_out_images_and_error_flags() {
        // Out is already wrapped in MCP content (e.g. extension returned an image)
        let wrapped_out = json!({
            "content": [
                {"type": "text", "text": json!({"transport": "extension", "tab_id": 7, "steps": [{"action": "click", "ok": true}]}).to_string()},
                {"type": "image", "data": "T1VUSU1H", "mimeType": "image/jpeg"}
            ],
            "isError": false
        });
        let hybrid_snap = json!({
            "content": [
                {"type": "text", "text": json!({"transport": "extension", "tab_id": 7, "mode": "hybrid", "tree": "[1] button \"OK\""}).to_string()},
                {"type": "image", "data": "U05BUElNRw==", "mimeType": "image/jpeg"}
            ],
            "isError": true
        });
        let merged = merge_act_snapshot(wrapped_out.clone(), hybrid_snap);
        assert_eq!(merged["isError"], true);
        let blocks = merged["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 3);
        let text_json: Value = serde_json::from_str(blocks[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text_json["transport"], "extension");
        assert!(text_json["snapshot"].get("transport").is_none());
        assert_eq!(text_json["snapshot"]["mode"], "hybrid");
        assert_eq!(blocks[1]["data"], "T1VUSU1H");
        assert_eq!(blocks[2]["data"], "U05BUElNRw==");

        // attach_snapshot_error preserves wrapped image blocks and records actionable error
        let with_err = attach_snapshot_error(wrapped_out, &anyhow!("tab closed mid-snapshot"));
        let err_blocks = with_err["content"].as_array().unwrap();
        assert_eq!(err_blocks.len(), 2);
        let err_meta: Value =
            serde_json::from_str(err_blocks[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(err_meta["snapshot_error"], "tab closed mid-snapshot");
        assert_eq!(err_blocks[1]["data"], "T1VUSU1H");
    }

    #[test]
    fn extension_autowait_helpers_detect_selector_errors_and_build_step_args() {
        assert!(is_selector_not_found_error(
            "target element not found for click"
        ));
        assert!(is_selector_not_found_error(
            "select failed: element not found"
        ));
        assert!(is_selector_not_found_error("Selector not found: #modal"));
        assert!(!is_selector_not_found_error(
            "select failed: option not found: Foo"
        ));
        assert!(!is_selector_not_found_error(
            "tab 'abc' not found in profile 'user'"
        ));
        assert!(!is_selector_not_found_error("extension disconnected"));

        let soft_err =
            json!({"steps": [{"action": "click", "ok": false, "error": "Element not found"}]});
        assert!(extension_result_not_found_reason(&soft_err).is_some());
        let dialog_block =
            json!({"steps": [{"action": "click", "ok": false, "blocked_by_dialog": true}]});
        assert!(extension_result_not_found_reason(&dialog_block).is_none());

        let top = json!({"transport": "extension", "profile": "user", "timeout_ms": 2000, "observe": "hybrid"});
        let step = json!({"action": "fill", "selector": "#email", "text": "a@b.com"});
        let built = build_extension_step_args(&step, &top, Some(&json!(42)));
        assert_eq!(built["transport"], "extension");
        assert_eq!(built["tab_id"], 42);
        assert_eq!(built["timeout_ms"], 2000);
        assert_eq!(built["observe"], false);
        assert_eq!(built["selector"], "#email");

        assert!(steps_need_selector_autowait(
            std::slice::from_ref(&step),
            &top
        ));
        assert!(!steps_need_selector_autowait(
            &[
                json!({"action": "click", "ref": 1}),
                json!({"action": "scroll", "delta_y": 300})
            ],
            &top
        ));
        assert_eq!(
            selector_autowait_timeout_ms(
                "upload",
                &json!({"action": "upload", "selector": "input[type=file]"}),
                &json!({})
            ),
            Some(1500)
        );
    }

    #[tokio::test]
    async fn poll_until_ready_handles_immediate_retry_failfast_and_timeout() {
        use std::sync::atomic::AtomicUsize;

        // 1. Immediate success: 1 attempt, zero wait
        let calls = AtomicUsize::new(0);
        let res = poll_until_ready(Some(500), 10, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok::<_, (anyhow::Error, bool)>(42) }
        })
        .await
        .unwrap();
        assert_eq!(res, 42);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Transient not-found succeeds on 3rd attempt
        let calls = AtomicUsize::new(0);
        let res = poll_until_ready(Some(500), 5, || {
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n < 3 {
                    Err((anyhow!("element not found"), true))
                } else {
                    Ok("ready")
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(res, "ready");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // 3. Non-retryable error fails fast on 1st attempt
        let calls = AtomicUsize::new(0);
        let err = poll_until_ready(Some(500), 10, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>((anyhow!("syntax error"), false)) }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("syntax error"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 4. Persistent retryable error times out cleanly
        let calls = AtomicUsize::new(0);
        let err = poll_until_ready(Some(25), 5, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>((anyhow!("element not found"), true)) }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("element not found"));
        assert!(calls.load(Ordering::SeqCst) >= 2);
    }

    #[test]
    fn drain_ring_events_filters_limits_and_clears() {
        let ring = Mutex::new(VecDeque::from(vec![
            json!({"level": "log", "text": "alpha"}),
            json!({"level": "error", "text": "beta fail"}),
            json!({"level": "error", "text": "gamma fail"}),
            json!({"level": "warn", "text": "delta"}),
        ]));
        let (items, total) = drain_ring_events(&ring, "fail", 1, false);
        assert_eq!(total, 2);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["text"], "gamma fail");
        assert_eq!(ring.lock().unwrap().len(), 4);

        let (empty, total_zero) = drain_ring_events(&ring, "", 0, true);
        assert!(empty.is_empty());
        assert_eq!(total_zero, 4);
        assert!(ring.lock().unwrap().is_empty());
    }
}
