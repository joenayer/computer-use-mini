mod act;
mod autowait;
mod cdp;
mod dom_js;
mod fetch;
mod inspect;
mod snapshot;
mod tabs;

use anyhow::{anyhow, Result};
use cdp::{ActiveProfile, TabSession};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Child;
use tokio::sync::Mutex as AsyncMutex;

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

pub(super) fn drain_ring_events(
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

pub(super) fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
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
