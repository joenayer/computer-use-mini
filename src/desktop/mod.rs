use anyhow::{anyhow, Result};
use reqwest::Client;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

mod actions;
mod frame_fence;
mod observe;
mod steps;
mod takeover;
mod validate;
#[cfg(any(windows, test))]
mod win_dialog;
mod win_ps;
mod win_tab;
mod window_select;

pub(super) const TRANSIENT_RETRY_DELAYS_MS: &[u64] = &[150, 350];
pub(super) const MAX_CUA_ENV_BYTES: u64 = 64 * 1024;
pub(crate) use steps::normalize_step;

pub(super) fn read_cua_env_token_from_file(path: &std::path::Path) -> Option<String> {
    crate::secret_io::read_bounded_regular_utf8(path, MAX_CUA_ENV_BYTES)
        .ok()
        .and_then(|s| parse_cua_env_token(&s))
}

#[cfg(test)]
use observe::{
    annotate_windows_result, clamp_timeout_ms, effective_max_image_dimension, filter_apps_result,
    MAX_OBSERVE_TIMEOUT_MS, MIN_OBSERVE_TIMEOUT_MS,
};
#[cfg(test)]
use steps::{
    clamp_step_wait_ms, enrich_set_value_response, extract_observed_element_value,
    is_unverified_set_value_response, normalize_and_validate_steps, MAX_SINGLE_WAIT_MS,
    MAX_TOTAL_STEPS_WAIT_MS,
};
#[cfg(test)]
use win_dialog::{
    extract_win_dialog_request, is_explicit_win32_dialog_target, should_try_win_dialog_fallback,
    WIN_DIALOG_ACT_PS,
};
#[cfg(test)]
use win_tab::{parse_select_tab_request, WIN_SELECT_TAB_PS};
#[cfg(test)]
use window_select::{
    is_mcp_tool_error, is_phantom_popup_only_response, select_auto_hybrid_window,
    should_fallback_hybrid_to_desktop,
};

fn parse_cua_env_token(content: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        if let Some((key, val)) = line.split_once('=') {
            let key = key.trim();
            let cleaned = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string();
            if cleaned.is_empty() {
                continue;
            }
            if matches!(
                key,
                "CUA_DRIVER_RS_MCP_HTTP_TOKEN" | "CUA_TOKEN" | "AUTH_TOKEN" | "CUA_AUTH_TOKEN"
            ) {
                return Some(cleaned);
            }
            if fallback.is_none() && key.ends_with("_TOKEN") {
                fallback = Some(cleaned);
            }
        }
    }
    fallback
}

fn should_retry_session(status_code: u16, body: &str) -> bool {
    if status_code == 404 {
        return true;
    }
    if status_code == 400 {
        let lower = body.to_ascii_lowercase();
        return [
            "mcp-session-id",
            "session id",
            "session_id",
            "invalid session",
            "missing session",
            "unknown session",
            "session not found",
            "session expired",
            "no session",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
    }
    false
}

fn is_transient_reqwest_error(err: &reqwest::Error) -> bool {
    if err.is_connect() || err.is_timeout() {
        return true;
    }
    let lower = err.to_string().to_ascii_lowercase();
    [
        "connection refused",
        "connection reset",
        "broken pipe",
        "unexpected eof",
        "closed before message completed",
        "channel closed",
        "timed out",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_transient_http_status(status: u16) -> bool {
    matches!(status, 502..=504)
}

#[derive(Clone)]
pub struct CuaClient {
    http: Client,
    url: String,
    token: String,
    session_id: Arc<Mutex<Option<String>>>,
    next_id: Arc<AtomicU64>,
    retry_delays_ms: Vec<u64>,
    frame_fence: frame_fence::FrameFenceStore,
    takeover: takeover::TakeoverMonitor,
}

impl CuaClient {
    pub fn new() -> Self {
        let env_path = std::env::var("CUA_ENV_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                crate::guard::user_home_dir()
                    .join(".config")
                    .join("computer-use-mini")
                    .join("cua.env")
            });
        let token = std::env::var("CUA_DRIVER_RS_MCP_HTTP_TOKEN")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("CUA_TOKEN").ok().filter(|s| !s.is_empty()))
            .or_else(|| read_cua_env_token_from_file(&env_path))
            .unwrap_or_default();
        let url = std::env::var("CUA_MCP_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8791/mcp".to_string());
        Self {
            http: Client::builder()
                .no_proxy()
                .tcp_nodelay(true)
                .pool_max_idle_per_host(8)
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(60))
                .build()
                .unwrap_or_else(|_| Client::new()),
            url,
            token,
            session_id: Arc::new(Mutex::new(None)),
            next_id: Arc::new(AtomicU64::new(1)),
            retry_delays_ms: TRANSIENT_RETRY_DELAYS_MS.to_vec(),
            frame_fence: frame_fence::FrameFenceStore::new(),
            takeover: takeover::TakeoverMonitor::new(),
        }
    }

    #[cfg(test)]
    fn with_url(url: String) -> Self {
        Self {
            http: Client::builder()
                .no_proxy()
                .tcp_nodelay(true)
                .connect_timeout(std::time::Duration::from_secs(2))
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap_or_else(|_| Client::new()),
            url,
            token: String::new(),
            session_id: Arc::new(Mutex::new(None)),
            next_id: Arc::new(AtomicU64::new(1)),
            retry_delays_ms: vec![15, 30],
            frame_fence: frame_fence::FrameFenceStore::new(),
            takeover: takeover::TakeoverMonitor::new(),
        }
    }

    fn post_json(&self, body: &Value) -> reqwest::RequestBuilder {
        let req = self
            .http
            .post(&self.url)
            .header("Accept", "application/json, text/event-stream")
            .json(body);
        if !self.token.is_empty() {
            req.header("Authorization", format!("Bearer {}", self.token))
        } else {
            req
        }
    }

    /// Sends a request with bounded fast backoff retries on transient transport errors
    /// (connection refused/reset/timeout) or transient 502/503/504 responses, e.g. when
    /// a WinForms modal dialog briefly blocks the local `127.0.0.1:8791` UI thread.
    async fn send_with_retry<F>(
        &self,
        mut make_req: F,
    ) -> std::result::Result<reqwest::Response, reqwest::Error>
    where
        F: FnMut() -> reqwest::RequestBuilder,
    {
        let mut attempt = 0usize;
        loop {
            match make_req().send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if is_transient_http_status(status) && attempt < self.retry_delays_ms.len() {
                        let _ = resp.bytes().await;
                        let delay_ms = self.retry_delays_ms[attempt];
                        attempt += 1;
                        tracing::debug!(
                            status,
                            attempt,
                            delay_ms,
                            url = %self.url,
                            "Transient CUA HTTP status; retrying"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if is_transient_reqwest_error(&err) && attempt < self.retry_delays_ms.len() {
                        let delay_ms = self.retry_delays_ms[attempt];
                        attempt += 1;
                        tracing::debug!(
                            error = %err,
                            attempt,
                            delay_ms,
                            url = %self.url,
                            "Transient CUA transport error; retrying"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    async fn ensure_session(&self) -> Result<String> {
        let mut guard = self.session_id.lock().await;
        if let Some(ref sid) = *guard {
            return Ok(sid.clone());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req_body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "mini-mcpd", "version": env!("CARGO_PKG_VERSION")}
            }
        });
        let handshake_timeout = std::time::Duration::from_secs(10);
        let resp = self
            .send_with_retry(|| self.post_json(&req_body).timeout(handshake_timeout))
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("cua-driver initialize HTTP {status}: {body}"));
        }

        let sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_default();
        // Drain response body so reqwest/hyper reuses the HTTP keep-alive connection.
        let _ = resp.bytes().await;

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let notif_timeout = std::time::Duration::from_secs(2);
        let mut nreq = self.post_json(&notif).timeout(notif_timeout);
        if !sid.is_empty() {
            nreq = nreq.header("mcp-session-id", &sid);
        }
        if let Ok(nresp) = nreq.send().await {
            let _ = nresp.bytes().await;
        }

        *guard = Some(sid.clone());
        Ok(sid)
    }

    pub(super) async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        let sid = self.ensure_session().await?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": &arguments
            }
        });

        let resp = self
            .send_with_retry(|| {
                let mut req = self.post_json(&body);
                if !sid.is_empty() {
                    req = req.header("mcp-session-id", &sid);
                }
                req
            })
            .await?;
        let status = resp.status();
        if status.as_u16() == 404 || status.as_u16() == 400 {
            let err_bytes = resp.bytes().await.unwrap_or_default();
            let err_text = String::from_utf8_lossy(&err_bytes);
            if should_retry_session(status.as_u16(), &err_text) {
                tracing::warn!(
                    status = status.as_u16(),
                    tool = name,
                    url = %self.url,
                    "CUA session rejected; re-initializing MCP session"
                );
                {
                    let mut guard = self.session_id.lock().await;
                    if guard.as_deref() == Some(sid.as_str()) {
                        *guard = None;
                    }
                }
                let sid2 = self.ensure_session().await?;
                let id2 = self.next_id.fetch_add(1, Ordering::Relaxed);
                let body2 = json!({
                    "jsonrpc": "2.0",
                    "id": id2,
                    "method": "tools/call",
                    "params": {
                        "name": name,
                        "arguments": &arguments
                    }
                });
                let resp2 = self
                    .send_with_retry(|| {
                        let mut req2 = self.post_json(&body2);
                        if !sid2.is_empty() {
                            req2 = req2.header("mcp-session-id", &sid2);
                        }
                        req2
                    })
                    .await?;
                return Self::parse_mcp_response(resp2).await;
            }
            return Err(anyhow!("cua-driver HTTP {status}: {err_text}"));
        }
        Self::parse_mcp_response(resp).await
    }

    async fn parse_mcp_response(resp: reqwest::Response) -> Result<Value> {
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(anyhow!("cua-driver HTTP {status}: {text}"));
        }
        let json_val: Value = if text.trim_start().starts_with('{') {
            serde_json::from_str(&text)?
        } else {
            let mut last = None;
            for line in text.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    let trimmed = data.trim();
                    if trimmed.starts_with('{') {
                        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                            last = Some(v);
                        }
                    }
                }
            }
            last.ok_or_else(|| anyhow!("invalid SSE from cua-driver: {text}"))?
        };

        if let Some(err) = json_val.get("error") {
            return Err(anyhow!("cua-driver error: {err}"));
        }
        Ok(json_val.get("result").cloned().unwrap_or(json_val))
    }
}

#[cfg(test)]
mod safety_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod validate_tests;
#[cfg(test)]
mod win_tab_tests;
