mod act;
mod act_cdp_classify;
mod act_cdp_ops;
mod act_steps;
mod autowait;
mod autowait_settle;
mod cdp;
mod dom_js;
mod fetch;
mod inspect;
mod snapshot;
mod tabs;
mod transport;

use anyhow::{anyhow, Result};
use cdp::{is_cdp_timeout_error, ActiveProfile, TabSession};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Child;
use tokio::sync::Mutex as AsyncMutex;

pub(super) const DIALOG_BLOCKED_HINT: &str = "A native browser dialog is open and blocking page inspection. Dismiss it with browser_act(action='dialog', accept=true|false) and retry.";
pub(super) const DIALOG_PROBE_TIMEOUT: Duration = Duration::from_secs(4);

pub(super) fn build_dialog_blocked_payload(
    mut base: Value,
    dlg: Option<&Value>,
    include_empty_tree: bool,
) -> Value {
    let dialog_type = dlg
        .and_then(|d| d.get("type"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let dialog_message = dlg
        .and_then(|d| d.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    base["blocked_by_dialog"] = json!(true);
    base["dialog_type"] = json!(dialog_type);
    base["dialog_message"] = json!(dialog_message);
    base["hint"] = json!(DIALOG_BLOCKED_HINT);
    if let Some(d) = dlg {
        base["pending_dialog"] = d.clone();
    } else {
        base["pending_dialog"] = json!({
            "type": dialog_type,
            "message": dialog_message
        });
    }
    if include_empty_tree {
        base["tree"] = json!("");
    }
    base
}

pub(in crate::browser) fn parse_observe_mode(val: Option<&Value>) -> Option<&'static str> {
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
    crate::fs_ops::atomic_write(path, bytes)
}

#[derive(Clone)]
pub struct BrowserEngine {
    http: Client,
    fetch_http: Client,
    transport: transport::BrowserTransport,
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
                .unwrap_or_else(|_| Client::new()),
            fetch_http: crate::net_guard::build_ssrf_safe_client(Duration::from_secs(15))
                .unwrap_or_else(|_| {
                    Client::builder()
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(Duration::from_secs(15))
                        .build()
                        .unwrap_or_else(|_| Client::new())
                }),
            transport: transport::BrowserTransport::new(ext_bridge),
            sessions: Arc::new(AsyncMutex::new(HashMap::new())),
            last_snapshots: Arc::new(Mutex::new(HashMap::new())),
            launch_lock: Arc::new(AsyncMutex::new(())),
            agent_child: Arc::new(AsyncMutex::new(None)),
            cached_profile: Arc::new(AsyncMutex::new(None)),
        }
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
            self.call_pdf_render_cdp_dialog_aware(
                &profile,
                &tid,
                &mut sess,
                "Page.navigate",
                json!({"url": data_url}),
            )
            .await?;
            tokio::time::sleep(Duration::from_millis(300)).await;
            self.call_pdf_render_cdp_dialog_aware(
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

    async fn call_pdf_render_cdp_dialog_aware(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Err(format_pdf_render_dialog_blocked_error(method, Some(&dlg)));
        }
        let res = match self
            .call_tab_cdp_dialog_aware(profile, tab_id, sess, method, params)
            .await
        {
            Ok(v) => v,
            Err(e) if is_cdp_timeout_error(&e) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Err(format_pdf_render_dialog_blocked_error(method, Some(&dlg)));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if act_cdp_classify::is_dialog_opened(&res) {
            let live = sess.pending_dialog_snapshot();
            ensure_pdf_render_cdp_not_dialog_blocked(method, &res, live.as_ref())?;
        }
        Ok(res)
    }
}

fn format_pdf_render_dialog_blocked_error(stage: &str, dlg: Option<&Value>) -> anyhow::Error {
    let dtype = dlg
        .and_then(|d| d.get("type"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let detail = dlg
        .and_then(|d| d.get("message"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| format!(" ({m})"))
        .unwrap_or_default();
    anyhow!(
        "dialog_blocked: PDF render ({stage}) blocked by open JavaScript {dtype} dialog{detail}. Remove dialog-triggering scripts from HTML and retry."
    )
}

fn ensure_pdf_render_cdp_not_dialog_blocked(
    stage: &str,
    res: &Value,
    fallback_dlg: Option<&Value>,
) -> Result<()> {
    if act_cdp_classify::is_dialog_opened(res) {
        let dlg = act_cdp_classify::dialog_opened_metadata(res, fallback_dlg);
        return Err(format_pdf_render_dialog_blocked_error(stage, dlg));
    }
    Ok(())
}

pub(super) fn validate_optional_tab_id(args: &Value, tool: &str) -> Result<Option<String>> {
    let Some(v) = args.get("tab_id").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_string()));
        }
    } else if let Some(n) = v.as_u64() {
        return Ok(Some(n.to_string()));
    }
    Err(anyhow!(
        "{tool} 'tab_id' must be a non-empty string or non-negative integer"
    ))
}

pub(super) fn validate_optional_agent_id(args: &Value, tool: &str) -> Result<()> {
    if let Some(v) = args.get("agent_id").filter(|v| !v.is_null()) {
        if !v.is_string() {
            return Err(anyhow!("{tool} 'agent_id' must be a string"));
        }
    }
    Ok(())
}

pub(in crate::browser) fn validate_optional_transport(
    args: &Value,
    tool: &str,
) -> Result<transport::TransportMode> {
    let Some(v) = args.get("transport").filter(|v| !v.is_null()) else {
        return Ok(transport::TransportMode::Auto);
    };
    if let Some(s) = v.as_str() {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => return Ok(transport::TransportMode::Auto),
            "extension" => return Ok(transport::TransportMode::Extension),
            "cdp" => return Ok(transport::TransportMode::Cdp),
            _ => {}
        }
    }
    Err(anyhow!(
        "{tool} 'transport' must be one of: auto, extension, cdp"
    ))
}

pub(in crate::browser) fn validate_optional_profile(
    args: &Value,
    tool: &str,
) -> Result<&'static str> {
    let Some(v) = args.get("profile").filter(|v| !v.is_null()) else {
        return Ok("auto");
    };
    if let Some(s) = v.as_str() {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => return Ok("auto"),
            "user" => return Ok("user"),
            "agent" => return Ok("agent"),
            _ => {}
        }
    }
    Err(anyhow!(
        "{tool} 'profile' must be one of: auto, user, agent"
    ))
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

    #[test]
    fn build_dialog_blocked_payload_populates_structured_fields_and_fallback() {
        let base = json!({"profile": "user", "tab_id": "t1"});
        let dlg = json!({
            "type": "confirm",
            "message": "Delete order #42?",
            "default_prompt": "",
            "url": "https://example.com/orders"
        });
        let snap_blocked = build_dialog_blocked_payload(base.clone(), Some(&dlg), true);
        assert_eq!(snap_blocked["blocked_by_dialog"], true);
        assert_eq!(snap_blocked["dialog_type"], "confirm");
        assert_eq!(snap_blocked["dialog_message"], "Delete order #42?");
        assert_eq!(snap_blocked["hint"], DIALOG_BLOCKED_HINT);
        assert_eq!(snap_blocked["pending_dialog"]["type"], "confirm");
        assert_eq!(snap_blocked["tree"], "");
        assert_eq!(snap_blocked["tab_id"], "t1");

        let inspect_fallback = build_dialog_blocked_payload(base, None, false);
        assert_eq!(inspect_fallback["blocked_by_dialog"], true);
        assert_eq!(inspect_fallback["dialog_type"], "unknown");
        assert_eq!(inspect_fallback["dialog_message"], "");
        assert_eq!(inspect_fallback["hint"], DIALOG_BLOCKED_HINT);
        assert!(inspect_fallback.get("tree").is_none());
    }

    #[tokio::test]
    async fn browser_tools_validate_transport_and_profile_fail_fast_and_normalize() {
        let engine = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());
        let bad_transports = [
            json!(""),
            json!("   "),
            json!("ext"),
            json!("ws"),
            json!(123),
            json!(true),
            json!([]),
            json!({}),
        ];
        let bad_profiles = [
            json!(""),
            json!("   "),
            json!("admin"),
            json!("guest"),
            json!(123),
            json!(false),
            json!([]),
            json!({}),
        ];

        for bad_t in &bad_transports {
            let tabs_err = engine
                .tabs(&json!({"action": "list", "transport": bad_t}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                tabs_err.contains("tabs 'transport' must be one of: auto, extension, cdp"),
                "unexpected tabs transport err for {bad_t}: {tabs_err}"
            );
            let act_err = engine
                .act(&json!({"action": "click", "ref": 1, "transport": bad_t}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                act_err.contains("act 'transport' must be one of: auto, extension, cdp"),
                "unexpected act transport err for {bad_t}: {act_err}"
            );
            let eval_err = engine
                .eval(&json!({"expression": "1+1", "transport": bad_t}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                eval_err.contains("eval 'transport' must be one of: auto, extension, cdp"),
                "unexpected eval transport err for {bad_t}: {eval_err}"
            );
            let inspect_err = engine
                .inspect(&json!({"mode": "text", "transport": bad_t}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                inspect_err.contains("inspect 'transport' must be one of: auto, extension, cdp"),
                "unexpected inspect transport err for {bad_t}: {inspect_err}"
            );
            let snap_err = engine
                .snapshot(&json!({"mode": "semantic", "transport": bad_t}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                snap_err.contains("snapshot 'transport' must be one of: auto, extension, cdp"),
                "unexpected snapshot transport err for {bad_t}: {snap_err}"
            );
        }

        for bad_p in &bad_profiles {
            let tabs_err = engine
                .tabs(&json!({"action": "list", "transport": "extension", "profile": bad_p}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                tabs_err.contains("tabs 'profile' must be one of: auto, user, agent"),
                "unexpected tabs profile err for {bad_p}: {tabs_err}"
            );
            let act_err = engine
                .act(&json!({"action": "click", "ref": 1, "transport": "extension", "profile": bad_p}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                act_err.contains("act 'profile' must be one of: auto, user, agent"),
                "unexpected act profile err for {bad_p}: {act_err}"
            );
            let eval_err = engine
                .eval(&json!({"expression": "1+1", "transport": "extension", "profile": bad_p}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                eval_err.contains("eval 'profile' must be one of: auto, user, agent"),
                "unexpected eval profile err for {bad_p}: {eval_err}"
            );
            let inspect_err = engine
                .inspect(&json!({"mode": "text", "transport": "extension", "profile": bad_p}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                inspect_err.contains("inspect 'profile' must be one of: auto, user, agent"),
                "unexpected inspect profile err for {bad_p}: {inspect_err}"
            );
            let snap_err = engine
                .snapshot(&json!({"mode": "semantic", "transport": "extension", "profile": bad_p}))
                .await
                .unwrap_err()
                .to_string();
            assert!(
                snap_err.contains("snapshot 'profile' must be one of: auto, user, agent"),
                "unexpected snapshot profile err for {bad_p}: {snap_err}"
            );
        }

        // Direct normalization assertions on validate_optional_transport & validate_optional_profile
        assert_eq!(
            validate_optional_transport(&json!({}), "tabs").unwrap(),
            transport::TransportMode::Auto
        );
        assert_eq!(
            validate_optional_transport(&json!({"transport": null}), "tabs").unwrap(),
            transport::TransportMode::Auto
        );
        assert_eq!(
            validate_optional_transport(&json!({"transport": " CDP "}), "eval").unwrap(),
            transport::TransportMode::Cdp
        );
        assert_eq!(
            validate_optional_transport(&json!({"transport": "Extension"}), "act").unwrap(),
            transport::TransportMode::Extension
        );
        assert_eq!(
            validate_optional_profile(&json!({}), "tabs").unwrap(),
            "auto"
        );
        assert_eq!(
            validate_optional_profile(&json!({"profile": null}), "tabs").unwrap(),
            "auto"
        );
        assert_eq!(
            validate_optional_profile(&json!({"profile": " User "}), "inspect").unwrap(),
            "user"
        );
        assert_eq!(
            validate_optional_profile(&json!({"profile": "AGENT"}), "snapshot").unwrap(),
            "agent"
        );

        // Trimmed/case-insensitive transport & profile normalization + profile isolation
        assert_eq!(
            transport::TransportMode::from_args(&json!({"transport": " CDP "})),
            transport::TransportMode::Cdp
        );
        assert_eq!(
            transport::TransportMode::from_args(&json!({"transport": "Extension"})),
            transport::TransportMode::Extension
        );
        assert_eq!(
            transport::BrowserTransport::select_with_state(
                transport::TransportMode::Auto,
                " AGENT ",
                true,
                true
            ),
            transport::SelectedTransport::Cdp
        );
    }

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn atomic_write_bytes_writes_regular_file_and_rejects_symlinks_and_dirs() {
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("mini-mcp-browser-atomic-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(&dir.0).unwrap();

        let file = dir.0.join("out.pdf");
        atomic_write_bytes(&file, b"hello").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"hello");
        atomic_write_bytes(&file, b"updated").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"updated");

        let sub = dir.0.join("subdir");
        std::fs::create_dir_all(&sub).unwrap();
        let dir_err = atomic_write_bytes(&sub, b"nope").unwrap_err().to_string();
        assert!(
            dir_err.contains("symlink or non-regular file"),
            "expected non-regular error for directory, got: {dir_err}"
        );

        #[cfg(unix)]
        {
            let victim = dir.0.join("victim.txt");
            std::fs::write(&victim, b"untouched").unwrap();
            let link = dir.0.join("evil.pdf");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            let link_err = atomic_write_bytes(&link, b"pwned").unwrap_err().to_string();
            assert!(
                link_err.contains("symlink or non-regular file"),
                "expected symlink refusal, got: {link_err}"
            );
            assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        }
    }

    #[test]
    fn pdf_render_cdp_dialog_guard_blocks_on_dialog_object_and_bool_with_fallback() {
        let err_obj = ensure_pdf_render_cdp_not_dialog_blocked(
            "Page.navigate",
            &json!({"dialog_opened": {"type": "alert", "message": "Print blocked"}}),
            None,
        )
        .expect_err("dialog_opened object must fail fast with dialog_blocked error")
        .to_string();
        assert!(err_obj.starts_with("dialog_blocked:"), "got: {err_obj}");
        assert!(
            err_obj.contains("Page.navigate")
                && err_obj.contains("alert")
                && err_obj.contains("Print blocked"),
            "got: {err_obj}"
        );

        let err_bool = ensure_pdf_render_cdp_not_dialog_blocked(
            "Page.printToPDF",
            &json!({"dialog_opened": true}),
            None,
        )
        .expect_err("dialog_opened=true must fail fast with dialog_blocked error")
        .to_string();
        assert!(err_bool.starts_with("dialog_blocked:"), "got: {err_bool}");
        assert!(
            err_bool.contains("Page.printToPDF") && err_bool.contains("unknown"),
            "got: {err_bool}"
        );
        assert!(
            !err_bool.contains("()"),
            "empty message should not emit empty parens: {err_bool}"
        );

        let live = json!({"type": "confirm", "message": "Continue?"});
        let err_fallback = ensure_pdf_render_cdp_not_dialog_blocked(
            "Page.printToPDF",
            &json!({"dialog_opened": true}),
            Some(&live),
        )
        .expect_err("fallback dialog metadata should enrich boolean dialog_opened=true")
        .to_string();
        assert!(
            err_fallback.contains("Page.printToPDF")
                && err_fallback.contains("confirm")
                && err_fallback.contains("Continue?"),
            "got: {err_fallback}"
        );

        let err_empty_obj_fallback = ensure_pdf_render_cdp_not_dialog_blocked(
            "Page.printToPDF",
            &json!({"dialog_opened": {}}),
            Some(&live),
        )
        .expect_err("fallback dialog metadata should enrich empty object dialog_opened={}")
        .to_string();
        assert!(
            err_empty_obj_fallback.contains("confirm")
                && err_empty_obj_fallback.contains("Continue?"),
            "empty dialog_opened={{}} must fall back to live dialog metadata, got: {err_empty_obj_fallback}"
        );
    }

    #[test]
    fn pdf_render_cdp_dialog_guard_allows_clean_null_and_false_payloads() {
        for clean in [
            json!({}),
            json!({"data": "JVBERi0="}),
            json!({"dialog_opened": null}),
            json!({"dialog_opened": false}),
        ] {
            assert!(
                ensure_pdf_render_cdp_not_dialog_blocked("Page.printToPDF", &clean, None).is_ok(),
                "expected Ok(()) for clean payload: {clean}"
            );
        }
    }
}
