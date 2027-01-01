#[path = "inspect_downloads.rs"]
mod downloads;
#[path = "inspect_extractors.rs"]
mod extractors;
#[path = "inspect_validate.rs"]
mod validate;

use downloads::inspect_downloads;
#[cfg(test)]
use downloads::resolve_downloads_dir;
use extractors::{
    classify_inspect_pdf_cdp_result, workspace_export_js, youtube_transcript_js, InspectPdfOutcome,
    WEBMCP_INSPECT_JS,
};
use validate::validate_inspect_request;

use super::cdp::is_cdp_timeout_error;
use super::transport::ExtensionCommand;
use super::{
    atomic_write_bytes, build_dialog_blocked_payload, dom_js, drain_ring_events, fetch,
    BrowserEngine, DIALOG_PROBE_TIMEOUT,
};
use crate::guard;
use anyhow::{anyhow, Result};
use futures_util::future::join_all;
use serde_json::{json, Value};
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum EvalRequest {
    Fetch {
        url: String,
        method: String,
        body: Option<String>,
    },
    Expression {
        expression: String,
    },
}

pub(super) fn validate_eval_request(args: &Value) -> Result<EvalRequest> {
    let Some(obj) = args.as_object() else {
        return Err(anyhow!("eval params must be an object"));
    };
    let _ = super::validate_optional_transport(args, "eval")?;
    let _ = super::validate_optional_profile(args, "eval")?;
    let _ = super::validate_optional_tab_id(args, "eval")?;
    super::validate_optional_agent_id(args, "eval")?;
    if let Some(raw_url) = obj.get("fetch_url").filter(|v| !v.is_null()) {
        let Some(url) = raw_url.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(anyhow!("eval 'fetch_url' must be a non-empty string"));
        };
        let method = match obj.get("method").filter(|v| !v.is_null()) {
            None => "GET".to_string(),
            Some(v) => v
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| anyhow!("eval 'method' must be a non-empty string"))?,
        };
        let body = match obj.get("body").filter(|v| !v.is_null()) {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("eval 'body' must be a string"))?,
            ),
        };
        return Ok(EvalRequest::Fetch {
            url: url.to_string(),
            method,
            body,
        });
    }
    let Some(raw_expr) = obj.get("expression").filter(|v| !v.is_null()) else {
        return Err(anyhow!(
            "eval requires a non-empty 'expression' or 'fetch_url'"
        ));
    };
    let Some(expr) = raw_expr.as_str().filter(|s| !s.trim().is_empty()) else {
        return Err(anyhow!("eval 'expression' must be a non-empty string"));
    };
    Ok(EvalRequest::Expression {
        expression: expr.to_string(),
    })
}

pub(super) fn format_eval_cdp_response(mut base: Value, res: &Value, result_key: &str) -> Value {
    if let Some(dlg) = res.get("dialog_opened").filter(|v| !v.is_null()) {
        return build_dialog_blocked_payload(base, Some(dlg), false);
    }
    if let Some(exc) = res.get("exceptionDetails").filter(|v| !v.is_null()) {
        base["exception"] = exc.clone();
        return base;
    }
    base[result_key] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
    base
}

impl BrowserEngine {
    /// Tool: browser_eval
    pub async fn eval(&self, args: &Value) -> Result<Value> {
        let req = validate_eval_request(args)?;
        if self.transport.select(args).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::eval(args))
                .await;
        }
        let profile = self.resolve_profile(args).await?;
        let tab_id_arg = super::validate_optional_tab_id(args, "eval")?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, tab_id_arg.as_deref())
            .await?;

        let mut base = Self::profile_meta(&profile);
        base["tab_id"] = json!(tab_id);
        if let Some(dlg) = sess.pending_dialog_snapshot() {
            return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
        }

        let (expr, result_key) = match req {
            EvalRequest::Fetch { url, method, body } => (
                dom_js::eval_fetch_js(&url, &method, body.as_deref())?,
                "fetch",
            ),
            EvalRequest::Expression { expression } => (expression, "result"),
        };
        let res = match self
            .call_tab_cdp_dialog_aware(
                &profile,
                &tab_id,
                &mut sess,
                "Runtime.evaluate",
                json!({"expression": expr, "awaitPromise": true, "returnByValue": true}),
            )
            .await
        {
            Ok(v) => v,
            Err(e) if is_cdp_timeout_error(&e) => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        Ok(format_eval_cdp_response(base, &res, result_key))
    }

    /// Tool: browser_inspect
    pub async fn inspect(&self, args: &Value) -> Result<Value> {
        let req = validate_inspect_request(args)?;
        let mode = req.mode.as_str();
        if matches!(mode, "downloads" | "wait_download") {
            return inspect_downloads(mode, args).await;
        }
        if mode == "fast_fetch" {
            let max_chars = req.max_chars as usize;
            if let Some(url_list) = req.fast_fetch_urls {
                let batch_start = Instant::now();
                let futs = url_list.into_iter().map(|u| async move {
                    let started = Instant::now();
                    match fetch::fast_fetch_one(&self.fetch_http, &u, max_chars).await {
                        Ok(mut v) => {
                            if let Some(obj) = v.as_object_mut() {
                                obj.insert(
                                    "elapsed_ms".to_string(),
                                    json!(started.elapsed().as_millis() as u64),
                                );
                            }
                            v
                        }
                        Err(e) => json!({
                            "url": u,
                            "error": e.to_string(),
                            "elapsed_ms": started.elapsed().as_millis() as u64
                        }),
                    }
                });
                let results = join_all(futs).await;
                return Ok(json!({
                    "mode": "fast_fetch",
                    "browser_launched": false,
                    "count": results.len(),
                    "elapsed_ms": batch_start.elapsed().as_millis() as u64,
                    "results": results
                }));
            }
            let url = req
                .fast_fetch_url
                .as_deref()
                .ok_or_else(|| anyhow!("missing 'url' or 'urls' for mode='fast_fetch'"))?;
            let started = Instant::now();
            let mut res = fetch::fast_fetch_one(&self.fetch_http, url, max_chars).await?;
            if let Some(obj) = res.as_object_mut() {
                obj.insert(
                    "elapsed_ms".to_string(),
                    json!(started.elapsed().as_millis() as u64),
                );
            }
            return Ok(res);
        }

        let is_ext_fast_path = matches!(mode, "youtube_transcript" | "workspace_export" | "webmcp");
        let use_extension = if is_ext_fast_path {
            self.transport.select(args).is_extension()
        } else {
            self.transport.select_for_inspect(args, mode).is_extension()
        };
        if use_extension {
            return self
                .transport
                .execute_extension(ExtensionCommand::inspect(args))
                .await;
        }

        let tab_id_arg = super::validate_optional_tab_id(args, "inspect")?;
        if let Some(tid) = tab_id_arg.as_deref() {
            if let Some(msg) = super::transport::cdp_only_inspect_extension_tab_error(mode, tid) {
                return Err(anyhow!("{msg}"));
            }
        }
        let profile = self.resolve_profile(args).await?;
        let (tab_id, mut sess) = self
            .get_tab_session(&profile, tab_id_arg.as_deref())
            .await?;
        let clear = req.clear;
        let filter_lc = req.filter_lc.as_str();
        let limit = req.limit;
        let mut base = Self::profile_meta(&profile);
        base["tab_id"] = json!(tab_id);

        if req.bypass_sw {
            let _ = self
                .call_tab_cdp(&profile, &tab_id, &mut sess, "Network.enable", json!({}))
                .await;
            self.call_tab_cdp(
                &profile,
                &tab_id,
                &mut sess,
                "Network.setBypassServiceWorker",
                json!({"bypass": true}),
            )
            .await?;
            base["bypass_sw"] = json!(true);
        }

        match mode {
            "text" => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let expr = dom_js::extract_text_js(req.max_chars);
                let res = match self
                    .call_tab_cdp_dialog_aware_timeout(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": expr, "returnByValue": true}),
                        DIALOG_PROBE_TIMEOUT,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        let dlg = sess.pending_dialog_snapshot();
                        return Ok(build_dialog_blocked_payload(base, dlg.as_ref(), false));
                    }
                    Err(e) => return Err(e),
                };
                if let Some(dlg) = res.get("dialog_opened") {
                    return Ok(build_dialog_blocked_payload(base, Some(dlg), false));
                }
                base["page"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                Ok(base)
            }
            "console" => {
                let (items, total_matched) =
                    drain_ring_events(&sess.console_logs, filter_lc, limit, clear);
                base["count"] = json!(items.len());
                base["total_matched"] = json!(total_matched);
                base["console"] = Value::Array(items);
                Ok(base)
            }
            "network" => {
                let (items, total_matched) =
                    drain_ring_events(&sess.network_events, filter_lc, limit, clear);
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
                let cookies = res
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let filtered = fetch::filter_cookies_by_domain(cookies, req.domain.as_deref());
                base["count"] = json!(filtered.len());
                base["cookies"] = Value::Array(filtered);
                Ok(base)
            }
            "set_cookies" => {
                let cookies = req
                    .set_cookies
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
                let src_profile = self
                    .resolve_profile(&json!({"profile": req.source_profile}))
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
                let cookies = res
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let filtered = fetch::filter_cookies_by_domain(cookies, req.domain.as_deref());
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
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let res = match self
                    .call_tab_cdp_dialog_aware_timeout(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": dom_js::PERF_METRICS_JS, "returnByValue": true}),
                        DIALOG_PROBE_TIMEOUT,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        let dlg = sess.pending_dialog_snapshot();
                        return Ok(build_dialog_blocked_payload(base, dlg.as_ref(), false));
                    }
                    Err(e) => return Err(e),
                };
                if let Some(dlg) = res.get("dialog_opened") {
                    return Ok(build_dialog_blocked_payload(base, Some(dlg), false));
                }
                base["perf"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                Ok(base)
            }
            "pdf" => {
                let output_path = req
                    .output_path
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing 'output_path' for mode='pdf'"))?;
                let expanded = crate::fs_ops::expand_path(output_path);
                let expanded_str = expanded.to_string_lossy().to_string();
                if let Some(reason) =
                    guard::check_path_guard(&expanded_str, req.confirm_destructive)
                {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let res = match self
                    .call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.printToPDF",
                        json!({"printBackground": true}),
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        if let Some(dlg) = sess.pending_dialog_snapshot() {
                            return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                        }
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                };
                let b64 = match classify_inspect_pdf_cdp_result(base.clone(), &res)? {
                    InspectPdfOutcome::BlockedByDialog(payload) => return Ok(payload),
                    InspectPdfOutcome::PdfBase64(b64) => b64,
                };
                let bytes =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &b64)?;
                let out_p = expanded.clone();
                let len = bytes.len();
                tokio::task::spawn_blocking(move || atomic_write_bytes(&out_p, &bytes)).await??;
                base["saved_pdf"] = json!(expanded_str);
                base["bytes"] = json!(len);
                Ok(base)
            }
            "youtube_transcript" | "workspace_export" | "webmcp" => {
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let expr = match mode {
                    "youtube_transcript" => youtube_transcript_js(
                        req.max_chars,
                        if filter_lc.is_empty() {
                            "en"
                        } else {
                            filter_lc
                        },
                    )?,
                    "workspace_export" => workspace_export_js(req.max_chars),
                    _ => WEBMCP_INSPECT_JS.to_string(),
                };
                let res = match self
                    .call_tab_cdp_dialog_aware_timeout(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Runtime.evaluate",
                        json!({"expression": expr, "awaitPromise": true, "returnByValue": true}),
                        DIALOG_PROBE_TIMEOUT,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        let dlg = sess.pending_dialog_snapshot();
                        return Ok(build_dialog_blocked_payload(base, dlg.as_ref(), false));
                    }
                    Err(e) => return Err(e),
                };
                if let Some(dlg) = res.get("dialog_opened") {
                    return Ok(build_dialog_blocked_payload(base, Some(dlg), false));
                }
                base["mode"] = json!(mode);
                if let Some(val) = res.pointer("/result/value").and_then(|v| v.as_object()) {
                    if let Some(obj) = base.as_object_mut() {
                        for (k, v) in val {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                } else {
                    base["result"] = res.pointer("/result/value").cloned().unwrap_or(Value::Null);
                }
                Ok(base)
            }
            other => Err(anyhow!(
                "unknown mode '{other}'; use text, fast_fetch, downloads, wait_download, console, network, cookies, set_cookies, sync_cookies, perf, pdf, youtube_transcript, workspace_export, or webmcp"
            )),
        }
    }
}

#[cfg(test)]
#[path = "inspect_tests.rs"]
mod tests;
