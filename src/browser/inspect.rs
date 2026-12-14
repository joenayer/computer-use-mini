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

impl BrowserEngine {
    /// Tool: browser_eval
    pub async fn eval(&self, args: &Value) -> Result<Value> {
        if self.transport.select(args).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::eval(args))
                .await;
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

        if self.transport.select_for_inspect(args, mode).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::inspect(args))
                .await;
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
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(build_dialog_blocked_payload(base, Some(&dlg), false));
                }
                let max_chars = args
                    .get("max_chars")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(24_000);
                let expr = dom_js::extract_text_js(max_chars);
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
