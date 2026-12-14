use super::cdp::TabSession;
use super::transport::ExtensionCommand;
use super::{dom_js, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// Fail-closed verification for `expected_url` / `expected_title` on tab claim/select/focus.
/// Returns `Ok(true)` if at least one expectation was provided and matched, `Ok(false)` if none
/// were provided, or an error if the live tab URL/title does not match.
pub(super) fn verify_tab_claim(
    tab_id: &str,
    actual_url: &str,
    actual_title: &str,
    args: &Value,
) -> Result<bool> {
    let expected_url = args
        .get("expected_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expected_title = args
        .get("expected_title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(exp_url) = expected_url {
        if !actual_url
            .to_ascii_lowercase()
            .contains(&exp_url.to_ascii_lowercase())
        {
            return Err(anyhow!(
                "Tab claim mismatch (tab_id={tab_id}): expected_url \"{exp_url}\" did not match actual url \"{actual_url}\""
            ));
        }
    }
    if let Some(exp_title) = expected_title {
        if !actual_title
            .to_ascii_lowercase()
            .contains(&exp_title.to_ascii_lowercase())
        {
            return Err(anyhow!(
                "Tab claim mismatch (tab_id={tab_id}): expected_title \"{exp_title}\" did not match actual title \"{actual_title}\""
            ));
        }
    }
    Ok(expected_url.is_some() || expected_title.is_some())
}

impl BrowserEngine {
    /// Tool: browser_tabs
    pub async fn tabs(&self, args: &Value) -> Result<Value> {
        if self.transport.select(args).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::tabs(args))
                .await;
        }
        let requested_action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("list");
        let action = if requested_action == "finish" {
            if args
                .pointer("/_visual/on_finish")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("close"))
            {
                "close"
            } else {
                "release"
            }
        } else {
            requested_action
        };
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
            "focus" | "select" | "claim" => {
                let tab_id = args
                    .get("tab_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("missing 'tab_id'"))?;
                let needs_verify = args
                    .get("expected_url")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
                    || args
                        .get("expected_title")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.trim().is_empty());

                let mut actual_url = String::new();
                let mut actual_title = String::new();
                let mut verified = false;
                if needs_verify {
                    let targets = self.list_raw_targets(&profile).await?;
                    let target = targets
                        .iter()
                        .find(|t| t["id"].as_str() == Some(tab_id))
                        .ok_or_else(|| {
                            anyhow!("Tab claim verification failed: tab_id '{tab_id}' not found")
                        })?;
                    actual_url = target["url"].as_str().unwrap_or_default().to_string();
                    actual_title = target["title"].as_str().unwrap_or_default().to_string();
                    verified = verify_tab_claim(tab_id, &actual_url, &actual_title, args)?;
                }

                let should_focus = if action == "claim" {
                    args.get("focused")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                } else {
                    args.get("focused")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true)
                };

                if should_focus || action != "claim" {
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
                    if should_focus {
                        if let Ok((_, mut sess)) = self.get_tab_session(&profile, Some(tab_id)).await
                        {
                            let _ = self
                                .call_tab_cdp(
                                    &profile,
                                    tab_id,
                                    &mut sess,
                                    "Page.bringToFront",
                                    json!({}),
                                )
                                .await;
                        }
                    }
                }

                let mut out = json!({
                    "action": action,
                    "focused": should_focus,
                    "verified": verified,
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "tab_id": tab_id
                });
                if !actual_url.is_empty() {
                    out["url"] = json!(actual_url);
                }
                if !actual_title.is_empty() {
                    out["title"] = json!(actual_title);
                }
                Ok(out)
            }
            "release" => {
                let all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
                if all {
                    let evicted = self.evict_profile_tabs(&profile).await;
                    let mut out = json!({
                        "action": "release",
                        "released": true,
                        "left_open": true,
                        "profile": profile.kind,
                        "attach_mode": profile.attach_mode,
                        "cdp_port": profile.cdp_port,
                        "count": evicted.len(),
                        "tab_ids": evicted,
                    });
                    if requested_action == "finish" {
                        out["requested_action"] = json!("finish");
                        out["resolved_action"] = json!("release");
                    }
                    return Ok(out);
                }
                let tab_id = if let Some(id) = args.get("tab_id").and_then(|v| v.as_str()) {
                    id.to_string()
                } else {
                    self.list_raw_targets(&profile)
                        .await?
                        .first()
                        .and_then(|t| t["id"].as_str())
                        .map(str::to_string)
                        .ok_or_else(|| anyhow!("missing 'tab_id' and no open tabs"))?
                };
                self.evict_tab(&profile, &tab_id).await;
                let mut out = json!({
                    "action": "release",
                    "released": true,
                    "left_open": true,
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "tab_id": tab_id,
                });
                if requested_action == "finish" {
                    out["requested_action"] = json!("finish");
                    out["resolved_action"] = json!("release");
                }
                Ok(out)
            }
            "close" => {
                let all = args.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
                let tab_ids: Vec<String> = if all {
                    if profile.kind == "agent" {
                        self.list_raw_targets(&profile)
                            .await?
                            .into_iter()
                            .filter_map(|t| t["id"].as_str().map(str::to_string))
                            .collect()
                    } else {
                        let prefix = format!("{}:", profile.kind);
                        self.sessions
                            .lock()
                            .await
                            .keys()
                            .filter_map(|k| k.strip_prefix(&prefix).map(str::to_string))
                            .collect()
                    }
                } else {
                    let tab_id = if let Some(id) = args.get("tab_id").and_then(|v| v.as_str()) {
                        id.to_string()
                    } else {
                        self.list_raw_targets(&profile)
                            .await?
                            .first()
                            .and_then(|t| t["id"].as_str())
                            .map(str::to_string)
                            .ok_or_else(|| anyhow!("missing 'tab_id' and no open tabs"))?
                    };
                    vec![tab_id]
                };
                for tab_id in &tab_ids {
                    if let Some(ref base) = profile.http_base {
                        match self
                            .http
                            .get(format!("{base}/json/close/{tab_id}"))
                            .send()
                            .await
                        {
                            Ok(resp) if resp.status().is_success() => {}
                            Ok(resp) => {
                                let status = resp.status();
                                if all {
                                    tracing::warn!(
                                        tab_id = %tab_id,
                                        %status,
                                        "CDP /json/close non-success during close(all); continuing"
                                    );
                                } else {
                                    self.invalidate_profile_cache().await;
                                    return Err(anyhow!("CDP /json/close HTTP {status}"));
                                }
                            }
                            Err(e) => {
                                if all {
                                    tracing::warn!(
                                        tab_id = %tab_id,
                                        error = %e,
                                        "CDP /json/close failed during close(all); continuing"
                                    );
                                } else {
                                    self.invalidate_profile_cache().await;
                                    return Err(e.into());
                                }
                            }
                        }
                    } else if let Some(ref bws) = profile.browser_ws {
                        if let Err(e) = self
                            .browser_ws_call(bws, "Target.closeTarget", json!({"targetId": tab_id}))
                            .await
                        {
                            if all {
                                tracing::warn!(
                                    tab_id = %tab_id,
                                    error = %e,
                                    "CDP Target.closeTarget failed during close(all); continuing"
                                );
                            } else {
                                self.invalidate_profile_cache().await;
                                return Err(e);
                            }
                        }
                    }
                    self.evict_tab(&profile, tab_id).await;
                }
                let mut out = if all {
                    json!({
                        "action": "close",
                        "closed": true,
                        "no_trace": true,
                        "profile": profile.kind,
                        "attach_mode": profile.attach_mode,
                        "cdp_port": profile.cdp_port,
                        "count": tab_ids.len(),
                        "tab_ids": tab_ids,
                    })
                } else {
                    json!({
                        "action": "close",
                        "closed": true,
                        "no_trace": true,
                        "profile": profile.kind,
                        "attach_mode": profile.attach_mode,
                        "cdp_port": profile.cdp_port,
                        "tab_id": tab_ids.first().cloned().unwrap_or_default(),
                    })
                };
                if requested_action == "finish" {
                    out["requested_action"] = json!("finish");
                    out["resolved_action"] = json!("close");
                }
                Ok(out)
            }
            other => Err(anyhow!(
                "unknown action '{other}'; use list, open, navigate, focus, select, claim, release, close, or finish"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_tab_claim_passes_and_fails_closed() {
        let ok_none = verify_tab_claim("42", "https://example.com", "Example", &json!({}));
        assert!(matches!(ok_none, Ok(false)));

        let ok_match = verify_tab_claim(
            "42",
            "https://docs.google.com/document/d/abc123/edit",
            "Q4 Plan - Google Docs",
            &json!({"expected_url": "docs.google.com/document/d/abc123", "expected_title": "q4 plan"}),
        );
        assert!(matches!(ok_match, Ok(true)));

        let err_url = verify_tab_claim(
            "42",
            "https://other.example.com",
            "Q4 Plan",
            &json!({"expected_url": "docs.google.com"}),
        );
        assert!(err_url.is_err());

        let err_title = verify_tab_claim(
            "42",
            "https://docs.google.com/document/d/abc123/edit",
            "Wrong Page",
            &json!({"expected_title": "Q4 Plan"}),
        );
        assert!(err_title.is_err());
    }
}
