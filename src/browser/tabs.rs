use super::act_cdp_classify::{dialog_opened_metadata, is_dialog_opened};
use super::cdp::{is_cdp_timeout_error, TabSession};
use super::transport::ExtensionCommand;
use super::{dom_js, BrowserEngine};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

#[path = "tabs_helpers.rs"]
mod helpers;
#[path = "tabs_validate.rs"]
mod validate;
use helpers::{
    apply_tab_list_filter_and_limit, apply_tabs_open_dialog_overlay, build_tab_list_response,
    classify_tabs_open_navigate_result, format_tabs_navigate_response,
    tabs_navigate_dialog_blocked, verify_tab_claim,
};
use validate::validate_tabs_request;
#[cfg(test)]
use validate::{validate_tabs_action, validate_tabs_visibility};

pub(super) fn mark_missing_cdp_session(final_url: &mut String, nav_error: &mut Option<String>) {
    *final_url = "about:blank".to_string();
    *nav_error = Some("failed to attach CDP page session; tab remains at about:blank".to_string());
}

/// Build `Target.createTarget` parameters so CDP opens silent background tabs by default
/// (zero focus steal) unless `visibility="visible"` or `active=true` is explicitly requested.
pub(super) fn cdp_create_target_params(
    url: &str,
    visibility: Option<&str>,
    active: Option<bool>,
) -> Value {
    let open_active = if visibility.is_some_and(|v| v.eq_ignore_ascii_case("visible")) {
        active.unwrap_or(true)
    } else {
        active.unwrap_or(false)
    };
    json!({
        "url": url,
        "background": !open_active,
    })
}

/// For `action="open"` with `visibility="headless"`, force CDP + `profile="agent"`
/// (`--headless=new`) so silent web tasks never touch or flash the user's Chrome window.
pub(super) fn effective_tabs_args(requested_action: &str, args: &Value) -> Value {
    if requested_action == "open"
        && args
            .get("visibility")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("headless"))
    {
        let mut routed = args.clone();
        if let Some(obj) = routed.as_object_mut() {
            obj.insert("transport".to_string(), json!("cdp"));
            obj.insert("profile".to_string(), json!("agent"));
        }
        return routed;
    }
    args.clone()
}

impl BrowserEngine {
    /// Tool: browser_tabs
    pub async fn tabs(&self, args: &Value) -> Result<Value> {
        let req = validate_tabs_request(args)?;
        let requested_action = req.action.as_str();
        let effective_args = effective_tabs_args(requested_action, args);
        let args = &effective_args;
        if self.transport.select(args).is_extension() {
            return self
                .transport
                .execute_extension(ExtensionCommand::tabs(args))
                .await;
        }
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
                let _ = req.visibility.as_deref();
                let _ = req.limit;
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
                let res = apply_tab_list_filter_and_limit(list, args);
                let mut base = serde_json::Map::new();
                base.insert("profile".to_string(), json!(profile.kind));
                base.insert("attach_mode".to_string(), json!(profile.attach_mode));
                base.insert("cdp_port".to_string(), json!(profile.cdp_port));
                Ok(build_tab_list_response(base, res))
            }
            "open" => {
                let url = req.url.as_deref().unwrap_or("about:blank");
                let wait_for_load = req.wait_for_load;
                let wait_ms = req.wait_ms.unwrap_or(2500).min(15_000);
                let (tid, mut title, mut final_url, ws_url_opt) =
                    if let Some(ref bws) = profile.browser_ws {
                        // Create a blank background target first, then navigate via Page.navigate
                        // after TabSession::connect + Page.enable so load events never race
                        // ahead of session attach and fast pages never stall for full wait_ms.
                        let create_params = cdp_create_target_params(
                            "about:blank",
                            req.visibility.as_deref(),
                            req.active,
                        );
                        let v = match self
                            .browser_ws_call(bws, "Target.createTarget", create_params)
                            .await
                        {
                            Ok(v) => v,
                            Err(first_err) => {
                                // Fallback for older CDP endpoints that reject `background`.
                                match self
                                    .browser_ws_call(
                                        bws,
                                        "Target.createTarget",
                                        json!({"url": "about:blank"}),
                                    )
                                    .await
                                {
                                    Ok(v) => v,
                                    Err(_) => {
                                        self.invalidate_profile_cache().await;
                                        return Err(first_err);
                                    }
                                }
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
                    } else if let Some(ref base) = profile.http_base {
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
                let mut blocked_dialog: Option<Value> = None;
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
                        if let Some(dlg) = sess.pending_dialog_snapshot() {
                            blocked_dialog = Some(dlg);
                        } else {
                            // Navigate cleanly via dialog-aware CDP after Page.enable so load events never race
                            match self
                                .call_tab_cdp_dialog_aware(
                                    &profile,
                                    &tid,
                                    &mut sess,
                                    "Page.navigate",
                                    json!({"url": url}),
                                )
                                .await
                            {
                                Ok(nav_res) => {
                                    let live = sess.pending_dialog_snapshot();
                                    let (dlg, err) = classify_tabs_open_navigate_result(
                                        &nav_res,
                                        live.as_ref(),
                                    );
                                    blocked_dialog = dlg;
                                    nav_error = err;
                                }
                                Err(e) if is_cdp_timeout_error(&e) => {
                                    if let Some(dlg) = sess.pending_dialog_snapshot() {
                                        blocked_dialog = Some(dlg);
                                    } else {
                                        nav_error = Some(e.to_string());
                                    }
                                }
                                Err(e) => {
                                    nav_error = Some(e.to_string());
                                }
                            }
                        }
                        if wait_for_load
                            && wait_ms > 0
                            && nav_error.is_none()
                            && blocked_dialog.is_none()
                        {
                            sess.wait_for_load_after(before_gen, Duration::from_millis(wait_ms))
                                .await;
                            if let Some(dlg) = sess.pending_dialog_snapshot() {
                                blocked_dialog = Some(dlg);
                            } else {
                                match self
                                    .call_tab_cdp_dialog_aware(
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
                                    Ok(r) => {
                                        if is_dialog_opened(&r) {
                                            let live = sess.pending_dialog_snapshot();
                                            blocked_dialog = Some(
                                                dialog_opened_metadata(&r, live.as_ref())
                                                    .cloned()
                                                    .unwrap_or_else(|| json!({})),
                                            );
                                        } else if let Some(val) = r.pointer("/result/value") {
                                            let rs =
                                                val["readyState"].as_str().unwrap_or_default();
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
                                    Err(e) if is_cdp_timeout_error(&e) => {
                                        if let Some(dlg) = sess.pending_dialog_snapshot() {
                                            blocked_dialog = Some(dlg);
                                        }
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                    } else {
                        mark_missing_cdp_session(&mut final_url, &mut nav_error);
                    }
                }

                let mut out = json!({
                    "opened": true,
                    "opened_by_agent": true,
                    "cleanup_hint": format!(
                        "Close this tab when done: browser_tabs(action=\"close\", tab_id=\"{tid}\") (or action=\"close\", all=true for all agent tabs)."
                    ),
                    "profile": profile.kind,
                    "attach_mode": profile.attach_mode,
                    "cdp_port": profile.cdp_port,
                    "tab_id": tid,
                    "url": final_url,
                    "title": title,
                    "ready_state": ready_state
                });
                if let Some(err_str) = nav_error {
                    out["nav_error"] = json!(err_str);
                }
                if let Some(dlg) = blocked_dialog {
                    return Ok(apply_tabs_open_dialog_overlay(out, Some(&dlg)));
                }
                Ok(out)
            }
            "navigate" => {
                let url = req
                    .url
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing 'url' for navigate"))?;
                let (tab_id, mut sess) = self
                    .get_tab_session(&profile, req.tab_id.as_deref())
                    .await?;
                let mut base = Self::profile_meta(&profile);
                base["tab_id"] = json!(tab_id);
                if let Some(dlg) = sess.pending_dialog_snapshot() {
                    return Ok(tabs_navigate_dialog_blocked(base, url, Some(&dlg)));
                }
                let sess_before = sess.clone();
                let mut before = sess.load_gen.load(Ordering::SeqCst);
                let res = match self
                    .call_tab_cdp_dialog_aware(
                        &profile,
                        &tab_id,
                        &mut sess,
                        "Page.navigate",
                        json!({"url": url}),
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) if is_cdp_timeout_error(&e) => {
                        if let Some(dlg) = sess.pending_dialog_snapshot() {
                            return Ok(tabs_navigate_dialog_blocked(base, url, Some(&dlg)));
                        }
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                };
                if !Arc::ptr_eq(&sess_before, &sess) {
                    before = 0;
                }
                let wait_for_load = req.wait_for_load;
                let wait_ms = req.wait_ms.unwrap_or(2000).min(15_000);
                let live = sess.pending_dialog_snapshot();
                let out = format_tabs_navigate_response(base, url, &res, live.as_ref());
                if wait_for_load
                    && wait_ms > 0
                    && out.get("navigated").and_then(|v| v.as_bool()) == Some(true)
                {
                    sess.wait_for_load_after(before, Duration::from_millis(wait_ms))
                        .await;
                }
                Ok(out)
            }
            "focus" | "select" | "claim" => {
                let tab_id = req
                    .tab_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing 'tab_id'"))?;
                let needs_verify = !req.force
                    && (args
                        .get("expected_url")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| !s.trim().is_empty())
                        || args
                            .get("expected_title")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| !s.trim().is_empty()));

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

                let should_focus = if action == "focus" {
                    req.focused.unwrap_or(true)
                } else {
                    req.focused.unwrap_or(false)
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
                    let mut focus_dialog: Option<Value> = None;
                    if should_focus {
                        if let Ok((_, mut sess)) = self.get_tab_session(&profile, Some(tab_id)).await
                        {
                            if let Some(dlg) = sess.pending_dialog_snapshot() {
                                focus_dialog = Some(dlg);
                            } else {
                                match self
                                    .call_tab_cdp_dialog_aware(
                                        &profile,
                                        tab_id,
                                        &mut sess,
                                        "Page.bringToFront",
                                        json!({}),
                                    )
                                    .await
                                {
                                    Ok(res) if is_dialog_opened(&res) => {
                                        let live = sess.pending_dialog_snapshot();
                                        focus_dialog = Some(
                                            dialog_opened_metadata(&res, live.as_ref())
                                                .cloned()
                                                .unwrap_or_else(|| json!({})),
                                        );
                                    }
                                    Err(e) if is_cdp_timeout_error(&e) => {
                                        if let Some(dlg) = sess.pending_dialog_snapshot() {
                                            focus_dialog = Some(dlg);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if let Some(dlg) = focus_dialog {
                        let mut out = json!({
                            "action": action,
                            "focused": false,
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
                        return Ok(apply_tabs_open_dialog_overlay(out, Some(&dlg)));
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
                let all = req.all;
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
                let tab_id = if let Some(id) = req.tab_id.as_deref() {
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
                let all = req.all;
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
                    let tab_id = if let Some(id) = req.tab_id.as_deref() {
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

    #[tokio::test]
    async fn browser_tabs_rejects_unknown_action_locally_before_transport_dispatch() {
        for valid in [
            "list", "open", "navigate", "focus", "select", "claim", "release", "close", "finish",
        ] {
            assert!(
                validate_tabs_action(valid).is_ok(),
                "expected {valid} valid"
            );
        }
        let engine = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());
        let err = engine
            .tabs(&json!({"action": "bogus_action", "transport": "extension"}))
            .await
            .expect_err("unknown action should fail locally before extension dispatch");
        let msg = err.to_string();
        assert!(msg.contains("unknown action 'bogus_action'"), "{msg}");
        assert!(
            msg.contains("list, open, navigate, focus, select, claim, release, close, or finish"),
            "{msg}"
        );
    }

    #[test]
    fn browser_tabs_visibility_validates_and_routes_headless_to_agent_cdp() {
        for valid in ["headless", "background", "visible", "HEADLESS"] {
            assert!(
                validate_tabs_visibility(&json!({"visibility": valid})).is_ok(),
                "expected {valid} valid"
            );
        }
        let err = validate_tabs_visibility(&json!({"visibility": "popup"}))
            .expect_err("invalid visibility must fail closed");
        assert!(
            err.to_string()
                .contains("use headless, background, or visible"),
            "{err}"
        );
        let non_str = validate_tabs_visibility(&json!({"visibility": true}))
            .expect_err("non-string visibility must fail closed");
        assert!(
            non_str.to_string().contains("visibility must be a string"),
            "{non_str}"
        );

        let routed = effective_tabs_args(
            "open",
            &json!({"action": "open", "url": "https://example.com", "visibility": "headless"}),
        );
        assert_eq!(routed["transport"], "cdp");
        assert_eq!(routed["profile"], "agent");

        let bg = effective_tabs_args(
            "open",
            &json!({"action": "open", "url": "https://example.com", "visibility": "background"}),
        );
        assert!(bg.get("transport").is_none());
        assert!(bg.get("profile").is_none());
    }

    #[test]
    fn cdp_create_target_params_defaults_to_background_and_respects_visibility_and_active() {
        let def = cdp_create_target_params("https://example.com", None, None);
        assert_eq!(def["url"], "https://example.com");
        assert_eq!(def["background"], true);

        let bg = cdp_create_target_params("https://example.com", Some("background"), None);
        assert_eq!(bg["background"], true);

        let vis = cdp_create_target_params("https://example.com", Some("visible"), None);
        assert_eq!(vis["background"], false);

        let vis_inactive =
            cdp_create_target_params("https://example.com", Some("visible"), Some(false));
        assert_eq!(vis_inactive["background"], true);

        let bg_active =
            cdp_create_target_params("https://example.com", Some("background"), Some(true));
        assert_eq!(bg_active["background"], false);
    }

    #[test]
    fn mark_missing_cdp_session_reports_about_blank_and_nav_error() {
        let mut final_url = "https://example.com".to_string();
        let mut nav_error: Option<String> = None;
        mark_missing_cdp_session(&mut final_url, &mut nav_error);
        assert_eq!(final_url, "about:blank");
        assert!(
            nav_error
                .as_deref()
                .is_some_and(|e| e.contains("CDP page session")),
            "expected nav_error explaining missing CDP session, got: {nav_error:?}"
        );
    }
}
