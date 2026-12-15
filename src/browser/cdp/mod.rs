mod events;
mod launcher;
mod session;

pub(super) use launcher::ActiveProfile;
pub(super) use session::{is_cdp_timeout_error, TabSession};

use super::BrowserEngine;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use session::is_cdp_disconnect_error;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

struct TabCdpCall<'a> {
    profile: &'a ActiveProfile,
    tab_id: &'a str,
    method: &'a str,
    params: Value,
    dialog_aware: bool,
    timeout: Option<Duration>,
}

impl BrowserEngine {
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

    pub(super) async fn list_raw_targets(&self, profile: &ActiveProfile) -> Result<Vec<Value>> {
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

    async fn call_tab_cdp_inner(
        &self,
        sess: &mut Arc<TabSession>,
        call: TabCdpCall<'_>,
    ) -> Result<Value> {
        let TabCdpCall {
            profile,
            tab_id,
            method,
            params,
            dialog_aware,
            timeout,
        } = call;
        let first = match (dialog_aware, timeout) {
            (true, Some(t)) => {
                sess.call_dialog_aware_timeout(method, params.clone(), t)
                    .await
            }
            (true, None) => sess.call_dialog_aware(method, params.clone()).await,
            (false, Some(t)) => sess.call_with_timeout(method, params.clone(), t).await,
            (false, None) => sess.call(method, params.clone()).await,
        };
        match first {
            Ok(v) => Ok(v),
            Err(e) if is_cdp_disconnect_error(&e) => {
                self.invalidate_profile_cache().await;
                let key = format!("{}:{tab_id}", profile.kind);
                self.sessions.lock().await.remove(&key);
                let (_, fresh) = self.get_tab_session(profile, Some(tab_id)).await?;
                *sess = fresh;
                match (dialog_aware, timeout) {
                    (true, Some(t)) => sess.call_dialog_aware_timeout(method, params, t).await,
                    (true, None) => sess.call_dialog_aware(method, params).await,
                    (false, Some(t)) => sess.call_with_timeout(method, params, t).await,
                    (false, None) => sess.call(method, params).await,
                }
            }
            Err(e) => Err(e),
        }
    }

    pub(super) async fn call_tab_cdp(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.call_tab_cdp_inner(
            sess,
            TabCdpCall {
                profile,
                tab_id,
                method,
                params,
                dialog_aware: false,
                timeout: None,
            },
        )
        .await
    }

    pub(super) async fn call_tab_cdp_dialog_aware(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.call_tab_cdp_inner(
            sess,
            TabCdpCall {
                profile,
                tab_id,
                method,
                params,
                dialog_aware: true,
                timeout: None,
            },
        )
        .await
    }

    pub(super) async fn call_tab_cdp_dialog_aware_timeout(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        self.call_tab_cdp_inner(
            sess,
            TabCdpCall {
                profile,
                tab_id,
                method,
                params,
                dialog_aware: true,
                timeout: Some(timeout),
            },
        )
        .await
    }

    pub(super) async fn get_tab_session(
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

    pub(super) async fn evict_tab(&self, profile: &ActiveProfile, tab_id: &str) {
        let key = format!("{}:{tab_id}", profile.kind);
        self.sessions.lock().await.remove(&key);
        self.last_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    pub(super) async fn evict_profile_tabs(&self, profile: &ActiveProfile) -> Vec<String> {
        let prefix = format!("{}:", profile.kind);
        let mut removed = Vec::new();
        {
            let mut sessions = self.sessions.lock().await;
            let keys: Vec<String> = sessions
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for k in keys {
                sessions.remove(&k);
                if let Some(id) = k.strip_prefix(&prefix) {
                    removed.push(id.to_string());
                }
            }
        }
        {
            let mut snaps = self
                .last_snapshots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            snaps.retain(|k, _| !k.starts_with(&prefix));
        }
        removed
    }
}
