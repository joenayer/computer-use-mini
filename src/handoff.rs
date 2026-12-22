//! Human-in-the-loop handoff queue (`browser_act(action="ask_user")`).
//!
//! When an agent encounters a 2FA prompt, CAPTCHA, login screen, or approval
//! checkpoint, it calls `browser_act(action="ask_user", message=...)`. The
//! daemon queues the pending handoff, emits a non-blocking desktop notification
//! when available, surfaces a live banner in `/ui` (`/api/admin/state`), and
//! resumes the waiting tool call immediately once the user resolves it via
//! `POST /api/admin/handoff/resolve`.

use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = 300_000;
pub const DEFAULT_HANDOFF_TIMEOUT_MS: u64 = 120_000;
const MAX_MESSAGE_CHARS: usize = 512;
const MAX_REPLY_CHARS: usize = 1024;
const MAX_PENDING_HANDOFFS: usize = 32;

#[derive(Debug, Clone, Serialize)]
pub struct PendingHandoffView {
    pub id: String,
    pub agent_id: String,
    pub tab_id: Option<String>,
    pub url: Option<String>,
    pub message: String,
    pub created_at: String,
    pub age_ms: u64,
    pub timeout_ms: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub confirm_gate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_tool: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveResult {
    Resolved,
    NotFound,
    Rejected(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffResolution {
    pub approved: bool,
    pub reply: Option<String>,
}

struct PendingEntry {
    id: String,
    agent_id: String,
    tab_id: Option<String>,
    url: Option<String>,
    message: String,
    created_at: String,
    started: Instant,
    timeout_ms: u64,
    confirm_gate: bool,
    confirm_nonce: Option<String>,
    confirm_tool: Option<String>,
    failed_attempts: u8,
    tx: oneshot::Sender<HandoffResolution>,
}

pub struct HandoffRequest<'a> {
    pub agent_id: &'a str,
    pub tab_id: Option<String>,
    pub url: Option<String>,
    pub message: &'a str,
    pub timeout_ms: Option<u64>,
    pub notify_os: bool,
}

#[derive(Clone, Default)]
pub struct HandoffHub {
    inner: Arc<Mutex<HashMap<String, PendingEntry>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HandoffOutcome {
    pub id: String,
    pub status: &'static str,
    pub approved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_reply: Option<String>,
    pub elapsed_ms: u64,
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    trimmed.chars().take(max_chars).collect()
}

pub fn clamp_timeout_ms(raw: Option<u64>) -> u64 {
    raw.unwrap_or(DEFAULT_HANDOFF_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
}

fn send_desktop_notification(agent_id: &str, message: &str) {
    let title = format!("computer-use-mini ({agent_id}): Action Required");
    let body = truncate_chars(message, 160);

    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("notify-send")
            .args(["--app-name=computer-use-mini", &title, &body])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    #[cfg(target_os = "macos")]
    {
        let escaped_title = title.replace('\\', "\\\\").replace('"', "\\\"");
        let escaped_body = body.replace('\\', "\\\\").replace('"', "\\\"");
        let script =
            format!("display notification \"{escaped_body}\" with title \"{escaped_title}\"");
        let _ = std::process::Command::new("osascript")
            .args(["-e", &script])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (title, body);
    }
}

impl HandoffHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// List all currently waiting human-handoff requests, oldest first.
    pub fn list_pending(&self) -> Vec<PendingHandoffView> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut items: Vec<(Instant, PendingHandoffView)> = guard
            .values()
            .map(|e| {
                (
                    e.started,
                    PendingHandoffView {
                        id: e.id.clone(),
                        agent_id: e.agent_id.clone(),
                        tab_id: e.tab_id.clone(),
                        url: e.url.clone(),
                        message: e.message.clone(),
                        created_at: e.created_at.clone(),
                        age_ms: e.started.elapsed().as_millis() as u64,
                        timeout_ms: e.timeout_ms,
                        confirm_gate: e.confirm_gate,
                        confirm_nonce: e.confirm_nonce.clone(),
                        confirm_tool: e.confirm_tool.clone(),
                    },
                )
            })
            .collect();
        items.sort_by_key(|(started, _)| *started);
        items.into_iter().map(|(_, v)| v).collect()
    }

    /// Returns `true` when at least one local Confirm Gate prompt is awaiting
    /// physical approval in `/ui`.
    pub fn has_pending_confirm_gate(&self) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return true;
        };
        guard.values().any(|e| e.confirm_gate)
    }

    /// Resolve a pending non-confirm-gate handoff request.
    /// Always fails closed (`false`) for `confirm_gate == true` entries so legacy
    /// or extension-bridge callers cannot bypass physical attestation.
    pub fn resolve(&self, id: &str, approved: bool, reply: Option<String>) -> bool {
        let entry = {
            let Ok(mut guard) = self.inner.lock() else {
                return false;
            };
            if guard.get(id).is_some_and(|e| e.confirm_gate) {
                return false;
            }
            guard.remove(id)
        };
        let Some(entry) = entry else {
            return false;
        };
        let clean_reply = reply
            .map(|r| truncate_chars(&r, MAX_REPLY_CHARS))
            .filter(|r| !r.is_empty());
        let _ = entry.tx.send(HandoffResolution {
            approved,
            reply: clean_reply,
        });
        true
    }

    /// Resolve a pending handoff or local Confirm Gate request from `/ui`.
    /// For `confirm_gate == true` entries with `approved == true`, requires a valid
    /// physical-origin attestation and enforces fail-closed lockout after
    /// `MAX_CONFIRM_ATTEMPTS` failed attempts.
    pub fn resolve_with_attestation(
        &self,
        id: &str,
        approved: bool,
        reply: Option<String>,
        attestation: &crate::confirm_gate::ConfirmAttestation,
        confirm_gate: &crate::confirm_gate::ConfirmGate,
    ) -> ResolveResult {
        let entry = {
            let Ok(mut guard) = self.inner.lock() else {
                return ResolveResult::Rejected("handoff queue lock poisoned");
            };
            let Some(existing) = guard.get_mut(id) else {
                return ResolveResult::NotFound;
            };
            if existing.confirm_gate && approved {
                let expected_nonce = existing.confirm_nonce.as_deref().unwrap_or("");
                let synthetic_input_active = confirm_gate.synthetic_input_recently_active();
                if let Err(reason) = crate::confirm_gate::verify_approval_attestation(
                    expected_nonce,
                    attestation,
                    synthetic_input_active,
                ) {
                    existing.failed_attempts = existing.failed_attempts.saturating_add(1);
                    let attempts = existing.failed_attempts;
                    let agent_id = existing.agent_id.clone();
                    let tool = existing.confirm_tool.clone().unwrap_or_default();
                    let auto_deny = attempts >= crate::confirm_gate::MAX_CONFIRM_ATTEMPTS;
                    let removed = if auto_deny { guard.remove(id) } else { None };
                    drop(guard);
                    crate::guard::log_audit(
                        "confirm_gate_attestation_rejected",
                        serde_json::json!({
                            "id": id,
                            "agent_id": agent_id,
                            "tool": tool,
                            "reason": reason,
                            "failed_attempts": attempts,
                            "auto_denied": auto_deny,
                        }),
                    );
                    if let Some(denied_entry) = removed {
                        let _ = denied_entry.tx.send(HandoffResolution {
                            approved: false,
                            reply: Some(
                                "confirm_gate_auto_denied_after_failed_attestations".into(),
                            ),
                        });
                    }
                    return ResolveResult::Rejected(reason);
                }
            }
            guard.remove(id)
        };
        let Some(entry) = entry else {
            return ResolveResult::NotFound;
        };
        let clean_reply = reply
            .map(|r| truncate_chars(&r, MAX_REPLY_CHARS))
            .filter(|r| !r.is_empty());
        let _ = entry.tx.send(HandoffResolution {
            approved,
            reply: clean_reply,
        });
        ResolveResult::Resolved
    }

    /// Enqueue a local unbypassable Confirm Gate prompt for a destructive `Scoped`
    /// action. Never broadcasts to the Chrome extension bridge and always fails
    /// closed (`approved = false`) on timeout, drop, or failed attestation.
    pub async fn request_confirm_gate(
        &self,
        agent_id: &str,
        tool: &str,
        message: &str,
        timeout_ms: Option<u64>,
        notify_os: bool,
    ) -> anyhow::Result<HandoffOutcome> {
        let clean_msg = truncate_chars(message, MAX_MESSAGE_CHARS);
        if clean_msg.is_empty() {
            anyhow::bail!("confirm gate requires a non-empty summary message");
        }
        let clamped_timeout = clamp_timeout_ms(timeout_ms);
        let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let id = format!("cg-{short}");
        let confirm_nonce = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let started = Instant::now();
        let (tx, rx) = oneshot::channel();

        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("handoff queue lock poisoned"))?;
            if guard.len() >= MAX_PENDING_HANDOFFS {
                anyhow::bail!(
                    "too many concurrent prompts ({MAX_PENDING_HANDOFFS}); resolve pending prompts in /ui first"
                );
            }
            guard.insert(
                id.clone(),
                PendingEntry {
                    id: id.clone(),
                    agent_id: agent_id.to_string(),
                    tab_id: None,
                    url: None,
                    message: clean_msg.clone(),
                    created_at: crate::time_util::now_rfc3339(),
                    started,
                    timeout_ms: clamped_timeout,
                    confirm_gate: true,
                    confirm_nonce: Some(confirm_nonce),
                    confirm_tool: Some(tool.to_string()),
                    failed_attempts: 0,
                    tx,
                },
            );
        }

        struct CleanupGuard {
            hub: HandoffHub,
            id: String,
        }
        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.hub.inner.lock() {
                    guard.remove(&self.id);
                }
            }
        }
        let _cleanup = CleanupGuard {
            hub: self.clone(),
            id: id.clone(),
        };

        if notify_os {
            send_desktop_notification(agent_id, &clean_msg);
        }

        let outcome = match tokio::time::timeout(Duration::from_millis(clamped_timeout), rx).await {
            Ok(Ok(res)) => HandoffOutcome {
                id: id.clone(),
                status: if res.approved { "approved" } else { "denied" },
                approved: res.approved,
                user_reply: res.reply,
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
            Ok(Err(_)) => HandoffOutcome {
                id: id.clone(),
                status: "denied",
                approved: false,
                user_reply: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
            Err(_) => HandoffOutcome {
                id: id.clone(),
                status: "timeout",
                approved: false,
                user_reply: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
        };
        Ok(outcome)
    }

    /// Enqueue a human-handoff request and wait until resolved or `timeout_ms` elapses.
    #[cfg(test)]
    pub async fn request(
        &self,
        agent_id: &str,
        tab_id: Option<String>,
        url: Option<String>,
        message: &str,
        timeout_ms: Option<u64>,
        notify_os: bool,
    ) -> anyhow::Result<HandoffOutcome> {
        self.request_with_bridge(
            HandoffRequest {
                agent_id,
                tab_id,
                url,
                message,
                timeout_ms,
                notify_os,
            },
            None,
        )
        .await
    }

    /// Enqueue a human-handoff request and optionally push live `handoff_show` / `handoff_clear`
    /// notifications to the connected Chrome extension so the user can click Done right in the tab.
    pub async fn request_with_bridge(
        &self,
        req: HandoffRequest<'_>,
        ext_bridge: Option<&crate::ext_bridge::ExtensionBridge>,
    ) -> anyhow::Result<HandoffOutcome> {
        let HandoffRequest {
            agent_id,
            tab_id,
            url,
            message,
            timeout_ms,
            notify_os,
        } = req;
        let clean_msg = truncate_chars(message, MAX_MESSAGE_CHARS);
        if clean_msg.is_empty() {
            anyhow::bail!(
                "ask_user requires a non-empty 'message' explaining what the user should do"
            );
        }
        let clamped_timeout = clamp_timeout_ms(timeout_ms);
        let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let id = format!("ho-{short}");
        let started = Instant::now();
        let (tx, rx) = oneshot::channel();

        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("handoff queue lock poisoned"))?;
            if guard.len() >= MAX_PENDING_HANDOFFS {
                anyhow::bail!(
                    "too many concurrent ask_user handoffs ({MAX_PENDING_HANDOFFS}); resolve pending prompts in /ui first"
                );
            }
            guard.insert(
                id.clone(),
                PendingEntry {
                    id: id.clone(),
                    agent_id: agent_id.to_string(),
                    tab_id: tab_id.clone(),
                    url,
                    message: clean_msg.clone(),
                    created_at: crate::time_util::now_rfc3339(),
                    started,
                    timeout_ms: clamped_timeout,
                    confirm_gate: false,
                    confirm_nonce: None,
                    confirm_tool: None,
                    failed_attempts: 0,
                    tx,
                },
            );
        }

        if notify_os {
            send_desktop_notification(agent_id, &clean_msg);
        }
        if let Some(bridge) = ext_bridge {
            let _ = bridge
                .notify(
                    "handoff_show",
                    serde_json::json!({
                        "id": id,
                        "tab_id": tab_id,
                        "agent_id": agent_id,
                        "message": clean_msg,
                    }),
                )
                .await;
        }

        // Guard ensures cleanup even if the caller's future is cancelled/dropped.
        struct CleanupGuard {
            hub: HandoffHub,
            id: String,
        }
        impl Drop for CleanupGuard {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.hub.inner.lock() {
                    guard.remove(&self.id);
                }
            }
        }
        let _cleanup = CleanupGuard {
            hub: self.clone(),
            id: id.clone(),
        };

        let outcome = match tokio::time::timeout(Duration::from_millis(clamped_timeout), rx).await {
            Ok(Ok(res)) => HandoffOutcome {
                id: id.clone(),
                status: if res.approved {
                    "resolved"
                } else {
                    "cancelled"
                },
                approved: res.approved,
                user_reply: res.reply,
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
            Ok(Err(_)) => HandoffOutcome {
                id: id.clone(),
                status: "cancelled",
                approved: false,
                user_reply: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
            Err(_) => HandoffOutcome {
                id: id.clone(),
                status: "timeout",
                approved: false,
                user_reply: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
            },
        };
        if let Some(bridge) = ext_bridge {
            let _ = bridge
                .notify(
                    "handoff_clear",
                    serde_json::json!({
                        "id": id,
                        "tab_id": tab_id,
                    }),
                )
                .await;
        }
        Ok(outcome)
    }
    /// Execute a `browser_act(action="ask_user")` call, optionally capturing a fresh snapshot after approval.
    pub async fn handle_browser_ask_user(
        &self,
        browser: &crate::browser::BrowserEngine,
        ext_bridge: &crate::ext_bridge::ExtensionBridge,
        args: &serde_json::Value,
        agent_id: Option<&str>,
    ) -> anyhow::Result<serde_json::Value> {
        let msg = args
            .get("message")
            .or_else(|| args.get("text"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let tab_id = args
            .get("tab_id")
            .and_then(|v| v.as_str())
            .map(String::from);
        let url = args.get("url").and_then(|v| v.as_str()).map(String::from);
        let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_u64());
        let agent = agent_id.unwrap_or("primary");
        let outcome = self
            .request_with_bridge(
                HandoffRequest {
                    agent_id: agent,
                    tab_id: tab_id.clone(),
                    url,
                    message: msg,
                    timeout_ms,
                    notify_os: true,
                },
                Some(ext_bridge),
            )
            .await?;
        let mut res = serde_json::to_value(&outcome)?;
        if outcome.approved && args.get("observe").is_some() {
            let mut snap_args = serde_json::json!({
                "profile": args.get("profile").cloned().unwrap_or(serde_json::json!("auto")),
                "mode": match args.get("observe").and_then(|v| v.as_str()) {
                    Some(m) => serde_json::json!(m),
                    None => serde_json::json!("semantic"),
                }
            });
            if let Some(tid) = tab_id {
                snap_args["tab_id"] = serde_json::json!(tid);
            }
            if let Some(aid) = agent_id {
                snap_args["_agent_id"] = serde_json::json!(aid);
            }
            if let Ok(snap) = browser.snapshot(&snap_args).await {
                res["snapshot"] = snap;
            }
        }
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handoff_resolves_with_reply_and_clears_queue() {
        let hub = HandoffHub::new();
        let hub_bg = hub.clone();

        let waiter = tokio::spawn(async move {
            hub_bg
                .request(
                    "gemini",
                    Some("tab-42".into()),
                    Some("https://github.com/login".into()),
                    "Enter the 6-digit 2FA code",
                    Some(5_000),
                    false,
                )
                .await
                .unwrap()
        });

        // Wait briefly for registration
        let mut pending = Vec::new();
        for _ in 0..40 {
            pending = hub.list_pending();
            if !pending.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].agent_id, "gemini");
        assert_eq!(pending[0].tab_id.as_deref(), Some("tab-42"));

        assert!(hub.resolve(&pending[0].id, true, Some("482910".into())));
        // Resolving twice returns false
        assert!(!hub.resolve(&pending[0].id, true, None));

        let outcome = waiter.await.unwrap();
        assert_eq!(outcome.status, "resolved");
        assert!(outcome.approved);
        assert_eq!(outcome.user_reply.as_deref(), Some("482910"));
        assert!(hub.list_pending().is_empty());
    }

    #[tokio::test]
    async fn handoff_times_out_cleanly_and_rejects_empty_message() {
        let hub = HandoffHub::new();
        let err = hub
            .request("default", None, None, "   ", Some(1_000), false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("non-empty 'message'"));

        let out = hub
            .request("default", None, None, "Please approve", Some(1_000), false)
            .await
            .unwrap();
        assert_eq!(out.status, "timeout");
        assert!(!out.approved);
        assert!(hub.list_pending().is_empty());
    }

    #[tokio::test]
    async fn confirm_gate_fails_closed_on_legacy_or_untrusted_and_auto_denies_after_3_failures() {
        let hub = HandoffHub::new();
        let hub_bg = hub.clone();

        let waiter = tokio::spawn(async move {
            hub_bg
                .request_confirm_gate(
                    "scoped-bot",
                    "shell_exec",
                    "[destructive_shell] rm -rf /tmp/demo",
                    Some(5_000),
                    false,
                )
                .await
                .unwrap()
        });

        let mut pending = Vec::new();
        for _ in 0..40 {
            pending = hub.list_pending();
            if !pending.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pending.len(), 1);
        assert!(pending[0].confirm_gate);
        assert!(hub.has_pending_confirm_gate());
        let id = pending[0].id.clone();
        let nonce = pending[0].confirm_nonce.clone().unwrap();
        assert_eq!(nonce.len(), 64);

        // Legacy/extension resolve() MUST fail closed on confirm_gate entries
        assert!(!hub.resolve(&id, true, None));
        assert!(hub.has_pending_confirm_gate());

        let gate = crate::confirm_gate::ConfirmGate::new();

        // Attempt 1: untrusted event -> Rejected
        let r1 = hub.resolve_with_attestation(
            &id,
            true,
            None,
            &crate::confirm_gate::ConfirmAttestation {
                confirm_nonce: Some(nonce.clone()),
                trusted_event: Some(false),
                input_origin: Some("mouse".into()),
            },
            &gate,
        );
        assert!(matches!(r1, ResolveResult::Rejected(_)));

        // Attempt 2: recent synthetic input -> Rejected
        gate.record_synthetic_input();
        let r2 = hub.resolve_with_attestation(
            &id,
            true,
            None,
            &crate::confirm_gate::ConfirmAttestation {
                confirm_nonce: Some(nonce.clone()),
                trusted_event: Some(true),
                input_origin: Some("mouse".into()),
            },
            &gate,
        );
        assert!(matches!(r2, ResolveResult::Rejected(_)));

        // Attempt 3: wrong nonce -> Rejected AND auto-denies the waiting call
        gate.clear_synthetic_input_for_test();
        let r3 = hub.resolve_with_attestation(
            &id,
            true,
            None,
            &crate::confirm_gate::ConfirmAttestation {
                confirm_nonce: Some("wrong-nonce".into()),
                trusted_event: Some(true),
                input_origin: Some("mouse".into()),
            },
            &gate,
        );
        assert!(matches!(r3, ResolveResult::Rejected(_)));

        let outcome = waiter.await.unwrap();
        assert!(!outcome.approved);
        assert_eq!(outcome.status, "denied");
        assert!(!hub.has_pending_confirm_gate());

        // Second prompt: valid physical attestation approves cleanly
        let hub_bg2 = hub.clone();
        let waiter2 = tokio::spawn(async move {
            hub_bg2
                .request_confirm_gate(
                    "scoped-bot",
                    "desktop_act",
                    "[destructive_desktop_key] ctrl+shift+delete",
                    Some(5_000),
                    false,
                )
                .await
                .unwrap()
        });
        let mut pending2 = Vec::new();
        for _ in 0..40 {
            pending2 = hub.list_pending();
            if !pending2.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let id2 = pending2[0].id.clone();
        let nonce2 = pending2[0].confirm_nonce.clone().unwrap();
        let ok = hub.resolve_with_attestation(
            &id2,
            true,
            None,
            &crate::confirm_gate::ConfirmAttestation {
                confirm_nonce: Some(nonce2),
                trusted_event: Some(true),
                input_origin: Some("keyboard".into()),
            },
            &gate,
        );
        assert_eq!(ok, ResolveResult::Resolved);
        let outcome2 = waiter2.await.unwrap();
        assert!(outcome2.approved);
        assert_eq!(outcome2.status, "approved");
    }
}
