use super::cdp::{ActiveProfile, TabSession};
use super::BrowserEngine;
#[cfg(test)]
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(super) const SPA_SETTLE_QUIET_MS: u64 = 120;
pub(super) const SPA_SETTLE_MAX_MS: u64 = 1_500;
pub(super) const SPA_SETTLE_POLL_MS: u64 = 40;
const SPA_SETTLE_HARD_CAP_MS: u64 = 20_000;
const SPA_SETTLE_PROBE_JS: &str = "(() => { if (typeof MutationObserver !== 'undefined' && !window.__mcpMutObs && document.documentElement) { window.__mcpMutSeq = (window.__mcpMutSeq || 0); window.__mcpMutObs = new MutationObserver(() => { window.__mcpMutSeq = ((window.__mcpMutSeq || 0) + 1) >>> 0; }); window.__mcpMutObs.observe(document.documentElement, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ['class', 'hidden', 'disabled', 'aria-busy', 'style'] }); } const fp = typeof window.__mcpMutSeq === 'number' ? (((window.__mcpMutSeq * 131) + document.getElementsByTagName('*').length) >>> 0) : (document.getElementsByTagName('*').length >>> 0); return { ready: document.readyState === 'complete', fp }; })()";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SettleConfig {
    pub quiet_window_ms: u64,
    pub max_wait_ms: u64,
    pub poll_interval_ms: u64,
}

impl Default for SettleConfig {
    fn default() -> Self {
        Self {
            quiet_window_ms: SPA_SETTLE_QUIET_MS,
            max_wait_ms: SPA_SETTLE_MAX_MS,
            poll_interval_ms: SPA_SETTLE_POLL_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SettleSignal {
    pub dom_fingerprint: u64,
    pub pending_network: u64,
    pub navigating: bool,
    pub dialog_open: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SettleReason {
    QuietWindow,
    DialogOpened,
    TimedOut,
    ProbeError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SettleOutcome {
    pub settled: bool,
    pub reason: SettleReason,
    pub elapsed_ms: u64,
    pub polls: usize,
}

struct SettleTracker {
    quiet_window: Duration,
    poll_interval: Duration,
    start: tokio::time::Instant,
    deadline: tokio::time::Instant,
    last_fingerprint: Option<u64>,
    quiet_since: Option<tokio::time::Instant>,
    polls: usize,
}

impl SettleTracker {
    fn new(config: SettleConfig, now: tokio::time::Instant) -> Self {
        let max_wait = Duration::from_millis(config.max_wait_ms.min(SPA_SETTLE_HARD_CAP_MS));
        let quiet_window = Duration::from_millis(config.quiet_window_ms).min(max_wait);
        let poll_interval = Duration::from_millis(config.poll_interval_ms.max(5));
        Self {
            quiet_window,
            poll_interval,
            start: now,
            deadline: now + max_wait,
            last_fingerprint: None,
            quiet_since: None,
            polls: 0,
        }
    }

    fn record(&mut self, sig: &SettleSignal, now: tokio::time::Instant) -> Option<SettleReason> {
        self.polls += 1;
        if sig.dialog_open {
            return Some(SettleReason::DialogOpened);
        }
        let idle = !sig.navigating && sig.pending_network == 0;
        if idle {
            if self.last_fingerprint == Some(sig.dom_fingerprint) {
                let qs = *self.quiet_since.get_or_insert(now);
                if now.saturating_duration_since(qs) >= self.quiet_window {
                    return Some(SettleReason::QuietWindow);
                }
            } else {
                self.last_fingerprint = Some(sig.dom_fingerprint);
                self.quiet_since = Some(now);
                if self.quiet_window.is_zero() {
                    return Some(SettleReason::QuietWindow);
                }
            }
        } else {
            self.last_fingerprint = Some(sig.dom_fingerprint);
            self.quiet_since = None;
        }
        if now >= self.deadline {
            return Some(SettleReason::TimedOut);
        }
        None
    }

    fn next_sleep(&self, now: tokio::time::Instant) -> Option<Duration> {
        if now >= self.deadline {
            return None;
        }
        let remaining_deadline = self.deadline.saturating_duration_since(now);
        let mut sleep = self.poll_interval.min(remaining_deadline);
        if let Some(qs) = self.quiet_since {
            let elapsed_quiet = now.saturating_duration_since(qs);
            if elapsed_quiet < self.quiet_window {
                let remaining_quiet = self.quiet_window.saturating_sub(elapsed_quiet);
                sleep = sleep.min(remaining_quiet.max(Duration::from_millis(1)));
            }
        }
        Some(sleep)
    }

    fn finish(&self, reason: SettleReason, now: tokio::time::Instant) -> SettleOutcome {
        SettleOutcome {
            settled: matches!(
                reason,
                SettleReason::QuietWindow | SettleReason::DialogOpened
            ),
            reason,
            elapsed_ms: now.saturating_duration_since(self.start).as_millis() as u64,
            polls: self.polls,
        }
    }
}

pub(super) fn count_pending_network_requests(network_events: &Mutex<VecDeque<Value>>) -> u64 {
    let guard = network_events.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .filter(|ev| {
            ev.get("event").and_then(|v| v.as_str()) == Some("request")
                && !matches!(
                    ev.get("type").and_then(|v| v.as_str()),
                    Some("EventSource" | "WebSocket")
                )
        })
        .count() as u64
}

#[cfg(test)]
async fn wait_for_spa_settle<F, Fut>(config: SettleConfig, mut probe: F) -> SettleOutcome
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<SettleSignal>>,
{
    let mut tracker = SettleTracker::new(config, tokio::time::Instant::now());
    loop {
        let sig = match probe().await {
            Ok(s) => s,
            Err(_) => {
                return tracker.finish(SettleReason::ProbeError, tokio::time::Instant::now());
            }
        };
        let now = tokio::time::Instant::now();
        if let Some(reason) = tracker.record(&sig, now) {
            return tracker.finish(reason, now);
        }
        let Some(sleep_dur) = tracker.next_sleep(now) else {
            return tracker.finish(SettleReason::TimedOut, now);
        };
        tokio::time::sleep(sleep_dur).await;
    }
}

impl BrowserEngine {
    pub(super) async fn settle_cdp_session(
        &self,
        profile: &ActiveProfile,
        tab_id: &str,
        sess: &mut Arc<TabSession>,
        config: SettleConfig,
    ) -> SettleOutcome {
        let mut tracker = SettleTracker::new(config, tokio::time::Instant::now());
        loop {
            if sess
                .pending_dialog
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
            {
                let sig = SettleSignal {
                    dom_fingerprint: 0,
                    pending_network: 0,
                    navigating: false,
                    dialog_open: true,
                };
                let now = tokio::time::Instant::now();
                let reason = tracker
                    .record(&sig, now)
                    .unwrap_or(SettleReason::DialogOpened);
                return tracker.finish(reason, now);
            }

            let eval_res = self
                .call_tab_cdp_dialog_aware(
                    profile,
                    tab_id,
                    sess,
                    "Runtime.evaluate",
                    json!({"expression": SPA_SETTLE_PROBE_JS, "returnByValue": true}),
                )
                .await;

            let now = tokio::time::Instant::now();
            let sig = match eval_res {
                Ok(v) => {
                    if super::act_cdp_classify::is_dialog_opened(&v) {
                        SettleSignal {
                            dom_fingerprint: 0,
                            pending_network: 0,
                            navigating: false,
                            dialog_open: true,
                        }
                    } else {
                        let val = v.pointer("/result/value");
                        let ready = val
                            .and_then(|x| x.get("ready"))
                            .and_then(|x| x.as_bool())
                            .unwrap_or(false);
                        let fp = val
                            .and_then(|x| x.get("fp"))
                            .and_then(|x| x.as_u64())
                            .unwrap_or(0);
                        SettleSignal {
                            dom_fingerprint: fp,
                            pending_network: count_pending_network_requests(&sess.network_events),
                            navigating: !ready,
                            dialog_open: false,
                        }
                    }
                }
                Err(_) => return tracker.finish(SettleReason::ProbeError, now),
            };

            if let Some(reason) = tracker.record(&sig, now) {
                return tracker.finish(reason, now);
            }
            let Some(sleep_dur) = tracker.next_sleep(now) else {
                return tracker.finish(SettleReason::TimedOut, now);
            };
            tokio::time::sleep(sleep_dur).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn spa_settle_short_circuits_after_quiet_window() {
        let cfg = SettleConfig {
            quiet_window_ms: 40,
            max_wait_ms: 600,
            poll_interval_ms: 10,
        };
        let outcome = wait_for_spa_settle(cfg, || async {
            Ok(SettleSignal {
                dom_fingerprint: 1024,
                pending_network: 0,
                navigating: false,
                dialog_open: false,
            })
        })
        .await;
        assert!(outcome.settled);
        assert_eq!(outcome.reason, SettleReason::QuietWindow);
        assert!(
            outcome.elapsed_ms < 250,
            "expected fast-path short-circuit, got {}ms",
            outcome.elapsed_ms
        );
        assert!(outcome.polls >= 2);
    }

    #[tokio::test]
    async fn spa_settle_resets_quiet_window_on_dom_mutation_and_pending_network() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let cfg = SettleConfig {
            quiet_window_ms: 30,
            max_wait_ms: 600,
            poll_interval_ms: 10,
        };
        let outcome = wait_for_spa_settle(cfg, || {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                let sig = match n {
                    0 => SettleSignal {
                        dom_fingerprint: 100,
                        pending_network: 1,
                        navigating: false,
                        dialog_open: false,
                    },
                    1 => SettleSignal {
                        dom_fingerprint: 200,
                        pending_network: 0,
                        navigating: false,
                        dialog_open: false,
                    },
                    _ => SettleSignal {
                        dom_fingerprint: 300,
                        pending_network: 0,
                        navigating: false,
                        dialog_open: false,
                    },
                };
                Ok(sig)
            }
        })
        .await;
        assert!(outcome.settled);
        assert_eq!(outcome.reason, SettleReason::QuietWindow);
        assert!(outcome.polls >= 4);
    }

    #[tokio::test]
    async fn spa_settle_stops_immediately_on_dialog_and_bounds_continuous_mutations() {
        use std::sync::atomic::{AtomicU64, Ordering};

        // 1. Dialog open short-circuits on the first poll
        let cfg = SettleConfig {
            quiet_window_ms: 180,
            max_wait_ms: 1500,
            poll_interval_ms: 40,
        };
        let dlg_outcome = wait_for_spa_settle(cfg, || async {
            Ok(SettleSignal {
                dom_fingerprint: 1,
                pending_network: 2,
                navigating: true,
                dialog_open: true,
            })
        })
        .await;
        assert!(dlg_outcome.settled);
        assert_eq!(dlg_outcome.reason, SettleReason::DialogOpened);
        assert_eq!(dlg_outcome.polls, 1);

        // 2. Continuously mutating DOM respects max_wait_ms upper bound
        let fp = AtomicU64::new(1);
        let bounded = wait_for_spa_settle(
            SettleConfig {
                quiet_window_ms: 40,
                max_wait_ms: 50,
                poll_interval_ms: 10,
            },
            || {
                let next_fp = fp.fetch_add(1, Ordering::SeqCst);
                async move {
                    Ok(SettleSignal {
                        dom_fingerprint: next_fp,
                        pending_network: 0,
                        navigating: false,
                        dialog_open: false,
                    })
                }
            },
        )
        .await;
        assert!(!bounded.settled);
        assert_eq!(bounded.reason, SettleReason::TimedOut);
        assert!(bounded.polls >= 2);
    }

    #[test]
    fn count_pending_network_requests_ignores_completed_failed_and_streams() {
        let ring = Mutex::new(VecDeque::from(vec![
            json!({"event": "request", "request_id": "1", "type": "XHR"}),
            json!({"event": "completed", "request_id": "2", "type": "Fetch"}),
            json!({"event": "failed", "request_id": "3", "type": "XHR"}),
            json!({"event": "request", "request_id": "4", "type": "EventSource"}),
            json!({"event": "request", "request_id": "5", "type": "WebSocket"}),
            json!({"event": "request", "request_id": "6", "type": "Fetch"}),
        ]));
        assert_eq!(count_pending_network_requests(&ring), 2);
    }

    #[tokio::test]
    async fn spa_settle_default_config_uses_fast_quiet_window() {
        let cfg = SettleConfig::default();
        assert_eq!(cfg.quiet_window_ms, 120);
        assert_eq!(cfg.poll_interval_ms, 40);
        assert!(SPA_SETTLE_PROBE_JS.contains("MutationObserver"));
        assert!(!SPA_SETTLE_PROBE_JS.contains("textContent"));
        assert_eq!(cfg.max_wait_ms, 1_500);
        let outcome = wait_for_spa_settle(cfg, || async {
            Ok(SettleSignal {
                dom_fingerprint: 42,
                pending_network: 0,
                navigating: false,
                dialog_open: false,
            })
        })
        .await;
        assert!(outcome.settled);
        assert_eq!(outcome.reason, SettleReason::QuietWindow);
        assert!(
            outcome.elapsed_ms >= 115 && outcome.elapsed_ms < 350,
            "expected ~120ms fast quiet-window settle, got {}ms",
            outcome.elapsed_ms
        );
        assert!(outcome.polls >= 2);
    }
}
