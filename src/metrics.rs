use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MAX_ACTIVITY_ENTRIES: usize = 50;
const MAX_SUMMARY_CHARS: usize = 120;

#[derive(Debug, Clone, Serialize)]
pub struct ActivityEntry {
    pub ts: String,
    pub agent_id: String,
    pub tool: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub summary: String,
}

const KNOWN_TOOLS: &[&str] = &[
    "about_this_machine",
    "system_info",
    "shell_exec",
    "pty_start",
    "pty_io",
    "pty_manage",
    "fs_read",
    "fs_write",
    "fs_edit",
    "fs_search",
    "fs_list",
    "browser_tabs",
    "browser_snapshot",
    "browser_act",
    "browser_eval",
    "browser_inspect",
    "desktop_observe",
    "desktop_act",
    "desktop_clipboard",
    "desktop_advanced",
    "batch",
];

#[derive(Default)]
struct ToolStat {
    calls: u64,
    errors: u64,
    total_us: u64,
}

#[derive(Clone)]
pub struct Metrics {
    started_at: Instant,
    total_requests: Arc<AtomicU64>,
    total_errors: Arc<AtomicU64>,
    guard_blocks: Arc<AtomicU64>,
    per_tool: Arc<Mutex<HashMap<String, ToolStat>>>,
    recent: Arc<Mutex<VecDeque<ActivityEntry>>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            total_requests: Arc::new(AtomicU64::new(0)),
            total_errors: Arc::new(AtomicU64::new(0)),
            guard_blocks: Arc::new(AtomicU64::new(0)),
            per_tool: Arc::new(Mutex::new(HashMap::new())),
            recent: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_ACTIVITY_ENTRIES))),
        }
    }

    pub fn record_call(&self, tool: &str, ok: bool, blocked: bool, elapsed_us: u64) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.total_errors.fetch_add(1, Ordering::Relaxed);
        }
        if blocked {
            self.guard_blocks.fetch_add(1, Ordering::Relaxed);
        }
        let bucket = if KNOWN_TOOLS.contains(&tool) {
            tool
        } else {
            "__unknown__"
        };
        let mut map = self.per_tool.lock().unwrap_or_else(|e| e.into_inner());
        let st = map.entry(bucket.to_string()).or_default();
        st.calls += 1;
        if !ok {
            st.errors += 1;
        }
        st.total_us += elapsed_us;
    }

    pub fn record_activity(
        &self,
        agent_id: Option<&str>,
        tool: &str,
        ok: bool,
        latency_ms: u64,
        summary: &str,
    ) {
        let clean: String = summary
            .chars()
            .map(|c| {
                if c == '\n' || c == '\r' || c == '\t' {
                    ' '
                } else {
                    c
                }
            })
            .take(MAX_SUMMARY_CHARS)
            .collect();
        let entry = ActivityEntry {
            ts: Utc::now().to_rfc3339(),
            agent_id: agent_id.unwrap_or("primary").to_string(),
            tool: tool.to_string(),
            ok,
            latency_ms,
            summary: clean.trim().to_string(),
        };
        let mut buf = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        buf.push_front(entry);
        while buf.len() > MAX_ACTIVITY_ENTRIES {
            buf.pop_back();
        }
    }

    pub fn recent_activity(&self) -> Vec<ActivityEntry> {
        self.recent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn snapshot(&self, active_ptys: usize, active_tabs: usize) -> Value {
        let map = self.per_tool.lock().unwrap_or_else(|e| e.into_inner());
        let mut tools = serde_json::Map::new();
        for (k, v) in map.iter() {
            let avg_ms = if v.calls > 0 {
                (v.total_us as f64 / v.calls as f64) / 1000.0
            } else {
                0.0
            };
            tools.insert(
                k.clone(),
                json!({
                    "calls": v.calls,
                    "errors": v.errors,
                    "avg_ms": format!("{:.2}", avg_ms)
                }),
            );
        }
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_secs": self.started_at.elapsed().as_secs(),
            "total_requests": self.total_requests.load(Ordering::Relaxed),
            "total_errors": self.total_errors.load(Ordering::Relaxed),
            "guard_blocks": self.guard_blocks.load(Ordering::Relaxed),
            "active_ptys": active_ptys,
            "active_cdp_sessions": active_tabs,
            "per_tool": Value::Object(tools.clone()),
            "tools": Value::Object(tools)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_unknown_tools_without_unbounded_growth() {
        let m = Metrics::new();
        m.record_call("shell_exec", true, false, 1000);
        for i in 0..50 {
            m.record_call(&format!("bogus_tool_{i}"), false, false, 100);
        }
        let snap = m.snapshot(0, 0);
        let tools = snap["tools"].as_object().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools["shell_exec"]["calls"], 1);
        assert_eq!(tools["__unknown__"]["calls"], 50);
        assert_eq!(snap["per_tool"]["shell_exec"]["calls"], 1);
    }

    #[test]
    fn activity_ring_buffer_caps_at_50_and_truncates_summary() {
        let m = Metrics::new();
        let long_summary = "a".repeat(250);
        for i in 0..75 {
            m.record_activity(
                if i % 2 == 0 { None } else { Some("agent-1") },
                "fs_read",
                i % 3 != 0,
                i as u64,
                &format!("call #{i} {long_summary}"),
            );
        }
        let recent = m.recent_activity();
        assert_eq!(recent.len(), 50);
        // Newest-first order: index 0 is call #74, last is call #25
        assert!(recent[0].summary.starts_with("call #74 "));
        assert!(recent[49].summary.starts_with("call #25 "));
        assert_eq!(recent[0].agent_id, "primary");
        assert_eq!(recent[1].agent_id, "agent-1");
        for entry in &recent {
            assert!(entry.summary.chars().count() <= MAX_SUMMARY_CHARS);
        }
    }
}
