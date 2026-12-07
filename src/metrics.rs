use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            total_requests: Arc::new(AtomicU64::new(0)),
            total_errors: Arc::new(AtomicU64::new(0)),
            guard_blocks: Arc::new(AtomicU64::new(0)),
            per_tool: Arc::new(Mutex::new(HashMap::new())),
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
    }
}
