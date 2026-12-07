use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
        let mut map = self.per_tool.lock().unwrap();
        let st = map.entry(tool.to_string()).or_default();
        st.calls += 1;
        if !ok {
            st.errors += 1;
        }
        st.total_us += elapsed_us;
    }

    pub fn snapshot(&self, active_ptys: usize, active_tabs: usize) -> Value {
        let map = self.per_tool.lock().unwrap();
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
