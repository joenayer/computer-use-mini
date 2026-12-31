//! Persistent, secret-redacted on-disk tracker for failed MCP tool calls
//! (`tool-failures.jsonl`), with 24h/7d aggregation for CLI and Admin UI diagnostics.

use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const MAX_FAILURE_TAIL_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const DEFAULT_FAILURE_LIMIT: usize = 50;
pub(crate) const MAX_FAILURE_LIMIT: usize = 200;

const FAILURE_CHANNEL_CAPACITY: usize = 4096;
const FAILURE_MAX_BYTES: u64 = 10 * 1024 * 1024;
const FAILURE_ERR_WARN_INTERVAL: Duration = Duration::from_secs(60);
const MAX_ERROR_CHARS: usize = 400;
const MAX_ARG_KEYS: usize = 24;
const MAX_TOP_PATTERNS: usize = 20;

enum FailureMsg {
    Line(String),
    Flush(SyncSender<()>),
}

static FAILURE_TX: OnceLock<SyncSender<FailureMsg>> = OnceLock::new();
static FAILURE_DROPPED: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureWindow {
    Hours24,
    Days7,
    All,
}

impl FailureWindow {
    pub(crate) fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("24h") | Some("1d") | Some("day") => Ok(Self::Hours24),
            Some("7d") | Some("week") | Some("168h") => Ok(Self::Days7),
            Some("all") => Ok(Self::All),
            Some(other) => Err(format!(
                "invalid window '{other}': expected '24h', '7d', or 'all'"
            )),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Hours24 => "24h",
            Self::Days7 => "7d",
            Self::All => "all",
        }
    }

    pub(crate) fn duration_secs(self) -> Option<u64> {
        match self {
            Self::Hours24 => Some(24 * 3600),
            Self::Days7 => Some(7 * 24 * 3600),
            Self::All => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FailuresCliArgs {
    pub window: FailureWindow,
    pub limit: usize,
    pub tool: Option<String>,
    pub json: bool,
    pub help: bool,
}

impl Default for FailuresCliArgs {
    fn default() -> Self {
        Self {
            window: FailureWindow::Hours24,
            limit: DEFAULT_FAILURE_LIMIT,
            tool: None,
            json: false,
            help: false,
        }
    }
}

pub(crate) fn parse_failures_cli_args(args: &[String]) -> anyhow::Result<FailuresCliArgs> {
    let mut out = FailuresCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                out.help = true;
                return Ok(out);
            }
            "--json" => out.json = true,
            "--window" => {
                let val = args.get(i + 1).ok_or_else(|| {
                    anyhow::anyhow!("--window requires a value (24h, 7d, or all)")
                })?;
                out.window = FailureWindow::parse(Some(val)).map_err(anyhow::Error::msg)?;
                i += 1;
            }
            "--limit" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--limit requires a positive integer"))?;
                let parsed: usize = val
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --limit '{val}': expected integer"))?;
                out.limit = parsed.clamp(1, MAX_FAILURE_LIMIT);
                i += 1;
            }
            "--tool" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("--tool requires a tool name"))?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    anyhow::bail!("--tool cannot be empty");
                }
                out.tool = Some(trimmed.to_string());
                i += 1;
            }
            other => {
                anyhow::bail!(
                    "unknown argument '{other}' for failures. Run 'mini-mcpd failures --help'."
                );
            }
        }
        i += 1;
    }
    Ok(out)
}

pub(crate) fn failure_log_path() -> PathBuf {
    crate::guard::log_dir().join("tool-failures.jsonl")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn redact_error_text(raw: &str) -> String {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    static SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static KV_RE: OnceLock<Regex> = OnceLock::new();
    static MCP_PATH_RE: OnceLock<Regex> = OnceLock::new();

    let url_re =
        URL_RE.get_or_init(|| Regex::new(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s\x22'<>()]+").unwrap());
    let secret_re = SECRET_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}|\bgithub_pat_[A-Za-z0-9_]{12,}|\bglpat-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}|\bAIza[0-9A-Za-z_-]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{16,}",
        )
        .unwrap()
    });
    let kv_re = KV_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b([A-Za-z0-9_-]*(?:token|api[_-]?key|secret|password|passwd|authorization|cookie))\s*([=:])\s*(?:"[^"]*"|'[^']*'|[^\s,;'\x22]+)"#,
        )
        .unwrap()
    });
    let mcp_path_re = MCP_PATH_RE.get_or_init(|| Regex::new(r"/mcp/[A-Za-z0-9._~-]{8,}").unwrap());

    let collapsed: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let s1 = url_re.replace_all(&collapsed, |caps: &regex::Captures<'_>| {
        crate::mcp_activity::strip_url_query(&caps[0]).into_owned()
    });
    let s2 = mcp_path_re.replace_all(&s1, "/mcp/[REDACTED]");
    let s3 = secret_re.replace_all(&s2, "[REDACTED]");
    let s4 = kv_re.replace_all(&s3, "$1$2[REDACTED]");

    let trimmed = s4.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.chars().count() <= MAX_ERROR_CHARS {
        trimmed
    } else {
        let mut out: String = trimmed.chars().take(MAX_ERROR_CHARS).collect();
        out.push_str("...");
        out
    }
}

pub(crate) fn classify_failure(tool: &str, blocked: bool, err: &str) -> &'static str {
    let lower = err.to_ascii_lowercase();
    if lower.contains("unknown tool") {
        return "unknown_tool";
    }
    if blocked {
        if lower.contains("confirm gate") || lower.contains("confirm_destructive") {
            return "confirm_denied";
        }
        return "policy_blocked";
    }
    if lower.contains("stale")
        || (tool.starts_with("browser_")
            && (lower.contains("ref ") || lower.contains("element ref") || lower.contains("node")))
    {
        return "stale_ref";
    }
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("deadline") {
        return "timeout";
    }
    if lower.contains("missing required")
        || lower.contains("invalid param")
        || lower.contains("invalid argument")
        || lower.contains("must be a ")
        || lower.contains("expected ")
        || lower.contains("unknown action")
    {
        return "invalid_params";
    }
    if lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("does not exist")
        || lower.contains("cannot find")
    {
        return "not_found";
    }
    if lower.contains("permission denied") || lower.contains("access is denied") {
        return "permission_denied";
    }
    "tool_error"
}

pub(crate) fn extract_arg_keys(args: &Value) -> Vec<String> {
    let Some(obj) = args.as_object() else {
        return Vec::new();
    };
    let mut keys: Vec<String> = obj
        .keys()
        .filter(|k| !k.starts_with("_agent"))
        .take(MAX_ARG_KEYS)
        .cloned()
        .collect();
    keys.sort();
    keys
}

fn normalize_error_pattern(err: &str) -> String {
    static PATH_RE: OnceLock<Regex> = OnceLock::new();
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    static NUM_RE: OnceLock<Regex> = OnceLock::new();

    let path_re = PATH_RE.get_or_init(|| Regex::new(r"(?:/[^\s\x22'`,;)]+)+").unwrap());
    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"\b[0-9a-fA-F]{8,}\b").unwrap());
    let num_re = NUM_RE.get_or_init(|| Regex::new(r"\b\d+\b").unwrap());

    let p1 = path_re.replace_all(err, "<path>");
    let p2 = hex_re.replace_all(&p1, "<id>");
    let p3 = num_re.replace_all(&p2, "<N>");
    let collapsed = p3.trim();
    if collapsed.chars().count() <= 140 {
        collapsed.to_string()
    } else {
        let mut s: String = collapsed.chars().take(140).collect();
        s.push_str("...");
        s
    }
}

fn failure_sender() -> &'static SyncSender<FailureMsg> {
    FAILURE_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<FailureMsg>(FAILURE_CHANNEL_CAPACITY);
        let path = failure_log_path();
        std::thread::Builder::new()
            .name("failure-log-writer".into())
            .spawn(move || {
                let mut last_err_warn: Option<Instant> = None;
                let mut writer_state = match crate::guard::open_log_writer(&path) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        warn_rate_limited(&mut last_err_warn, &path, "open", &e);
                        None
                    }
                };
                while let Ok(msg) = rx.recv() {
                    match msg {
                        FailureMsg::Line(line) => {
                            if let Some((_, size)) = writer_state.as_ref() {
                                if *size > FAILURE_MAX_BYTES {
                                    if let Some((mut w, _)) = writer_state.take() {
                                        let _ = w.flush();
                                    }
                                    let rotated = path.with_extension("jsonl.1");
                                    if let Err(e) = fs::rename(&path, &rotated) {
                                        warn_rate_limited(&mut last_err_warn, &path, "rename", &e);
                                    }
                                }
                            }
                            if writer_state.is_none() {
                                match crate::guard::open_log_writer(&path) {
                                    Ok(w) => writer_state = Some(w),
                                    Err(e) => {
                                        warn_rate_limited(&mut last_err_warn, &path, "open", &e);
                                    }
                                }
                            }
                            if let Some((ref mut w, ref mut size)) = writer_state {
                                if writeln!(w, "{line}").is_ok() {
                                    *size = size.saturating_add(line.len() as u64 + 1);
                                    let _ = w.flush();
                                } else {
                                    writer_state = None;
                                }
                            }
                        }
                        FailureMsg::Flush(ack) => {
                            if let Some((ref mut w, _)) = writer_state {
                                let _ = w.flush();
                                let _ = w.get_ref().sync_data();
                            }
                            let _ = ack.send(());
                        }
                    }
                }
                if let Some((mut w, _)) = writer_state {
                    let _ = w.flush();
                    let _ = w.get_ref().sync_data();
                }
            })
            .ok();
        tx
    })
}

fn warn_rate_limited(last_warn: &mut Option<Instant>, path: &Path, op: &str, err: &std::io::Error) {
    let now = Instant::now();
    if last_warn.is_none_or(|prev| now.duration_since(prev) >= FAILURE_ERR_WARN_INTERVAL) {
        *last_warn = Some(now);
        tracing::warn!(
            path = %path.display(),
            op,
            error = %err,
            "Tool failure log I/O error"
        );
    }
}

/// Record a failed or blocked MCP tool call to `tool-failures.jsonl` (non-blocking, redacted).
pub(crate) fn record_tool_failure(
    agent_id: Option<&str>,
    tool: &str,
    blocked: bool,
    duration_ms: u64,
    args: &Value,
    error_msg: &str,
) {
    let redacted = redact_error_text(error_msg);
    let category = classify_failure(tool, blocked, &redacted);
    let entry = json!({
        "ts": crate::time_util::now_rfc3339(),
        "ts_unix": now_unix_secs(),
        "tool": tool,
        "agent_id": agent_id.unwrap_or("primary"),
        "category": category,
        "blocked": blocked,
        "duration_ms": duration_ms,
        "error": redacted,
        "arg_keys": extract_arg_keys(args),
    });
    if failure_sender()
        .try_send(FailureMsg::Line(entry.to_string()))
        .is_err()
    {
        let dropped = FAILURE_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped == 1 || dropped.is_power_of_two() {
            tracing::warn!(
                dropped_events = dropped,
                "Failure log channel full or closed; dropped failure event"
            );
        }
    }
}

/// Flush and sync all queued tool-failure records to disk (graceful shutdown / tests).
pub(crate) fn flush_failure_log() {
    if let Some(tx) = FAILURE_TX.get() {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        if tx.send(FailureMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        }
    }
}

fn read_tail_lines(path: &Path, max_bytes: u64) -> Vec<String> {
    let Ok((mut file, meta)) = crate::fs_ops::open_regular_file_nonblocking(path) else {
        return Vec::new();
    };
    let len = meta.len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let mut limited = file.take(max_bytes);
    if limited.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if start > 0 {
        let _ = lines.next();
    }
    lines
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) fn summarize_failures(
    window: FailureWindow,
    limit: usize,
    tool_filter: Option<&str>,
) -> Value {
    let path = failure_log_path();
    summarize_failures_from_path(&path, window, limit, tool_filter, now_unix_secs())
}

pub(crate) fn summarize_failures_from_path(
    path: &Path,
    window: FailureWindow,
    limit: usize,
    tool_filter: Option<&str>,
    now_unix: u64,
) -> Value {
    let limit = limit.clamp(1, MAX_FAILURE_LIMIT);
    let cutoff = window.duration_secs().map(|d| now_unix.saturating_sub(d));
    let tool_filter_norm = tool_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let lines = read_tail_lines(path, MAX_FAILURE_TAIL_BYTES);
    let mut matched: Vec<Value> = Vec::new();
    for line in lines {
        let Ok(val) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(min_ts) = cutoff {
            let entry_ts = val.get("ts_unix").and_then(Value::as_u64).unwrap_or(0);
            if entry_ts < min_ts {
                continue;
            }
        }
        if let Some(ref tf) = tool_filter_norm {
            let tool = val
                .get("tool")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if tool != *tf {
                continue;
            }
        }
        matched.push(val);
    }

    struct ToolAgg {
        count: usize,
        sum_ms: u64,
        cats: HashMap<String, usize>,
    }
    struct PatternAgg {
        count: usize,
        sample: String,
        last_seen: String,
        arg_keys: Value,
    }

    let total_failures = matched.len();
    let mut tool_stats: HashMap<String, ToolAgg> = HashMap::new();
    let mut cat_counts: HashMap<String, usize> = HashMap::new();
    let mut pattern_stats: HashMap<(String, String, String), PatternAgg> = HashMap::new();

    for entry in &matched {
        let tool = entry
            .get("tool")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let category = entry
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("tool_error")
            .to_string();
        let dur = entry
            .get("duration_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let err = entry.get("error").and_then(Value::as_str).unwrap_or("");
        let ts = entry.get("ts").and_then(Value::as_str).unwrap_or("");
        let arg_keys = entry.get("arg_keys").cloned().unwrap_or_else(|| json!([]));

        let ts_entry = tool_stats.entry(tool.clone()).or_insert_with(|| ToolAgg {
            count: 0,
            sum_ms: 0,
            cats: HashMap::new(),
        });
        ts_entry.count += 1;
        ts_entry.sum_ms = ts_entry.sum_ms.saturating_add(dur);
        *ts_entry.cats.entry(category.clone()).or_insert(0) += 1;

        *cat_counts.entry(category.clone()).or_insert(0) += 1;

        let pat = normalize_error_pattern(err);
        let pkey = (tool, category, pat);
        let pe = pattern_stats.entry(pkey).or_insert_with(|| PatternAgg {
            count: 0,
            sample: err.to_string(),
            last_seen: ts.to_string(),
            arg_keys: arg_keys.clone(),
        });
        pe.count += 1;
        if ts >= pe.last_seen.as_str() {
            pe.sample = err.to_string();
            pe.last_seen = ts.to_string();
            pe.arg_keys = arg_keys;
        }
    }

    let mut by_tool: Vec<Value> = tool_stats
        .into_iter()
        .map(|(tool, agg)| {
            let top_category = agg
                .cats
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                .map(|(c, _)| c)
                .unwrap_or_else(|| "tool_error".to_string());
            let avg_duration_ms = if agg.count > 0 {
                agg.sum_ms / agg.count as u64
            } else {
                0
            };
            json!({
                "tool": tool,
                "count": agg.count,
                "top_category": top_category,
                "avg_duration_ms": avg_duration_ms,
            })
        })
        .collect();
    by_tool.sort_by(|a, b| {
        b["count"]
            .as_u64()
            .cmp(&a["count"].as_u64())
            .then_with(|| a["tool"].as_str().cmp(&b["tool"].as_str()))
    });

    let mut by_category: Vec<Value> = cat_counts
        .into_iter()
        .map(|(category, count)| json!({ "category": category, "count": count }))
        .collect();
    by_category.sort_by(|a, b| {
        b["count"]
            .as_u64()
            .cmp(&a["count"].as_u64())
            .then_with(|| a["category"].as_str().cmp(&b["category"].as_str()))
    });

    let mut top_patterns: Vec<Value> = pattern_stats
        .into_iter()
        .map(|((tool, category, pattern), agg)| {
            json!({
                "tool": tool,
                "category": category,
                "pattern": pattern,
                "count": agg.count,
                "sample_error": agg.sample,
                "last_seen": agg.last_seen,
                "arg_keys": agg.arg_keys,
            })
        })
        .collect();
    top_patterns.sort_by(|a, b| {
        b["count"]
            .as_u64()
            .cmp(&a["count"].as_u64())
            .then_with(|| b["last_seen"].as_str().cmp(&a["last_seen"].as_str()))
    });
    top_patterns.truncate(MAX_TOP_PATTERNS);

    let recent: Vec<Value> = matched.into_iter().rev().take(limit).collect();

    json!({
        "window": window.as_str(),
        "total_failures": total_failures,
        "by_tool": by_tool,
        "by_category": by_category,
        "top_patterns": top_patterns,
        "recent": recent,
        "path": path.display().to_string(),
    })
}

pub(crate) fn format_failure_report_text(report: &Value) -> String {
    let window = report["window"].as_str().unwrap_or("24h");
    let total = report["total_failures"].as_u64().unwrap_or(0);
    let path = report["path"].as_str().unwrap_or("");
    let mut out = format!("Tool Failure Summary (window: {window}, total: {total})\nLog: {path}\n");
    if total == 0 {
        out.push_str("\nNo failed tool calls recorded in this window.\n");
        return out;
    }
    if let Some(tools) = report["by_tool"].as_array() {
        out.push_str("\nTop Failing Tools:\n");
        for row in tools.iter().take(10) {
            out.push_str(&format!(
                "  {:20} {:>5}x  (top: {}, avg: {}ms)\n",
                row["tool"].as_str().unwrap_or("?"),
                row["count"].as_u64().unwrap_or(0),
                row["top_category"].as_str().unwrap_or("?"),
                row["avg_duration_ms"].as_u64().unwrap_or(0),
            ));
        }
    }
    if let Some(patterns) = report["top_patterns"].as_array() {
        out.push_str("\nTop Failure Patterns:\n");
        for row in patterns.iter().take(10) {
            out.push_str(&format!(
                "  [{:>4}x] {} ({}) :: {}\n",
                row["count"].as_u64().unwrap_or(0),
                row["tool"].as_str().unwrap_or("?"),
                row["category"].as_str().unwrap_or("?"),
                row["pattern"].as_str().unwrap_or(""),
            ));
        }
    }
    out
}

#[cfg(test)]
#[path = "failure_log_tests.rs"]
mod tests;
