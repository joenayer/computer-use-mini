use serde_json::{json, Value};
use std::fs::{self, create_dir_all, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const AUDIT_CHANNEL_CAPACITY: usize = 4096;
const AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
const AUDIT_ERR_WARN_INTERVAL: Duration = Duration::from_secs(60);

enum AuditMsg {
    Line(String),
    Flush(SyncSender<()>),
}

static AUDIT_TX: OnceLock<SyncSender<AuditMsg>> = OnceLock::new();
static AUDIT_DROPPED_EVENTS: AtomicU64 = AtomicU64::new(0);

pub fn audit_log_path() -> PathBuf {
    let dir = std::env::var("MINI_MCP_LOG_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            super::user_home_dir()
                .join(".config")
                .join("computer-use-mini")
                .join("logs")
        });
    let _ = create_dir_all(&dir);
    dir.join("audit.jsonl")
}

fn open_audit_writer(path: &Path) -> std::io::Result<(BufWriter<File>, u64)> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((BufWriter::new(file), size))
}

fn warn_rate_limited(last_warn: &mut Option<Instant>, path: &Path, op: &str, err: &std::io::Error) {
    let now = Instant::now();
    if last_warn.is_none_or(|prev| now.duration_since(prev) >= AUDIT_ERR_WARN_INTERVAL) {
        *last_warn = Some(now);
        tracing::warn!(
            path = %path.display(),
            op,
            error = %err,
            "Audit log I/O error"
        );
    }
}

fn audit_sender() -> &'static SyncSender<AuditMsg> {
    AUDIT_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_CHANNEL_CAPACITY);
        let path = audit_log_path();
        std::thread::Builder::new()
            .name("audit-writer".into())
            .spawn(move || {
                let mut last_err_warn: Option<Instant> = None;
                let mut writer_state = match open_audit_writer(&path) {
                    Ok(w) => Some(w),
                    Err(e) => {
                        warn_rate_limited(&mut last_err_warn, &path, "open", &e);
                        None
                    }
                };
                while let Ok(msg) = rx.recv() {
                    match msg {
                        AuditMsg::Line(line) => {
                            if let Some((_, size)) = writer_state.as_ref() {
                                if *size > AUDIT_MAX_BYTES {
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
                                match open_audit_writer(&path) {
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
                        AuditMsg::Flush(ack) => {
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

tokio::task_local! {
    static AUDIT_AGENT_ID: String;
}

/// Run an async MCP tool dispatch with `agent_id` attributed to all `log_audit` calls on this task.
pub async fn with_audit_agent<F: std::future::Future>(agent_id: String, fut: F) -> F::Output {
    AUDIT_AGENT_ID.scope(agent_id, fut).await
}

/// Non-blocking audit logger — pushes JSONL line to a dedicated background writer thread.
pub fn log_audit(action: &str, details: Value) {
    let agent_id = AUDIT_AGENT_ID.try_with(|id| id.clone()).ok();
    let mut entry = json!({
        "ts": crate::time_util::now_rfc3339(),
        "action": action,
        "details": details,
    });
    if let Some(aid) = agent_id {
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("agent_id".to_string(), Value::String(aid));
        }
    }
    if audit_sender()
        .try_send(AuditMsg::Line(entry.to_string()))
        .is_err()
    {
        let dropped = AUDIT_DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped == 1 || dropped.is_power_of_two() {
            tracing::warn!(
                dropped_events = dropped,
                "Audit log channel full or closed; dropped audit event"
            );
        }
    }
}

/// Flush and sync all queued audit log entries to disk (for graceful shutdown).
pub fn flush_audit() {
    if let Some(tx) = AUDIT_TX.get() {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        if tx.send(AuditMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        }
    }
}
