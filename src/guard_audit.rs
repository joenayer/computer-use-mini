use serde_json::{json, Value};
use std::fs::{self, create_dir_all, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;
use std::time::Duration;

const AUDIT_CHANNEL_CAPACITY: usize = 4096;
const AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;

enum AuditMsg {
    Line(String),
    Flush(SyncSender<()>),
}

static AUDIT_TX: OnceLock<SyncSender<AuditMsg>> = OnceLock::new();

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

fn open_audit_writer(path: &Path) -> Option<(BufWriter<File>, u64)> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).ok()?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    Some((BufWriter::new(file), size))
}

fn audit_sender() -> &'static SyncSender<AuditMsg> {
    AUDIT_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_CHANNEL_CAPACITY);
        let path = audit_log_path();
        std::thread::Builder::new()
            .name("audit-writer".into())
            .spawn(move || {
                let mut writer_state = open_audit_writer(&path);
                while let Ok(msg) = rx.recv() {
                    match msg {
                        AuditMsg::Line(line) => {
                            if let Some((_, size)) = writer_state.as_ref() {
                                if *size > AUDIT_MAX_BYTES {
                                    if let Some((mut w, _)) = writer_state.take() {
                                        let _ = w.flush();
                                    }
                                    let rotated = path.with_extension("jsonl.1");
                                    let _ = fs::rename(&path, &rotated);
                                }
                            }
                            if writer_state.is_none() {
                                writer_state = open_audit_writer(&path);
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
    let _ = audit_sender().try_send(AuditMsg::Line(entry.to_string()));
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
