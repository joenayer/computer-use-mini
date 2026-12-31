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

pub(crate) fn log_dir() -> PathBuf {
    let dir = std::env::var("MINI_MCP_LOG_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            #[cfg(test)]
            {
                std::env::temp_dir().join(format!("mini-mcpd-test-logs-{}", std::process::id()))
            }
            #[cfg(not(test))]
            {
                super::user_home_dir()
                    .join(".config")
                    .join("computer-use-mini")
                    .join("logs")
            }
        });
    let _ = create_dir_all(&dir);
    dir
}

pub fn audit_log_path() -> PathBuf {
    log_dir().join("audit.jsonl")
}

pub(crate) fn open_log_writer(path: &Path) -> std::io::Result<(BufWriter<File>, u64)> {
    open_audit_writer(path)
}

fn open_audit_writer(path: &Path) -> std::io::Result<(BufWriter<File>, u64)> {
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing to write audit log to symlink or non-regular file {}",
                            path.display()
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::fs_ops::UNIX_NOFOLLOW_FLAGS);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to write audit log to non-regular file {}",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok((BufWriter::new(file), meta.len()))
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

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn open_audit_writer_creates_0600_regular_and_rejects_symlink_dir_and_unix_fifo() {
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "mini_mcp_audit_writer_177_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        fs::create_dir_all(&dir.0).unwrap();

        let regular = dir.0.join("audit.jsonl");
        {
            let (mut w, size) = open_audit_writer(&regular).expect("create regular audit log");
            assert_eq!(size, 0);
            writeln!(w, "{{\"ok\":true}}").unwrap();
            w.flush().unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&regular).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "new audit log must be 0600");

            // Existing overly permissive regular file must be tightened to 0600 via handle
            fs::set_permissions(&regular, fs::Permissions::from_mode(0o644)).unwrap();
            let (_w, size) = open_audit_writer(&regular).expect("reopen regular audit log");
            assert!(size > 0);
            let mode_after = fs::metadata(&regular).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode_after, 0o600,
                "existing audit log must be tightened to 0600"
            );
        }

        let sub = dir.0.join("subdir");
        fs::create_dir_all(&sub).unwrap();
        assert!(
            open_audit_writer(&sub).is_err(),
            "directory must be rejected by open_audit_writer"
        );

        #[cfg(unix)]
        {
            let victim = dir.0.join("victim.txt");
            fs::write(&victim, b"untouched").unwrap();
            let link = dir.0.join("audit_link.jsonl");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(
                open_audit_writer(&link).is_err(),
                "symlink must be rejected by open_audit_writer"
            );
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");

            let fifo = dir.0.join("audit.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo should run on unix");
            assert!(status.success(), "mkfifo must succeed");
            let fifo_clone = fifo.clone();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let res = open_audit_writer(&fifo_clone).map(|_| ());
                let _ = tx.send(res);
            });
            let res = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("open_audit_writer must not block on a Unix FIFO");
            assert!(
                res.is_err(),
                "Unix FIFO must be rejected by open_audit_writer"
            );
        }
    }
}
