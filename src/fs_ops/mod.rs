mod edit;
mod path_hints;
mod read;
mod search;
mod validate;

pub(crate) use path_hints::missing_dir_hint;

pub use edit::fs_edit;
#[cfg(unix)]
pub(crate) use edit::UNIX_NOFOLLOW_FLAGS;
pub use read::fs_read;
pub(crate) use read::open_regular_file_nonblocking;
pub use search::{fs_list, fs_search};

use crate::browser::BrowserEngine;
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_ROLLBACK_ENTRIES: usize = 100;
const MAX_ROLLBACK_BYTES: usize = 64 * 1024 * 1024;

struct RollbackSnapshot {
    items: Vec<(PathBuf, String)>,
    bytes: usize,
    created_at: String,
}

#[derive(Default)]
struct RollbackInner {
    snapshots: HashMap<String, RollbackSnapshot>,
    order: VecDeque<String>,
    total_bytes: usize,
}

#[derive(Clone, Default)]
pub struct RollbackStore {
    inner: Arc<Mutex<RollbackInner>>,
}

impl RollbackStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn save(&self, items: Vec<(PathBuf, String)>) -> String {
        self.save_with_limits(items, MAX_ROLLBACK_ENTRIES, MAX_ROLLBACK_BYTES)
    }

    fn save_with_limits(
        &self,
        items: Vec<(PathBuf, String)>,
        max_entries: usize,
        max_bytes: usize,
    ) -> String {
        let id = format!("rb-{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let item_bytes: usize = items.iter().map(|(_, s)| s.len()).sum();
        let snap = RollbackSnapshot {
            items,
            bytes: item_bytes,
            created_at: crate::time_util::now_rfc3339(),
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.snapshots.insert(id.clone(), snap);
        inner.order.push_back(id.clone());
        inner.total_bytes = inner.total_bytes.saturating_add(item_bytes);

        while inner.snapshots.len() > max_entries || inner.total_bytes > max_bytes {
            let Some(oldest_id) = inner.order.pop_front() else {
                break;
            };
            if let Some(old) = inner.snapshots.remove(&oldest_id) {
                inner.total_bytes = inner.total_bytes.saturating_sub(old.bytes);
            }
        }
        id
    }

    pub fn list(&self) -> Vec<Value> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .order
            .iter()
            .rev()
            .filter_map(|id| {
                let snap = inner.snapshots.get(id)?;
                let paths: Vec<String> = snap
                    .items
                    .iter()
                    .map(|(p, _)| p.to_string_lossy().to_string())
                    .collect();
                let primary_path = paths.first().cloned().unwrap_or_default();
                Some(json!({
                    "id": id,
                    "path": primary_path,
                    "paths": paths,
                    "created_at": snap.created_at,
                    "bytes": snap.bytes,
                }))
            })
            .collect()
    }

    pub fn restore_if_exists(
        &self,
        id: &str,
        confirm_destructive: bool,
    ) -> Result<Option<Vec<String>>> {
        let items = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match inner.snapshots.get(id) {
                Some(snap) => snap.items.clone(),
                None => return Ok(None),
            }
        };
        for (path, _) in &items {
            if let Some(reason) =
                guard::check_path_guard(&path.to_string_lossy(), confirm_destructive)
            {
                return Err(anyhow!(reason));
            }
        }
        let mut restored = Vec::new();
        for (path, content) in items {
            atomic_write(&path, content.as_bytes())?;
            restored.push(path.to_string_lossy().to_string());
        }
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old) = inner.snapshots.remove(id) {
                inner.total_bytes = inner.total_bytes.saturating_sub(old.bytes);
            }
            inner.order.retain(|k| k != id);
        }
        Ok(Some(restored))
    }

    pub fn restore(&self, id: &str, confirm_destructive: bool) -> Result<Vec<String>> {
        self.restore_if_exists(id, confirm_destructive)?
            .ok_or_else(|| {
                let count = self
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshots
                    .len();
                let noun = if count == 1 { "rollback" } else { "rollbacks" };
                anyhow!(
                    "unknown rollback_id '{id}' ({count} recent {noun} available; rollbacks clear on daemon restart)"
                )
            })
    }
}

pub fn expand_path(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        guard::user_home_dir().join(rest)
    } else if p == "~" {
        guard::user_home_dir()
    } else {
        PathBuf::from(p)
    }
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let existing_perms = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(anyhow!(
                    "refusing to overwrite symlink or non-regular file {}",
                    path.display()
                ));
            }
            Some(meta.permissions())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("mcp"),
        &uuid::Uuid::new_v4().to_string()[..8]
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(edit::UNIX_NOFOLLOW_FLAGS);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        if let Some(perms) = existing_perms {
            let _ = f.set_permissions(perms);
        }
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    Ok(())
}

/// Append bytes to a regular file fail-closed without following symlinks or blocking on Unix FIFOs.
fn append_file_safe(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(anyhow!(
                        "refusing to append to symlink or non-regular file {}",
                        path.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(edit::UNIX_NOFOLLOW_FLAGS);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| anyhow!("failed to open {} for append: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| anyhow!("failed to stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!(
            "refusing to append to non-regular file {}",
            path.display()
        ));
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn is_cross_device_error(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        e.raw_os_error() == Some(18) // EXDEV
    }
    #[cfg(windows)]
    {
        e.raw_os_error() == Some(17) // ERROR_NOT_SAME_DEVICE
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        false
    }
}

/// Fail-closed cross-device move fallback: opens source non-blocking (`O_NOFOLLOW | O_NONBLOCK`),
/// streams into a `create_new` sibling temp file with handle-based permissions, atomically renames
/// into place, and removes source.
fn move_cross_device_safe(path: &Path, dest: &Path) -> Result<()> {
    let src_meta = path
        .symlink_metadata()
        .map_err(|err| anyhow!("failed to stat move source {}: {err}", path.display()))?;
    if src_meta.file_type().is_symlink() || !src_meta.is_file() {
        return Err(anyhow!(
            "cross-device move only supports regular files: {}",
            path.display()
        ));
    }
    let check_dest = || -> Result<()> {
        match dest.symlink_metadata() {
            Ok(dest_meta) => {
                if dest_meta.file_type().is_symlink() || !dest_meta.is_file() {
                    return Err(anyhow!(
                        "refusing to overwrite symlink or non-regular destination {}",
                        dest.display()
                    ));
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    };
    check_dest()?;

    let (mut src_file, src_open_meta) = open_regular_file_nonblocking(path).map_err(|e| {
        anyhow!(
            "cross-device move only supports regular files: {} ({e})",
            path.display()
        )
    })?;

    let tmp_name = format!(
        ".{}.mvtmp.{}",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("mcp"),
        &uuid::Uuid::new_v4().to_string()[..8]
    );
    let tmp_path = dest.with_file_name(tmp_name);
    let copy_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(edit::UNIX_NOFOLLOW_FLAGS);
        }
        let mut tmp_file = opts.open(&tmp_path)?;
        std::io::copy(&mut src_file, &mut tmp_file)?;
        let _ = tmp_file.set_permissions(src_open_meta.permissions());
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(src_file);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    if let Err(e) = check_dest() {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    fs::remove_file(path)?;
    Ok(())
}

pub async fn fs_write(args: &Value, browser: &BrowserEngine) -> Result<Value> {
    let action = validate::opt_str(args, "action", "fs_write")?
        .map(str::trim)
        .unwrap_or("write")
        .to_string();
    if !matches!(
        action.as_str(),
        "write" | "append" | "mkdir" | "move" | "rename" | "delete" | "remove" | "write_pdf"
    ) {
        return Err(anyhow!(
            "unknown fs_write action '{action}' (expected write, append, mkdir, move, delete, or write_pdf)"
        ));
    }
    let confirm = validate::opt_bool(args, "confirm_destructive", false, "fs_write")?;
    let path_str = validate::req_nonempty_str(args, "path", "fs_write")?.to_string();
    let content_opt = validate::opt_str(args, "content", "fs_write")?.map(str::to_string);
    let dest_opt = validate::opt_nonempty_str(args, "destination", "fs_write")?.map(str::to_string);
    let path = expand_path(&path_str);

    if action == "write_pdf" {
        if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
            return Ok(json!({"blocked": true, "reason": reason}));
        }
        let content = content_opt.ok_or_else(|| anyhow!("missing 'content' for write_pdf"))?;
        let bytes = browser.print_html_to_pdf(&content).await?;
        let path_out = path.clone();
        let len = bytes.len();
        tokio::task::spawn_blocking(move || atomic_write(&path_out, &bytes)).await??;
        return Ok(json!({
            "written_pdf": true,
            "path": path.to_string_lossy(),
            "bytes": len
        }));
    }

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if matches!(action.as_str(), "delete" | "remove") {
            if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
            let meta = path
                .symlink_metadata()
                .map_err(|_| anyhow!("path does not exist: {}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                fs::remove_file(&path)?;
            } else {
                fs::remove_dir_all(&path)?;
            }
            guard::log_audit("fs_delete", json!({"path": path.to_string_lossy()}));
            return Ok(json!({"deleted": true, "path": path.to_string_lossy()}));
        }

        match action.as_str() {
            "mkdir" => {
                if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                fs::create_dir_all(&path)?;
                Ok(json!({"created_dir": path.to_string_lossy()}))
            }
            "move" | "rename" => {
                let dest_str = dest_opt.ok_or_else(|| anyhow!("missing 'destination' for move"))?;
                let dest = expand_path(&dest_str);
                if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                if let Some(reason) = guard::check_path_guard(&dest.to_string_lossy(), confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Err(e) = fs::rename(&path, &dest) {
                    if is_cross_device_error(&e) {
                        move_cross_device_safe(&path, &dest)?;
                    } else {
                        return Err(e.into());
                    }
                }
                Ok(json!({
                    "moved": true,
                    "source": path.to_string_lossy(),
                    "destination": dest.to_string_lossy()
                }))
            }
            "append" => {
                if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                let content = content_opt.ok_or_else(|| anyhow!("missing 'content'"))?;
                append_file_safe(&path, content.as_bytes())?;
                Ok(json!({
                    "appended": true,
                    "path": path.to_string_lossy(),
                    "bytes": content.len()
                }))
            }
            "write" => {
                if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
                let content = content_opt.ok_or_else(|| anyhow!("missing 'content'"))?;
                atomic_write(&path, content.as_bytes())?;
                Ok(json!({
                    "written": true,
                    "path": path.to_string_lossy(),
                    "bytes": content.len(),
                    "lines": content.lines().count()
                }))
            }
            other => Err(anyhow!(
                "unknown fs_write action '{other}' (expected write, append, mkdir, move, delete, or write_pdf)"
            )),
        }
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_store_fifo_and_byte_cap() {
        let store = RollbackStore::new();
        let mut ids = Vec::new();
        for i in 0..105 {
            let id = store.save(vec![(PathBuf::from(format!("/tmp/f{i}")), "x".to_string())]);
            ids.push(id);
        }
        {
            let inner = store.inner.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(inner.snapshots.len(), 100);
            assert!(!inner.snapshots.contains_key(&ids[0]));
            assert!(!inner.snapshots.contains_key(&ids[4]));
            assert!(inner.snapshots.contains_key(&ids[5]));
            assert!(inner.snapshots.contains_key(&ids[104]));
        }

        // Test byte cap eviction in FIFO order
        let byte_store = RollbackStore::new();
        let id1 =
            byte_store.save_with_limits(vec![(PathBuf::from("/tmp/b1"), "a".repeat(60))], 100, 100);
        let id2 =
            byte_store.save_with_limits(vec![(PathBuf::from("/tmp/b2"), "b".repeat(60))], 100, 100);
        let inner = byte_store.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!inner.snapshots.contains_key(&id1));
        assert!(inner.snapshots.contains_key(&id2));
        assert_eq!(inner.total_bytes, 60);
    }

    #[test]
    fn unknown_rollback_id_reports_cached_count_and_restart_hint() {
        let store = RollbackStore::new();
        let err0 = store.restore("rb-missing", false).unwrap_err().to_string();
        assert_eq!(
            err0,
            "unknown rollback_id 'rb-missing' (0 recent rollbacks available; rollbacks clear on daemon restart)"
        );

        let _id1 = store.save(vec![(PathBuf::from("/tmp/rb-a"), "a".to_string())]);
        let err1 = store.restore("rb-missing", false).unwrap_err().to_string();
        assert_eq!(
            err1,
            "unknown rollback_id 'rb-missing' (1 recent rollback available; rollbacks clear on daemon restart)"
        );

        let _id2 = store.save(vec![(PathBuf::from("/tmp/rb-b"), "b".to_string())]);
        let err2 = store.restore("rb-missing", false).unwrap_err().to_string();
        assert_eq!(
            err2,
            "unknown rollback_id 'rb-missing' (2 recent rollbacks available; rollbacks clear on daemon restart)"
        );
    }

    #[tokio::test]
    async fn fs_write_rejects_unknown_action() {
        let tmp =
            std::env::temp_dir().join(format!("mini_mcpd_bad_act_{}.txt", uuid::Uuid::new_v4()));
        let browser = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());
        let err = fs_write(
            &json!({
                "action": "typo",
                "path": tmp.to_string_lossy(),
                "content": "should not write"
            }),
            &browser,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("unknown fs_write action 'typo'"));
        assert!(!tmp.exists());
    }

    #[tokio::test]
    async fn fs_write_rejects_invalid_parameter_types_and_blank_path() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_wr_val_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.txt");
        let browser = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());

        for (case, args, expect) in [
            (
                "non-string action",
                json!({"action": 123, "path": target.to_string_lossy(), "content": "x"}),
                "'action' must be a string",
            ),
            (
                "non-bool confirm_destructive",
                json!({"action": "write", "path": target.to_string_lossy(), "content": "x", "confirm_destructive": "true"}),
                "'confirm_destructive' must be a boolean",
            ),
            (
                "blank path",
                json!({"action": "write", "path": "   ", "content": "x"}),
                "'path' must be a non-empty string",
            ),
            (
                "non-string content",
                json!({"action": "write", "path": target.to_string_lossy(), "content": 42}),
                "'content' must be a string",
            ),
            (
                "non-string destination",
                json!({"action": "move", "path": target.to_string_lossy(), "destination": 99}),
                "'destination' must be a string",
            ),
            (
                "blank destination",
                json!({"action": "move", "path": target.to_string_lossy(), "destination": "  "}),
                "'destination' must be a non-empty string",
            ),
        ] {
            let err = fs_write(&args, &browser)
                .await
                .expect_err(&format!("expected error for {case}"))
                .to_string();
            assert!(err.contains(expect), "{case}: got {err}");
        }
        assert!(!target.exists(), "invalid fs_write must not create file");

        // Trimmed action and explicit null optional fields must succeed
        let ok = fs_write(
            &json!({
                "action": " write ",
                "path": target.to_string_lossy(),
                "content": "hello",
                "confirm_destructive": null,
                "destination": null
            }),
            &browser,
        )
        .await
        .unwrap();
        assert_eq!(ok["written"], json!(true));
        assert_eq!(fs::read_to_string(&target).unwrap(), "hello");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fs_write_append_rejects_unix_fifo_and_symlink_without_blocking() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_app_sec_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let browser = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());

        // 1. FIFO without reader must fail fast without hanging
        let fifo = dir.join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on Unix");
        assert!(status.success(), "mkfifo failed");
        let no_reader = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fs_write(
                &json!({
                    "action": "append",
                    "path": fifo.to_string_lossy(),
                    "content": "boom"
                }),
                &browser,
            ),
        )
        .await
        .expect("fs_write(append) must not hang on a Unix FIFO");
        assert!(
            no_reader.is_err(),
            "fs_write(append) must reject FIFO without reader"
        );

        // 2. FIFO with an open non-blocking reader must still be rejected as non-regular
        use std::os::unix::fs::OpenOptionsExt;
        let _reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(edit::UNIX_NOFOLLOW_FLAGS)
            .open(&fifo)
            .unwrap();
        let with_reader_err = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fs_write(
                &json!({
                    "action": "append",
                    "path": fifo.to_string_lossy(),
                    "content": "boom"
                }),
                &browser,
            ),
        )
        .await
        .expect("fs_write(append) must not hang on a FIFO with reader")
        .expect_err("fs_write(append) must reject FIFO even with reader")
        .to_string();
        assert!(
            with_reader_err.contains("non-regular file"),
            "expected non-regular file rejection, got: {with_reader_err}"
        );

        // 3. Symlink must be rejected via O_NOFOLLOW without modifying target
        let target = dir.join("real.txt");
        fs::write(&target, "orig").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_err = fs_write(
            &json!({
                "action": "append",
                "path": link.to_string_lossy(),
                "content": "injected"
            }),
            &browser,
        )
        .await
        .expect_err("fs_write(append) must reject symlink via O_NOFOLLOW")
        .to_string();
        assert!(
            link_err.contains("failed to open"),
            "expected O_NOFOLLOW open failure, got: {link_err}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "orig");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn atomic_write_rejects_non_regular_files_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_aw_sec_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let dir_err = atomic_write(&dir, b"nope")
            .expect_err("atomic_write must reject directory")
            .to_string();
        assert!(
            dir_err.contains("non-regular file"),
            "expected non-regular file rejection, got: {dir_err}"
        );

        #[cfg(unix)]
        {
            let target = dir.join("real.txt");
            fs::write(&target, "safe").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let link_err = atomic_write(&link, b"pwned")
                .expect_err("atomic_write must reject symlink")
                .to_string();
            assert!(
                link_err.contains("symlink"),
                "expected symlink rejection, got: {link_err}"
            );
            assert_eq!(fs::read_to_string(&target).unwrap(), "safe");

            let fifo = dir.join("pipe.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo should run on Unix");
            assert!(status.success(), "mkfifo failed");
            let fifo_err = atomic_write(&fifo, b"nope")
                .expect_err("atomic_write must reject FIFO")
                .to_string();
            assert!(
                fifo_err.contains("non-regular file"),
                "expected non-regular file rejection, got: {fifo_err}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_write_append_creates_and_appends_regular_file() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_app_ok_{}", uuid::Uuid::new_v4()));
        let nested = dir.join("sub").join("log.txt");
        let browser = BrowserEngine::with_extension(crate::ext_bridge::ExtensionBridge::new());

        let r1 = fs_write(
            &json!({
                "action": "append",
                "path": nested.to_string_lossy(),
                "content": "line1\n"
            }),
            &browser,
        )
        .await
        .unwrap();
        assert_eq!(r1["appended"], json!(true));
        let r2 = fs_write(
            &json!({
                "action": "append",
                "path": nested.to_string_lossy(),
                "content": "line2\n"
            }),
            &browser,
        )
        .await
        .unwrap();
        assert_eq!(r2["appended"], json!(true));
        assert_eq!(fs::read_to_string(&nested).unwrap(), "line1\nline2\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn move_cross_device_safe_rejects_symlinks_and_non_regular_files_and_moves_regular_file()
    {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_mv_sec_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let subdir = dir.join("sub");
        fs::create_dir_all(&subdir).unwrap();
        let dest = dir.join("dest.txt");

        let dir_err = move_cross_device_safe(&subdir, &dest)
            .expect_err("cross-device move must reject directory source")
            .to_string();
        assert!(dir_err.contains("only supports regular files"), "{dir_err}");

        let src = dir.join("src.txt");
        fs::write(&src, "payload").unwrap();
        let dest_dir_err = move_cross_device_safe(&src, &subdir)
            .expect_err("cross-device move must reject directory destination")
            .to_string();
        assert!(
            dest_dir_err.contains("non-regular destination"),
            "{dest_dir_err}"
        );

        #[cfg(unix)]
        {
            let link = dir.join("src_link.txt");
            std::os::unix::fs::symlink(&src, &link).unwrap();
            let link_src_err = move_cross_device_safe(&link, &dest)
                .expect_err("cross-device move must reject symlink source")
                .to_string();
            assert!(
                link_src_err.contains("only supports regular files"),
                "{link_src_err}"
            );

            let dest_link = dir.join("dest_link.txt");
            let real_dest = dir.join("real_dest.txt");
            fs::write(&real_dest, "keep").unwrap();
            std::os::unix::fs::symlink(&real_dest, &dest_link).unwrap();
            let link_dest_err = move_cross_device_safe(&src, &dest_link)
                .expect_err("cross-device move must reject symlink destination")
                .to_string();
            assert!(
                link_dest_err.contains("symlink or non-regular destination"),
                "{link_dest_err}"
            );
            assert_eq!(fs::read_to_string(&real_dest).unwrap(), "keep");
        }

        move_cross_device_safe(&src, &dest).expect("regular file cross-device move should succeed");
        assert!(!src.exists(), "source should be removed after move");
        assert_eq!(fs::read_to_string(&dest).unwrap(), "payload");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn move_cross_device_safe_replaces_readonly_dest_atomically_preserves_mode_and_rejects_fifo() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(entries) = fs::read_dir(&self.0) {
                        for entry in entries.flatten() {
                            let _ = fs::set_permissions(
                                entry.path(),
                                fs::Permissions::from_mode(0o644),
                            );
                        }
                    }
                }
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("mini_mcpd_mv_179_{}", uuid::Uuid::new_v4())),
        );
        fs::create_dir_all(&dir.0).unwrap();

        let src = dir.0.join("src.txt");
        let dest = dir.0.join("dest.txt");
        fs::write(&src, "moved-payload-179").unwrap();
        fs::write(&dest, "old-readonly").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&src, fs::Permissions::from_mode(0o640)).unwrap();
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o444)).unwrap();
        }

        move_cross_device_safe(&src, &dest)
            .expect("atomic cross-device move must replace read-only regular destination");
        assert!(!src.exists(), "source must be removed after atomic move");
        assert_eq!(fs::read_to_string(&dest).unwrap(), "moved-payload-179");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640, "moved file must preserve source mode 0o640");

            let fifo = dir.0.join("src.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo should run on unix");
            assert!(status.success(), "mkfifo must succeed");
            let fifo_clone = fifo.clone();
            let dest_clone = dest.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let res = move_cross_device_safe(&fifo_clone, &dest_clone);
                let _ = tx.send(res);
            });
            let res = rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("move_cross_device_safe must not block on a Unix FIFO");
            assert!(res.is_err(), "Unix FIFO source must fail closed");
            assert_eq!(
                fs::read_to_string(&dest).unwrap(),
                "moved-payload-179",
                "existing dest must remain untouched when FIFO source is rejected"
            );
        }
    }

    #[test]
    fn atomic_write_preserves_existing_mode_via_open_handle() {
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("mini_mcpd_aw_179_{}", uuid::Uuid::new_v4())),
        );
        fs::create_dir_all(&dir.0).unwrap();
        let target = dir.0.join("config.txt");
        fs::write(&target, "v1").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        }
        atomic_write(&target, b"v2-slice-179").expect("atomic_write should succeed");
        assert_eq!(fs::read_to_string(&target).unwrap(), "v2-slice-179");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o640,
                "atomic_write must preserve existing mode 0o640"
            );
        }
    }
}
