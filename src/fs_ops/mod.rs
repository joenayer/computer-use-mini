mod edit;
mod read;
mod search;
mod validate;

pub use edit::fs_edit;
pub use read::fs_read;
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

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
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
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    if let Ok(meta) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp_path, meta.permissions());
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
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
                    if e.raw_os_error() == Some(18) {
                        fs::copy(&path, &dest)?;
                        fs::remove_file(&path)?;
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
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut f = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)?;
                f.write_all(content.as_bytes())?;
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
}
