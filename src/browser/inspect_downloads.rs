use crate::updater::github::sha256_file_hex;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

const MAX_DOWNLOAD_WAIT_MS: u64 = 30_000;
const DOWNLOAD_POLL_MS: u64 = 250;
const MAX_SHA256_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
struct DownloadEntry {
    name: String,
    path: PathBuf,
    size_bytes: u64,
    modified_ms: u64,
    in_progress: bool,
}

impl DownloadEntry {
    fn to_json(&self) -> Value {
        json!({ "name": self.name, "path": self.path.to_string_lossy(), "size_bytes": self.size_bytes, "modified_ms": self.modified_ms, "in_progress": self.in_progress })
    }
}

fn is_in_progress_download(name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    lc.ends_with(".crdownload") || lc.ends_with(".part") || lc.ends_with(".tmp")
}

pub(super) fn resolve_downloads_dir(dir_override: Option<&str>) -> Result<PathBuf> {
    if let Some(raw) = dir_override.map(str::trim).filter(|s| !s.is_empty()) {
        let expanded = crate::fs_ops::expand_path(raw);
        let expanded_str = expanded.to_string_lossy();
        if let Some(reason) = crate::guard::check_path_guard(&expanded_str, false) {
            return Err(anyhow!("downloads dir blocked: {reason}"));
        }
        return Ok(expanded);
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(base).join("Downloads"));
        }
    }
    Err(anyhow!("cannot determine Downloads directory; pass 'dir'"))
}

fn scan_downloads_sync(
    dir: &Path,
    filename_contains: Option<&str>,
    since_ms: Option<u64>,
) -> Result<(Vec<DownloadEntry>, Vec<DownloadEntry>)> {
    if !dir.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    let needle = filename_contains
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let (mut completed, mut in_progress) = (Vec::new(), Vec::new());
    for entry in std::fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let item = DownloadEntry {
            in_progress: is_in_progress_download(&name),
            name,
            path: entry.path(),
            size_bytes: meta.len(),
            modified_ms,
        };
        if item.in_progress {
            in_progress.push(item);
        } else if needle
            .as_ref()
            .is_none_or(|n| item.name.to_ascii_lowercase().contains(n))
            && since_ms.is_none_or(|s| item.modified_ms >= s)
        {
            completed.push(item);
        }
    }
    let cmp = |a: &DownloadEntry, b: &DownloadEntry| {
        b.modified_ms
            .cmp(&a.modified_ms)
            .then_with(|| a.name.cmp(&b.name))
    };
    completed.sort_by(cmp);
    in_progress.sort_by(cmp);
    Ok((completed, in_progress))
}

pub(super) async fn inspect_downloads(mode: &str, args: &Value) -> Result<Value> {
    let dir = resolve_downloads_dir(args.get("dir").and_then(|v| v.as_str()))?;
    let default_timeout = if mode == "wait_download" { 10_000 } else { 0 };
    let timeout_ms = args
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(default_timeout)
        .min(MAX_DOWNLOAD_WAIT_MS);
    let filename_contains = args
        .get("filename_contains")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let since_ms = args.get("since_ms").and_then(|v| v.as_u64());
    let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(10)
        .clamp(1, 50) as usize;
    let has_filter = filename_contains
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
        || since_ms.is_some();

    let (start, deadline) = (Instant::now(), Duration::from_millis(timeout_ms));
    let mut prev_top: Option<(PathBuf, u64)> = None;
    let mut settled = false;
    let (mut completed, mut in_progress);
    loop {
        let (d, fc) = (dir.clone(), filename_contains.clone());
        let (c, ip) =
            tokio::task::spawn_blocking(move || scan_downloads_sync(&d, fc.as_deref(), since_ms))
                .await??;
        (completed, in_progress) = (c, ip);
        if timeout_ms == 0 {
            settled = in_progress.is_empty();
            break;
        }
        let cur_top = completed.first().map(|e| (e.path.clone(), e.size_bytes));
        let empty_ok = cur_top.is_none() && !has_filter && mode != "wait_download";
        if in_progress.is_empty() && ((cur_top.is_some() && prev_top == cur_top) || empty_ok) {
            settled = true;
            break;
        }
        prev_top = cur_top;
        let elapsed = start.elapsed();
        if elapsed >= deadline {
            break;
        }
        tokio::time::sleep(
            deadline
                .saturating_sub(elapsed)
                .min(Duration::from_millis(DOWNLOAD_POLL_MS)),
        )
        .await;
    }

    let mut sha256: Option<String> = None;
    if settled && (mode == "wait_download" || timeout_ms > 0) {
        if let Some(top) = completed
            .first()
            .filter(|e| e.size_bytes <= MAX_SHA256_BYTES)
        {
            let p = top.path.clone();
            if let Ok(Ok(digest)) = tokio::task::spawn_blocking(move || sha256_file_hex(&p)).await {
                sha256 = Some(digest);
            }
        }
    }
    let files_json: Vec<Value> = completed
        .iter()
        .take(limit)
        .map(DownloadEntry::to_json)
        .collect();
    let in_progress_json: Vec<Value> = in_progress.iter().map(DownloadEntry::to_json).collect();
    let mut out = json!({
        "mode": mode, "dir": dir.to_string_lossy(), "settled": settled,
        "timed_out": timeout_ms > 0 && !settled,
        "in_progress_count": in_progress_json.len(), "in_progress": in_progress_json,
        "count": files_json.len(), "files": files_json,
    });
    if let Some(digest) = sha256 {
        out["sha256"] = json!(digest);
    }
    Ok(out)
}
