use crate::browser::BrowserEngine;
use crate::guard;
use anyhow::{anyhow, Result};
use base64::Engine;
use ignore::WalkBuilder;
use regex::RegexBuilder;
use serde_json::{json, Value};
use similar::TextDiff;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

type SnapshotMap = HashMap<String, Vec<(PathBuf, String)>>;

#[derive(Clone, Default)]
pub struct RollbackStore {
    snapshots: Arc<Mutex<SnapshotMap>>,
}

impl RollbackStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn save(&self, items: Vec<(PathBuf, String)>) -> String {
        let id = format!("rb-{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let mut map = self.snapshots.lock().unwrap();
        if map.len() > 100 {
            if let Some(first_key) = map.keys().next().cloned() {
                map.remove(&first_key);
            }
        }
        map.insert(id.clone(), items);
        id
    }

    pub fn restore(&self, id: &str, confirm_destructive: bool) -> Result<Vec<String>> {
        let items = {
            let map = self.snapshots.lock().unwrap();
            map.get(id)
                .cloned()
                .ok_or_else(|| anyhow!("unknown rollback_id '{id}'"))?
        };
        for (path, _) in &items {
            if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm_destructive) {
                return Err(anyhow!(reason));
            }
        }
        self.snapshots.lock().unwrap().remove(id);
        let mut restored = Vec::new();
        for (path, content) in items {
            atomic_write(&path, content.as_bytes())?;
            restored.push(path.to_string_lossy().to_string());
        }
        Ok(restored)
    }
}

pub fn expand_path(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".into());
        PathBuf::from(home).join(rest)
    } else if p == "~" {
        PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/home/user".into()))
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
    match fs::write(&tmp_path, bytes) {
        Ok(()) => {
            if let Ok(meta) = fs::metadata(path) {
                let _ = fs::set_permissions(&tmp_path, meta.permissions());
            }
            if fs::rename(&tmp_path, path).is_ok() {
                return Ok(());
            }
            let _ = fs::remove_file(&tmp_path);
            fs::write(path, bytes)?;
            Ok(())
        }
        Err(_) => {
            fs::write(path, bytes)?;
            Ok(())
        }
    }
}

fn extract_office_text(path: &Path, ext: &str) -> Result<String> {
    let py_script = if ext == "docx" {
        r#"import sys, zipfile, xml.etree.ElementTree as ET
with zipfile.ZipFile(sys.argv[1]) as z:
    xml_data = z.read('word/document.xml')
root = ET.fromstring(xml_data)
ns = {'w': 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'}
lines = []
for p in root.findall('.//w:p', ns):
    txt = ''.join(t.text or '' for t in p.findall('.//w:t', ns)).strip()
    if txt:
        lines.append(txt)
print('\n'.join(lines))"#
    } else {
        r#"import sys, zipfile, json, xml.etree.ElementTree as ET
with zipfile.ZipFile(sys.argv[1]) as z:
    shared = []
    if 'xl/sharedStrings.xml' in z.namelist():
        sr = ET.fromstring(z.read('xl/sharedStrings.xml'))
        for si in sr.findall('.//{*}si'):
            shared.append(''.join(t.text or '' for t in si.findall('.//{*}t')))
    sheets = sorted(n for n in z.namelist() if n.startswith('xl/worksheets/sheet') and n.endswith('.xml'))
    out = {}
    for sh in sheets[:10]:
        root = ET.fromstring(z.read(sh))
        rows = []
        for row in root.findall('.//{*}row'):
            vals = []
            for c in row.findall('{*}c'):
                t = c.attrib.get('t')
                v = c.find('{*}v')
                if v is None or v.text is None:
                    vals.append('')
                elif t == 's' and v.text.isdigit() and int(v.text) < len(shared):
                    vals.append(shared[int(v.text)])
                else:
                    vals.append(v.text)
            rows.append(vals)
        out[sh.split('/')[-1]] = rows
print(json.dumps(out, ensure_ascii=False))"#
    };
    let out = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(path)
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("failed to extract .{ext}: {err}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn read_single_file(path_str: &str, offset: i64, limit: usize) -> Result<Value> {
    let path = expand_path(path_str);
    if !path.exists() {
        return Err(anyhow!("file not found: {}", path.display()));
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif") {
        let bytes = fs::read(&path)?;
        let mime = match ext.as_str() {
            "png" => "image/png",
            "webp" => "image/webp",
            "gif" => "image/gif",
            _ => "image/jpeg",
        };
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let meta = json!({
            "path": path.to_string_lossy(),
            "type": "image",
            "mime_type": mime,
            "bytes": bytes.len()
        });
        return Ok(json!({
            "content": [
                {"type": "text", "text": meta.to_string()},
                {"type": "image", "data": b64, "mimeType": mime}
            ],
            "isError": false
        }));
    }

    if ext == "pdf" {
        let out = Command::new("pdftotext")
            .arg("-layout")
            .arg(&path)
            .arg("-")
            .output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!("pdftotext failed ({}): {err}", out.status));
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let start = if offset < 0 {
            total.saturating_sub((-offset) as usize)
        } else {
            (offset as usize).min(total)
        };
        let end = (start + limit).min(total);
        return Ok(json!({
            "path": path.to_string_lossy(),
            "type": "pdf_text",
            "total_lines": total,
            "start_line": start,
            "end_line": end,
            "content": lines[start..end].join("\n")
        }));
    }

    if matches!(ext.as_str(), "docx" | "xlsx") {
        let text = extract_office_text(&path, &ext)?;
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let start = if offset < 0 {
            total.saturating_sub((-offset) as usize)
        } else {
            (offset as usize).min(total)
        };
        let end = (start + limit).min(total);
        return Ok(json!({
            "path": path.to_string_lossy(),
            "type": ext,
            "total_lines": total,
            "start_line": start,
            "end_line": end,
            "truncated": end < total,
            "content": lines[start..end].join("\n")
        }));
    }

    let raw = fs::read(&path)?;
    let text = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let start = if offset < 0 {
        total.saturating_sub((-offset) as usize)
    } else {
        (offset as usize).min(total)
    };
    let end = (start + limit).min(total);
    Ok(json!({
        "path": path.to_string_lossy(),
        "total_lines": total,
        "start_line": start,
        "end_line": end,
        "truncated": end < total,
        "content": lines[start..end].join("\n")
    }))
}

pub async fn fs_read(args: &Value, http_client: &reqwest::Client) -> Result<Value> {
    let offset = args.get("offset").and_then(|v| v.as_i64()).unwrap_or(0);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;

    if let Some(url) = args.get("url").and_then(|v| v.as_str()) {
        let resp = http_client
            .get(url)
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await?;
        const MAX_URL_BYTES: usize = 5 * 1024 * 1024;
        let capped = if bytes.len() > MAX_URL_BYTES {
            &bytes[..MAX_URL_BYTES]
        } else {
            &bytes[..]
        };
        let body = String::from_utf8_lossy(capped);
        let max_chars = args.get("max_chars").and_then(|v| v.as_u64()).unwrap_or(32_000) as usize;
        let truncated = body.len() > max_chars || bytes.len() > MAX_URL_BYTES;
        let slice = if body.len() > max_chars {
            let mut idx = max_chars;
            while idx > 0 && !body.is_char_boundary(idx) {
                idx -= 1;
            }
            &body[..idx]
        } else {
            &body
        };
        return Ok(json!({
            "url": url,
            "status": status,
            "truncated": truncated,
            "content": slice
        }));
    }

    if let Some(paths) = args.get("paths").and_then(|v| v.as_array()) {
        let path_list: Vec<String> = paths
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
        return tokio::task::spawn_blocking(move || {
            let mut text_items = Vec::new();
            let mut image_blocks = Vec::new();
            for p in &path_list {
                match read_single_file(p, offset, limit) {
                    Ok(v) => {
                        if let Some(content_arr) = v.get("content").and_then(|c| c.as_array()) {
                            for block in content_arr {
                                if block.get("type").and_then(|t| t.as_str()) == Some("image") {
                                    image_blocks.push(block.clone());
                                } else if let Some(t) = block.get("text").and_then(|t| t.as_str()) {
                                    text_items.push(
                                        serde_json::from_str::<Value>(t)
                                            .unwrap_or_else(|_| json!({"path": p, "meta": t})),
                                    );
                                }
                            }
                        } else {
                            text_items.push(v);
                        }
                    }
                    Err(e) => text_items.push(json!({"path": p, "error": e.to_string()})),
                }
            }
            if image_blocks.is_empty() {
                Ok(json!({"files": text_items}))
            } else {
                let mut content = vec![json!({
                    "type": "text",
                    "text": json!({"files": text_items}).to_string()
                })];
                content.extend(image_blocks);
                Ok(json!({"content": content, "isError": false}))
            }
        })
        .await?;
    }

    let path = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("provide 'path', 'paths', or 'url'"))?
        .to_string();

    tokio::task::spawn_blocking(move || read_single_file(&path, offset, limit)).await?
}

pub async fn fs_write(args: &Value, browser: &BrowserEngine) -> Result<Value> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("write")
        .to_string();
    let confirm = args
        .get("confirm_destructive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let path_str = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'path'"))?
        .to_string();
    let path = expand_path(&path_str);

    if action == "write_pdf" {
        if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
            return Ok(json!({"blocked": true, "reason": reason}));
        }
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing 'content' for write_pdf"))?;
        let bytes = browser.print_html_to_pdf(content).await?;
        let path_out = path.clone();
        let len = bytes.len();
        tokio::task::spawn_blocking(move || atomic_write(&path_out, &bytes)).await??;
        return Ok(json!({
            "written_pdf": true,
            "path": path.to_string_lossy(),
            "bytes": len
        }));
    }

    let content_opt = args.get("content").and_then(|v| v.as_str()).map(|s| s.to_string());
    let dest_opt = args
        .get("destination")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if matches!(action.as_str(), "delete" | "remove") {
            if let Some(reason) = guard::check_path_guard(&path.to_string_lossy(), confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
            if path.is_dir() {
                fs::remove_dir_all(&path)?;
            } else if path.exists() {
                fs::remove_file(&path)?;
            } else {
                return Err(anyhow!("path does not exist: {}", path.display()));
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
                fs::rename(&path, &dest)?;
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
                let mut f = fs::OpenOptions::new().create(true).append(true).open(&path)?;
                f.write_all(content.as_bytes())?;
                Ok(json!({
                    "appended": true,
                    "path": path.to_string_lossy(),
                    "bytes": content.len()
                }))
            }
            _ => {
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
        }
    })
    .await?
}

pub async fn fs_edit(args: &Value, rollbacks: &RollbackStore) -> Result<Value> {
    let confirm = args
        .get("confirm_destructive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let args_owned = args.clone();
    let rb = rollbacks.clone();

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if let Some(rb_id) = args_owned.get("rollback_id").and_then(|v| v.as_str()) {
            let restored = rb.restore(rb_id, confirm)?;
            guard::log_audit(
                "fs_rollback",
                json!({"rollback_id": rb_id, "restored": restored}),
            );
            return Ok(json!({"rolled_back": true, "rollback_id": rb_id, "files": restored}));
        }

        let default_path = args_owned.get("path").and_then(|v| v.as_str());

        // Build list of (PathBuf, old_string, new_string, expected_replacements)
        let mut ops: Vec<(PathBuf, String, String, usize)> = Vec::new();
        if let Some(edits) = args_owned.get("edits").and_then(|v| v.as_array()) {
            if edits.is_empty() {
                return Err(anyhow!("'edits' array is empty"));
            }
            for (idx, edit) in edits.iter().enumerate() {
                let p_str = edit
                    .get("path")
                    .and_then(|v| v.as_str())
                    .or(default_path)
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'path' (and no top-level 'path')"))?;
                let old_s = edit
                    .get("old_string")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'old_string'"))?;
                let new_s = edit
                    .get("new_string")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'new_string'"))?;
                let expected = edit
                    .get("expected_replacements")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as usize;
                ops.push((expand_path(p_str), old_s.to_string(), new_s.to_string(), expected));
            }
        } else {
            let p_str = default_path.ok_or_else(|| anyhow!("missing 'path' (or 'rollback_id')"))?;
            let old_s = args_owned
                .get("old_string")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("provide 'old_string'+'new_string' or 'edits' array"))?;
            let new_s = args_owned
                .get("new_string")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing 'new_string'"))?;
            let expected = args_owned
                .get("expected_replacements")
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as usize;
            ops.push((expand_path(p_str), old_s.to_string(), new_s.to_string(), expected));
        }

        // Guard-check all target paths before reading or modifying anything
        for (p, _, _, _) in &ops {
            if let Some(reason) = guard::check_path_guard(&p.to_string_lossy(), confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
        }

        // Stage all originals & apply all replacements in memory first (all-or-nothing!)
        let mut originals: BTreeMap<PathBuf, String> = BTreeMap::new();
        let mut staged: BTreeMap<PathBuf, String> = BTreeMap::new();

        for (idx, (p, old_s, new_s, expected)) in ops.into_iter().enumerate() {
            if !originals.contains_key(&p) {
                let content = fs::read_to_string(&p)
                    .map_err(|e| anyhow!("failed to read {}: {e}", p.display()))?;
                originals.insert(p.clone(), content.clone());
                staged.insert(p.clone(), content);
            }
            let current = staged.get_mut(&p).unwrap();
            let count = current.matches(&old_s).count();
            if count != expected {
                let hint = if count == 0 {
                    closest_line_hint(current, &old_s)
                } else {
                    String::new()
                };
                return Err(anyhow!(
                    "edit[{idx}] on {} expected {expected} match(es) for old_string, found {count}{hint}",
                    p.display()
                ));
            }
            *current = current.replacen(&old_s, &new_s, expected);
        }

        let rb_items: Vec<(PathBuf, String)> = originals
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let rb_id = rb.save(rb_items);

        let mut diffs = Vec::new();
        for (p, new_content) in &staged {
            atomic_write(p, new_content.as_bytes())?;
            let orig = &originals[p];
            let diff = TextDiff::from_lines(orig, new_content)
                .unified_diff()
                .context_radius(2)
                .to_string();
            diffs.push(json!({"path": p.to_string_lossy(), "diff": diff}));
        }

        if diffs.len() == 1 {
            Ok(json!({
                "edited": true,
                "path": diffs[0]["path"],
                "rollback_id": rb_id,
                "diff": diffs[0]["diff"]
            }))
        } else {
            Ok(json!({
                "edited": true,
                "files_modified": diffs.len(),
                "rollback_id": rb_id,
                "diffs": diffs
            }))
        }
    })
    .await?
}

pub async fn fs_search(args: &Value) -> Result<Value> {
    let root = expand_path(args.get("path").and_then(|v| v.as_str()).unwrap_or("."));
    let pattern = args
        .get("pattern")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("missing 'pattern'"))?
        .to_string();
    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("content")
        .to_string();
    let ignore_case = args
        .get("ignore_case")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let literal = args
        .get("literal")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let include_hidden = args
        .get("include_hidden")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let max_results = args.get("max_results").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
    let file_glob = args.get("glob").and_then(|v| v.as_str()).map(|s| s.to_string());

    if pattern.len() > 2048 {
        return Err(anyhow!("pattern too long (max 2048 chars)"));
    }

    tokio::task::spawn_blocking(move || -> Result<Value> {
        let pat_str = if literal {
            regex::escape(&pattern)
        } else {
            pattern.clone()
        };
        let re = RegexBuilder::new(&pat_str)
            .case_insensitive(ignore_case)
            .size_limit(10 * 1024 * 1024)
            .build()?;

        let mut builder = WalkBuilder::new(&root);
        builder.hidden(!include_hidden).git_ignore(true);

        let mut matches = Vec::new();
        let mut truncated = false;

        for entry in builder.build().flatten() {
            if matches.len() >= max_results {
                truncated = true;
                break;
            }
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            if let Some(ref g) = file_glob {
                let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let suffix = g.trim_start_matches('*');
                if !fname.ends_with(suffix) && !p.to_string_lossy().contains(suffix) {
                    continue;
                }
            }

            if mode == "files" {
                let s = p.to_string_lossy();
                if re.is_match(&s) {
                    matches.push(json!({"path": s}));
                }
            } else if let Ok(bytes) = fs::read(p) {
                if bytes.len() > 4 * 1024 * 1024 || bytes.contains(&0) {
                    continue;
                }
                let text = String::from_utf8_lossy(&bytes);
                for (i, line) in text.lines().enumerate() {
                    if re.is_match(line) {
                        matches.push(json!({
                            "path": p.to_string_lossy(),
                            "line": i + 1,
                            "text": line.chars().take(240).collect::<String>()
                        }));
                        if matches.len() >= max_results {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
        }

        Ok(json!({
            "root": root.to_string_lossy(),
            "mode": mode,
            "count": matches.len(),
            "truncated": truncated,
            "matches": matches
        }))
    })
    .await?
}

fn list_dir_recursive(
    dir: &Path,
    root: &Path,
    depth: usize,
    max_items: usize,
    out: &mut Vec<Value>,
) {
    if depth == 0 || out.len() >= max_items {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.flatten().collect();
    items.sort_by_key(|e| e.file_name());

    for entry in items {
        if out.len() >= max_items {
            break;
        }
        let p = entry.path();
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .to_string();
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mode = meta
            .as_ref()
            .map(|m| format!("{:o}", m.permissions().mode() & 0o777))
            .unwrap_or_default();

        out.push(json!({
            "path": rel,
            "kind": if is_dir { "dir" } else { "file" },
            "size": size,
            "mode": mode
        }));
        if is_dir && depth > 1 {
            list_dir_recursive(&p, root, depth - 1, max_items, out);
        }
    }
}

pub async fn fs_list(args: &Value) -> Result<Value> {
    let path = expand_path(args.get("path").and_then(|v| v.as_str()).unwrap_or("."));
    let depth = args.get("depth").and_then(|v| v.as_u64()).unwrap_or(2).min(6) as usize;
    let max_items = args.get("max_items").and_then(|v| v.as_u64()).unwrap_or(200) as usize;

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if !path.exists() {
            return Err(anyhow!("path does not exist: {}", path.display()));
        }
        if path.is_file() {
            let meta = fs::metadata(&path)?;
            return Ok(json!({
                "path": path.to_string_lossy(),
                "kind": "file",
                "size": meta.len(),
                "mode": format!("{:o}", meta.permissions().mode() & 0o777)
            }));
        }
        let mut out = Vec::new();
        list_dir_recursive(&path, &path, depth, max_items, &mut out);
        Ok(json!({
            "path": path.to_string_lossy(),
            "count": out.len(),
            "truncated": out.len() >= max_items,
            "entries": out
        }))
    })
    .await?
}

fn closest_line_hint(content: &str, needle: &str) -> String {
    let first_line = needle.lines().next().unwrap_or(needle).trim();
    if first_line.is_empty() {
        return String::new();
    }
    let mut best_score = 0.0f32;
    let mut best_line_no = 0usize;
    let mut best_text = "";
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ratio = TextDiff::from_chars(first_line, trimmed).ratio();
        if ratio > best_score {
            best_score = ratio;
            best_line_no = idx + 1;
            best_text = trimmed;
        }
    }
    if best_score >= 0.45 {
        let preview: String = best_text.chars().take(120).collect();
        format!(" (closest line {best_line_no} [{:.0}% match]: {preview})", best_score * 100.0)
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closest_line_hint_finds_typo() {
        let src = "fn main() {\n    println!(\"hello world\");\n}\n";
        let hint = closest_line_hint(src, "println!(\"helo world\");");
        assert!(hint.contains("line 2"), "got: {hint}");
    }
}
