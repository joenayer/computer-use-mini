#[path = "read_rich.rs"]
mod rich;
#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;

use super::expand_path;
use crate::net_guard::{build_ssrf_safe_client, is_redirect_status, validate_public_url};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

const MAX_TAIL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STREAM_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LINE_BYTES: u64 = 1024 * 1024;
const MAX_READ_LIMIT: usize = 5_000;
const MAX_BATCH_PATHS: usize = 32;
const MAX_URL_BYTES: usize = 5 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[cfg(target_os = "macos")]
const UNIX_READ_NONBLOCK_FLAGS: i32 = 0x0100_0000 | 0x0004; // O_CLOEXEC | O_NONBLOCK
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
const UNIX_READ_NONBLOCK_FLAGS: i32 = 0x80000 | 0x0800; // O_CLOEXEC | O_NONBLOCK
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ))
))]
compile_error!("UNIX_READ_NONBLOCK_FLAGS must be defined for this Unix target");

/// Open a read target non-blocking on Unix (`O_CLOEXEC | O_NONBLOCK`) so FIFOs/devices
/// cannot hang the blocking worker thread, and verify via the open handle (`fstat`) that
/// it is a regular file (allowing symlinks that resolve to regular files).
pub(crate) fn open_regular_file_nonblocking(
    path: &std::path::Path,
) -> Result<(fs::File, fs::Metadata)> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_READ_NONBLOCK_FLAGS);
    }
    let file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            let hint = super::path_hints::missing_path_hint(path);
            anyhow!("file not found: {}{hint}", path.display())
        } else if path.is_dir() {
            anyhow!(
                "path is a directory (use fs_list instead): {}",
                path.display()
            )
        } else {
            e.into()
        }
    })?;
    let meta = file.metadata()?;
    if meta.is_dir() {
        return Err(anyhow!(
            "path is a directory (use fs_list instead): {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(anyhow!(
            "refusing to read non-regular file (FIFO/device/socket): {}",
            path.display()
        ));
    }
    Ok((file, meta))
}

/// Read a single `\n`-delimited line capped at `MAX_LINE_BYTES` to prevent single-line OOM
/// on multi-GB minified files, draining any overflow bytes up to the next newline.
fn read_line_bounded<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    buf.clear();
    let n = reader
        .by_ref()
        .take(MAX_LINE_BYTES)
        .read_until(b'\n', buf)?;
    if n == MAX_LINE_BYTES as usize && buf.last() != Some(&b'\n') {
        let mut discard = [0u8; 8192];
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                reader.consume(pos + 1);
                break;
            }
            let len = chunk.len().min(discard.len());
            discard[..len].copy_from_slice(&chunk[..len]);
            reader.consume(len);
        }
    }
    Ok(n)
}

fn strip_line_ending(buf: &mut Vec<u8>) {
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
}

pub(super) fn truncate_utf8_chars(s: &str, max_chars: usize) -> (&str, bool) {
    if max_chars == 0 || s.len() <= max_chars {
        return (s, false);
    }
    let mut idx = max_chars;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    (&s[..idx], true)
}

fn outline_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"^\s*(?:(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?(?:fn|struct|enum|trait|impl|mod|const|static|type|macro_rules!)\b|(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function|class|interface|type)\b|(?:export\s+)?const\s+\w+\s*=\s*(?:async\s+)?(?:\(|function\b)|(?:async\s+)?def\s+|class\s+|func\s+|#{1,3}\s+\S)"#,
        )
        .expect("valid outline regex")
    })
}

fn read_single_file(
    path_str: &str,
    offset: i64,
    limit: usize,
    max_chars: usize,
    mode: &str,
) -> Result<Value> {
    let path = expand_path(path_str);
    let (mut file, meta) = open_regular_file_nonblocking(&path)?;
    if meta.is_dir() {
        return Err(anyhow!(
            "path is a directory (use fs_list instead): {}",
            path.display()
        ));
    }
    let file_size = meta.len();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif") {
        drop(file);
        return rich::read_image_file(&path, &ext);
    }
    if ext == "pdf" {
        drop(file);
        return rich::read_pdf_file(&path, offset, limit, max_chars);
    }
    if matches!(ext.as_str(), "docx" | "xlsx") {
        drop(file);
        return rich::read_office_file(&path, &ext, offset, limit, max_chars);
    }

    let mut probe = [0u8; 8192];
    let probe_len = file.read(&mut probe)?;
    if probe[..probe_len].contains(&0) {
        return Ok(json!({
            "path": path.to_string_lossy(),
            "binary": true,
            "size_bytes": file_size,
            "hint": "Binary file detected (NUL byte in first 8192 bytes). Use a specialized tool or shell command (e.g. file, strings, xxd) to inspect it."
        }));
    }

    if mode == "outline" {
        let re = outline_regex();
        let start_line_0 = if offset > 0 { offset as usize } else { 0 };
        file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::new(file);
        let mut buf = Vec::new();
        let mut total: usize = 0;
        let mut matches: Vec<String> = Vec::new();
        let mut has_more = false;
        loop {
            let bytes_read = read_line_bounded(&mut reader, &mut buf)?;
            if bytes_read == 0 {
                break;
            }
            let line_idx = total;
            total += 1;
            if line_idx < start_line_0 {
                continue;
            }
            strip_line_ending(&mut buf);
            let line = String::from_utf8_lossy(&buf);
            if re.is_match(&line) {
                if matches.len() < limit {
                    matches.push(format!("{}: {}", line_idx + 1, line));
                } else {
                    has_more = true;
                    if file_size > MAX_STREAM_SCAN_BYTES {
                        break;
                    }
                }
            }
        }
        let joined = matches.join("\n");
        let (content, char_trunc) = truncate_utf8_chars(&joined, max_chars);
        return Ok(json!({
            "path": path.to_string_lossy(),
            "mode": "outline",
            "total_lines": total,
            "matched_lines": matches.len(),
            "truncated": has_more || char_trunc,
            "content": content
        }));
    }

    if offset < 0 {
        let tail_count = offset.unsigned_abs().min(usize::MAX as u64) as usize;
        let capped = file_size > MAX_TAIL_BYTES;
        if capped {
            file.seek(SeekFrom::Start(file_size - MAX_TAIL_BYTES))?;
        } else {
            file.seek(SeekFrom::Start(0))?;
        }
        let mut reader = BufReader::new(file);
        let mut buf = Vec::new();
        if capped {
            let _ = read_line_bounded(&mut reader, &mut buf)?;
        }
        let mut ring: VecDeque<String> = VecDeque::with_capacity(tail_count.min(4096));
        let mut total: usize = 0;
        loop {
            let bytes_read = read_line_bounded(&mut reader, &mut buf)?;
            if bytes_read == 0 {
                break;
            }
            total += 1;
            strip_line_ending(&mut buf);
            let line = String::from_utf8_lossy(&buf).into_owned();
            if tail_count > 0 {
                if ring.len() == tail_count {
                    ring.pop_front();
                }
                ring.push_back(line);
            }
        }
        let start = total.saturating_sub(ring.len());
        let collected: Vec<String> = ring.into_iter().take(limit).collect();
        let end = start + collected.len();
        let joined = collected.join("\n");
        let (content, char_trunc) = truncate_utf8_chars(&joined, max_chars);
        let truncated = end < total || char_trunc;
        let mut res = json!({
            "path": path.to_string_lossy(),
            "total_lines": total,
            "start_line": start,
            "end_line": end,
            "truncated": truncated,
            "content": content
        });
        if end < total && !capped {
            res["next_offset"] = json!(end);
        }
        if capped {
            res["line_numbers_relative"] = json!(true);
            res["tail_capped_bytes"] = json!(MAX_TAIL_BYTES);
            res["size_bytes"] = json!(file_size);
        }
        return Ok(res);
    }

    let start = offset as usize;
    let end_limit = start.saturating_add(limit);
    file.seek(SeekFrom::Start(0))?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut collected: Vec<String> = Vec::new();
    let mut total: usize = 0;
    let mut has_more = false;
    let mut partial_scan = false;

    loop {
        let bytes_read = read_line_bounded(&mut reader, &mut buf)?;
        if bytes_read == 0 {
            break;
        }
        let line_idx = total;
        total += 1;
        if line_idx >= start && collected.len() < limit {
            strip_line_ending(&mut buf);
            collected.push(String::from_utf8_lossy(&buf).into_owned());
        } else if line_idx >= end_limit {
            has_more = true;
            if file_size > MAX_STREAM_SCAN_BYTES {
                partial_scan = true;
                break;
            }
        }
    }

    let effective_start = start.min(total);
    let end = effective_start + collected.len();
    let joined = collected.join("\n");
    let (content, char_trunc) = truncate_utf8_chars(&joined, max_chars);
    let actual_end = if char_trunc {
        let mut emitted = content.lines().count().max(1);
        let cut_mid_line = joined
            .as_bytes()
            .get(content.len())
            .is_some_and(|&b| b != b'\n');
        if cut_mid_line && emitted > 1 {
            emitted -= 1;
        }
        (effective_start + emitted).min(end)
    } else {
        end
    };
    let truncated = has_more || actual_end < total || char_trunc;
    let mut res = json!({
        "path": path.to_string_lossy(),
        "total_lines": total,
        "start_line": effective_start,
        "end_line": actual_end,
        "truncated": truncated,
        "content": content
    });
    if truncated && actual_end < total {
        res["next_offset"] = json!(actual_end);
    }
    if partial_scan {
        res["partial_scan"] = json!(true);
        res["size_bytes"] = json!(file_size);
    }
    Ok(res)
}

pub async fn fs_read(args: &Value, _http_client: &reqwest::Client) -> Result<Value> {
    let offset = super::validate::opt_i64(args, "offset", 0, "fs_read")?;
    let limit = super::validate::opt_u64(args, "limit", 500, "fs_read")?.min(MAX_READ_LIMIT as u64)
        as usize;
    let max_chars = super::validate::opt_u64(args, "max_chars", 32_000, "fs_read")?
        .min(usize::MAX as u64) as usize;
    let mode = super::validate::opt_str(args, "mode", "fs_read")?
        .map(str::trim)
        .unwrap_or("full")
        .to_string();
    if !matches!(mode.as_str(), "full" | "outline") {
        return Err(anyhow!(
            "unknown fs_read mode '{mode}'; use 'full' or 'outline'"
        ));
    }
    let url_opt = super::validate::opt_nonempty_str(args, "url", "fs_read")?;
    let paths_opt = super::validate::opt_nonempty_string_array(args, "paths", "fs_read")?;
    if let Some(ref path_list) = paths_opt {
        if path_list.is_empty() {
            return Err(anyhow!("fs_read 'paths' array must not be empty"));
        }
        if path_list.len() > MAX_BATCH_PATHS {
            return Err(anyhow!(
                "fs_read 'paths' exceeds maximum of {MAX_BATCH_PATHS} files (got {})",
                path_list.len()
            ));
        }
    }
    let path_opt = super::validate::opt_nonempty_str(args, "path", "fs_read")?;

    if let Some(url) = url_opt {
        static SSRF_CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        let no_redirect_client = match SSRF_CLIENT.get() {
            Some(c) => c.clone(),
            None => {
                let built = build_ssrf_safe_client(std::time::Duration::from_secs(20))?;
                let _ = SSRF_CLIENT.set(built.clone());
                built
            }
        };

        let mut current_url = validate_public_url(url).await?;
        let mut final_resp = None;
        for hop in 0..=MAX_REDIRECTS {
            let r = no_redirect_client
                .get(current_url.clone())
                .timeout(std::time::Duration::from_secs(20))
                .send()
                .await?;
            if is_redirect_status(r.status()) {
                if hop == MAX_REDIRECTS {
                    return Err(anyhow!(
                        "too many redirects (max {MAX_REDIRECTS}) fetching {url}"
                    ));
                }
                let loc = r
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow!("redirect response missing Location header"))?;
                let next_url = current_url
                    .join(loc)
                    .map_err(|e| anyhow!("invalid redirect Location '{loc}': {e}"))?;
                current_url = validate_public_url(next_url.as_str()).await?;
                continue;
            }
            final_resp = Some(r);
            break;
        }
        let mut resp = final_resp.ok_or_else(|| anyhow!("failed to fetch {url}"))?;
        let status = resp.status().as_u16();

        let mut buf: Vec<u8> = Vec::new();
        let mut hit_byte_cap = false;
        while let Some(chunk) = resp.chunk().await? {
            let remaining = MAX_URL_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                hit_byte_cap = true;
                break;
            }
            if chunk.len() > remaining {
                buf.extend_from_slice(&chunk[..remaining]);
                hit_byte_cap = true;
                break;
            }
            buf.extend_from_slice(&chunk);
        }

        let body = String::from_utf8_lossy(&buf);
        let (slice, char_trunc) = truncate_utf8_chars(&body, max_chars);
        let truncated = char_trunc || hit_byte_cap;
        return Ok(json!({
            "url": current_url.as_str(),
            "status": status,
            "truncated": truncated,
            "content": slice
        }));
    }

    if let Some(path_list) = paths_opt {
        return tokio::task::spawn_blocking(move || {
            let mut text_items = Vec::new();
            let mut image_blocks = Vec::new();
            for p in &path_list {
                match read_single_file(p, offset, limit, max_chars, &mode) {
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

    let path = path_opt
        .ok_or_else(|| anyhow!("provide 'path', 'paths', or 'url'"))?
        .to_string();

    tokio::task::spawn_blocking(move || read_single_file(&path, offset, limit, max_chars, &mode))
        .await?
}
