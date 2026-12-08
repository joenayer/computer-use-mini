use crate::browser::BrowserEngine;
use crate::guard;
use anyhow::{anyhow, Result};
use base64::Engine;
use ignore::WalkBuilder;
use regex::{Regex, RegexBuilder};
use serde_json::{json, Value};
use similar::TextDiff;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

const MAX_ROLLBACK_ENTRIES: usize = 100;
const MAX_ROLLBACK_BYTES: usize = 64 * 1024 * 1024;
const MAX_IMAGE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_TAIL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STREAM_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_URL_BYTES: usize = 5 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const MAX_SEARCH_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Default)]
struct RollbackInner {
    snapshots: HashMap<String, (Vec<(PathBuf, String)>, usize)>,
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
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.snapshots.insert(id.clone(), (items, item_bytes));
        inner.order.push_back(id.clone());
        inner.total_bytes = inner.total_bytes.saturating_add(item_bytes);

        while inner.snapshots.len() > max_entries || inner.total_bytes > max_bytes {
            let Some(oldest_id) = inner.order.pop_front() else {
                break;
            };
            if let Some((_, bytes)) = inner.snapshots.remove(&oldest_id) {
                inner.total_bytes = inner.total_bytes.saturating_sub(bytes);
            }
        }
        id
    }

    pub fn restore(&self, id: &str, confirm_destructive: bool) -> Result<Vec<String>> {
        let items = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .snapshots
                .get(id)
                .map(|(v, _)| v.clone())
                .ok_or_else(|| anyhow!("unknown rollback_id '{id}'"))?
        };
        for (path, _) in &items {
            if let Some(reason) =
                guard::check_path_guard(&path.to_string_lossy(), confirm_destructive)
            {
                return Err(anyhow!(reason));
            }
        }
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, bytes)) = inner.snapshots.remove(id) {
                inner.total_bytes = inner.total_bytes.saturating_sub(bytes);
            }
            inner.order.retain(|k| k != id);
        }
        let mut restored = Vec::new();
        for (path, content) in items {
            atomic_write(&path, content.as_bytes())?;
            restored.push(path.to_string_lossy().to_string());
        }
        Ok(restored)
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

fn format_permissions(meta: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        format!("{:o}", meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            "ro".to_string()
        } else {
            "rw".to_string()
        }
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

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_this_net = octets[0] == 0;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
                || is_this_net
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // Handle IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
            if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
                let mapped_v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return is_blocked_ip(IpAddr::V4(mapped_v4));
            }
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local
        }
    }
}

async fn validate_url_ssrf(url_str: &str) -> Result<reqwest::Url> {
    let parsed =
        reqwest::Url::parse(url_str).map_err(|e| anyhow!("invalid URL '{url_str}': {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(anyhow!(
                "unsupported URL scheme '{other}' (only http and https allowed)"
            ));
        }
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("URL missing host: {url_str}"))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(anyhow!(
                "SSRF protection blocked URL '{url_str}': disallowed IP {ip}"
            ));
        }
    } else {
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host_clean, port))
            .await
            .map_err(|e| anyhow!("DNS resolution failed for '{host_clean}': {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err(anyhow!(
                "DNS resolution returned no addresses for '{host_clean}'"
            ));
        }
        for addr in &addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(anyhow!(
                    "SSRF protection blocked URL '{url_str}': resolved to disallowed IP {}",
                    addr.ip()
                ));
            }
        }
    }
    Ok(parsed)
}

fn glob_to_regex(glob: &str) -> Result<Regex> {
    let mut re = String::from("^");
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    let mut brace_depth = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    re.push_str(".*");
                    i += 2;
                    continue;
                } else {
                    re.push_str("[^/]*");
                }
            }
            '?' => re.push_str("[^/]"),
            '{' => {
                brace_depth += 1;
                re.push_str("(?:");
            }
            ',' if brace_depth > 0 => {
                re.push('|');
            }
            '}' if brace_depth > 0 => {
                brace_depth -= 1;
                re.push(')');
            }
            c => {
                if matches!(
                    c,
                    '.' | '+' | '(' | ')' | '[' | ']' | '^' | '$' | '|' | '\\'
                ) {
                    re.push('\\');
                }
                re.push(c);
            }
        }
        i += 1;
    }
    while brace_depth > 0 {
        re.push(')');
        brace_depth -= 1;
    }
    re.push('$');
    Ok(Regex::new(&re)?)
}

fn strip_line_ending(buf: &mut Vec<u8>) {
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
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

fn truncate_utf8_chars(s: &str, max_chars: usize) -> (&str, bool) {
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
    if !path.exists() {
        return Err(anyhow!("file not found: {}", path.display()));
    }
    let file_size = fs::metadata(&path)?.len();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif") {
        if file_size > MAX_IMAGE_BYTES {
            return Err(anyhow!(
                "image file too large ({file_size} bytes, max {MAX_IMAGE_BYTES} bytes): {}",
                path.display()
            ));
        }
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
            total.saturating_sub(offset.unsigned_abs() as usize)
        } else {
            (offset as usize).min(total)
        };
        let end = (start + limit).min(total);
        let joined = lines[start..end].join("\n");
        let (content, char_trunc) = truncate_utf8_chars(&joined, max_chars);
        let truncated = end < total || char_trunc;
        let mut res = json!({
            "path": path.to_string_lossy(),
            "type": "pdf_text",
            "total_lines": total,
            "start_line": start,
            "end_line": end,
            "truncated": truncated,
            "content": content
        });
        if end < total {
            res["next_offset"] = json!(end);
        }
        return Ok(res);
    }

    if matches!(ext.as_str(), "docx" | "xlsx") {
        let text = extract_office_text(&path, &ext)?;
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let start = if offset < 0 {
            total.saturating_sub(offset.unsigned_abs() as usize)
        } else {
            (offset as usize).min(total)
        };
        let end = (start + limit).min(total);
        let joined = lines[start..end].join("\n");
        let (content, char_trunc) = truncate_utf8_chars(&joined, max_chars);
        let truncated = end < total || char_trunc;
        let mut res = json!({
            "path": path.to_string_lossy(),
            "type": ext,
            "total_lines": total,
            "start_line": start,
            "end_line": end,
            "truncated": truncated,
            "content": content
        });
        if end < total {
            res["next_offset"] = json!(end);
        }
        return Ok(res);
    }

    let mut file = fs::File::open(&path)?;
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
            buf.clear();
            let bytes_read = reader.read_until(b'\n', &mut buf)?;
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
        let tail_count = offset.unsigned_abs() as usize;
        let capped = file_size > MAX_TAIL_BYTES;
        if capped {
            file.seek(SeekFrom::Start(file_size - MAX_TAIL_BYTES))?;
        } else {
            file.seek(SeekFrom::Start(0))?;
        }
        let mut reader = BufReader::new(file);
        let mut buf = Vec::new();
        if capped {
            let _ = reader.read_until(b'\n', &mut buf)?;
        }
        let mut ring: VecDeque<String> = VecDeque::with_capacity(tail_count.min(4096));
        let mut total: usize = 0;
        loop {
            buf.clear();
            let bytes_read = reader.read_until(b'\n', &mut buf)?;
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
        if end < total {
            res["next_offset"] = json!(end);
        }
        if capped {
            res["tail_capped_bytes"] = json!(MAX_TAIL_BYTES);
            res["size_bytes"] = json!(file_size);
        }
        return Ok(res);
    }

    let start = offset as usize;
    file.seek(SeekFrom::Start(0))?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut collected: Vec<String> = Vec::new();
    let mut total: usize = 0;
    let mut has_more = false;
    let mut partial_scan = false;

    loop {
        buf.clear();
        let bytes_read = reader.read_until(b'\n', &mut buf)?;
        if bytes_read == 0 {
            break;
        }
        let line_idx = total;
        total += 1;
        if line_idx >= start && collected.len() < limit {
            strip_line_ending(&mut buf);
            collected.push(String::from_utf8_lossy(&buf).into_owned());
        } else if line_idx >= start + limit {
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
        let emitted = content.lines().count().max(1);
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

pub async fn fs_read(args: &Value, http_client: &reqwest::Client) -> Result<Value> {
    let offset = args.get("offset").and_then(|v| v.as_i64()).unwrap_or(0);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(500) as usize;
    let max_chars = args
        .get("max_chars")
        .and_then(|v| v.as_u64())
        .unwrap_or(32_000) as usize;
    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("full")
        .to_string();
    if !matches!(mode.as_str(), "full" | "outline") {
        return Err(anyhow!(
            "unknown fs_read mode '{mode}'; use 'full' or 'outline'"
        ));
    }

    if let Some(url) = args.get("url").and_then(|v| v.as_str()) {
        let no_redirect_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .unwrap_or_else(|_| http_client.clone());

        let mut current_url = validate_url_ssrf(url).await?;
        let mut final_resp = None;
        for hop in 0..=MAX_REDIRECTS {
            let r = no_redirect_client
                .get(current_url.clone())
                .timeout(std::time::Duration::from_secs(20))
                .send()
                .await?;
            if r.status().is_redirection() {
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
                current_url = validate_url_ssrf(next_url.as_str()).await?;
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
        let max_chars = args
            .get("max_chars")
            .and_then(|v| v.as_u64())
            .unwrap_or(32_000) as usize;
        let truncated = body.len() > max_chars || hit_byte_cap;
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

    let path = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("provide 'path', 'paths', or 'url'"))?
        .to_string();

    tokio::task::spawn_blocking(move || read_single_file(&path, offset, limit, max_chars, &mode))
        .await?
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

    let content_opt = args
        .get("content")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let dest_opt = args
        .get("destination")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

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

        let dry_run = args_owned
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let default_path = args_owned.get("path").and_then(|v| v.as_str());

        let default_replace_all = args_owned
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Build list of (PathBuf, old_string, new_string, expected_replacements, replace_all)
        let mut ops: Vec<(PathBuf, String, String, usize, bool)> = Vec::new();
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
                let replace_all = edit
                    .get("replace_all")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(default_replace_all);
                ops.push((
                    expand_path(p_str),
                    old_s.to_string(),
                    new_s.to_string(),
                    expected,
                    replace_all,
                ));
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
            ops.push((
                expand_path(p_str),
                old_s.to_string(),
                new_s.to_string(),
                expected,
                default_replace_all,
            ));
        }

        // Validate non-empty old_string and expected_replacements >= 1
        for (idx, (_, old_s, _, expected, replace_all)) in ops.iter().enumerate() {
            if old_s.is_empty() {
                return Err(anyhow!("edit[{idx}] 'old_string' must not be empty"));
            }
            if !*replace_all && *expected == 0 {
                return Err(anyhow!("edit[{idx}] 'expected_replacements' must be >= 1"));
            }
        }

        // Guard-check all target paths before reading or modifying anything
        for (p, _, _, _, _) in &ops {
            if let Some(reason) = guard::check_path_guard(&p.to_string_lossy(), confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
        }

        // Stage all originals & apply all replacements in memory first (all-or-nothing!)
        let mut originals: BTreeMap<PathBuf, String> = BTreeMap::new();
        let mut staged: BTreeMap<PathBuf, String> = BTreeMap::new();

        for (idx, (p, old_s, new_s, expected, replace_all)) in ops.into_iter().enumerate() {
            if !originals.contains_key(&p) {
                let content = fs::read_to_string(&p)
                    .map_err(|e| anyhow!("failed to read {}: {e}", p.display()))?;
                originals.insert(p.clone(), content.clone());
                staged.insert(p.clone(), content);
            }
            let current = staged.get_mut(&p).unwrap();
            let count = current.matches(&old_s).count();
            if replace_all {
                if count == 0 {
                    let hint = closest_line_hint(current, &old_s);
                    return Err(anyhow!(
                        "edit[{idx}] on {} found 0 matches for old_string (replace_all=true){hint}",
                        p.display()
                    ));
                }
                *current = current.replace(&old_s, &new_s);
            } else {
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
        }

        if dry_run {
            let mut diffs = Vec::new();
            for (p, new_content) in &staged {
                let orig = &originals[p];
                let diff = TextDiff::from_lines(orig, new_content)
                    .unified_diff()
                    .context_radius(2)
                    .to_string();
                diffs.push(json!({"path": p.to_string_lossy(), "diff": diff}));
            }
            if diffs.len() == 1 {
                return Ok(json!({
                    "edited": false,
                    "dry_run": true,
                    "path": diffs[0]["path"],
                    "diff": diffs[0]["diff"]
                }));
            } else {
                return Ok(json!({
                    "edited": false,
                    "dry_run": true,
                    "files_modified": diffs.len(),
                    "diffs": diffs
                }));
            }
        }

        let mut written_paths: Vec<&PathBuf> = Vec::new();
        let mut diffs = Vec::new();
        for (p, new_content) in &staged {
            if let Err(write_err) = atomic_write(p, new_content.as_bytes()) {
                for prev in written_paths.iter().rev() {
                    if let Some(orig) = originals.get(*prev) {
                        let _ = atomic_write(prev, orig.as_bytes());
                    }
                }
                return Err(anyhow!(
                    "failed to write {}: {write_err} (restored {} previously written file(s))",
                    p.display(),
                    written_paths.len()
                ));
            }
            written_paths.push(p);
            let orig = &originals[p];
            let diff = TextDiff::from_lines(orig, new_content)
                .unified_diff()
                .context_radius(2)
                .to_string();
            diffs.push(json!({"path": p.to_string_lossy(), "diff": diff}));
        }

        let rb_items: Vec<(PathBuf, String)> = originals
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let rb_id = rb.save(rb_items);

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
    let max_results = args
        .get("max_results")
        .and_then(|v| v.as_u64())
        .unwrap_or(100) as usize;
    let file_glob = args
        .get("glob")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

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

        let glob_matcher: Option<(bool, Regex)> = match &file_glob {
            Some(g) => Some((g.contains('/'), glob_to_regex(g)?)),
            None => None,
        };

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
            if let Some((match_path, ref gre)) = glob_matcher {
                let target = if match_path {
                    p.strip_prefix(&root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string()
                };
                if !gre.is_match(&target) {
                    continue;
                }
            }

            if mode == "files" {
                let s = p.to_string_lossy();
                if re.is_match(&s) {
                    matches.push(json!({"path": s}));
                }
            } else {
                if entry.metadata().map(|m| m.len()).unwrap_or(0) > MAX_SEARCH_FILE_BYTES {
                    continue;
                }
                if let Ok(bytes) = fs::read(p) {
                    if bytes.len() > MAX_SEARCH_FILE_BYTES as usize || bytes.contains(&0) {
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
    include_hidden: bool,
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
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);

        if !include_hidden {
            if name_str.starts_with('.') {
                continue;
            }
            if is_dir
                && matches!(
                    name_str.as_ref(),
                    "target" | "node_modules" | "__pycache__" | ".venv"
                )
            {
                continue;
            }
        }

        let p = entry.path();
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .to_string();
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mode = meta.as_ref().map(format_permissions).unwrap_or_default();

        out.push(json!({
            "path": rel,
            "kind": if is_dir { "dir" } else { "file" },
            "size": size,
            "mode": mode
        }));
        if is_dir && depth > 1 {
            list_dir_recursive(&p, root, depth - 1, max_items, include_hidden, out);
        }
    }
}

pub async fn fs_list(args: &Value) -> Result<Value> {
    let path = expand_path(args.get("path").and_then(|v| v.as_str()).unwrap_or("."));
    let depth = args
        .get("depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(2)
        .min(6) as usize;
    let max_items = args
        .get("max_items")
        .and_then(|v| v.as_u64())
        .unwrap_or(200) as usize;
    let include_hidden = args
        .get("include_hidden")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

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
                "mode": format_permissions(&meta)
            }));
        }
        let mut out = Vec::new();
        list_dir_recursive(&path, &path, depth, max_items, include_hidden, &mut out);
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
    let content_has_crlf = content.contains("\r\n");
    let needle_has_crlf = needle.contains("\r\n");
    let crlf_hint = if content_has_crlf && !needle_has_crlf && needle.contains('\n') {
        " (line-ending mismatch: file uses CRLF \\r\\n while old_string uses LF \\n)"
    } else if !content_has_crlf && needle_has_crlf {
        " (line-ending mismatch: file uses LF \\n while old_string uses CRLF \\r\\n)"
    } else {
        ""
    };

    let first_line = needle.lines().next().unwrap_or(needle).trim();
    if first_line.is_empty() {
        return crlf_hint.to_string();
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
        format!(
            "{crlf_hint} (closest line {best_line_no} [{:.0}% match]: {preview})",
            best_score * 100.0
        )
    } else {
        crlf_hint.to_string()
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

    #[test]
    fn closest_line_hint_detects_crlf_mismatch() {
        let src = "line1\r\nline2\r\n";
        let hint = closest_line_hint(src, "line1\nline2");
        assert!(hint.contains("CRLF"), "expected CRLF hint, got: {hint}");

        let src_lf = "line1\nline2\n";
        let hint_lf = closest_line_hint(src_lf, "line1\r\nline2");
        assert!(
            hint_lf.contains("CRLF"),
            "expected CRLF hint, got: {hint_lf}"
        );
    }

    #[test]
    fn ssrf_ip_blocking() {
        assert!(is_blocked_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ip("10.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("172.16.0.1".parse().unwrap()));
        assert!(is_blocked_ip("192.168.1.1".parse().unwrap()));
        assert!(is_blocked_ip("100.64.0.1".parse().unwrap()));
        assert!(is_blocked_ip("0.0.0.0".parse().unwrap()));
        assert!(is_blocked_ip("224.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("::1".parse().unwrap()));
        assert!(is_blocked_ip("::".parse().unwrap()));
        assert!(is_blocked_ip("fe80::1".parse().unwrap()));
        assert!(is_blocked_ip("fc00::1".parse().unwrap()));
        assert!(is_blocked_ip("ff02::1".parse().unwrap()));
        assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip("::ffff:169.254.169.254".parse().unwrap()));

        assert!(!is_blocked_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_blocked_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_blocked_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn glob_matching_exact_and_wildcards() {
        let rs_re = glob_to_regex("*.rs").unwrap();
        assert!(rs_re.is_match("main.rs"));
        assert!(!rs_re.is_match("foo.rs.bak"));
        assert!(!rs_re.is_match("src/main.rs"));

        let py_re = glob_to_regex("test_*.py").unwrap();
        assert!(py_re.is_match("test_alpha.py"));
        assert!(py_re.is_match("test_.py"));
        assert!(!py_re.is_match("my_test_alpha.py"));
        assert!(!py_re.is_match("test_alpha.py.bak"));

        let brace_re = glob_to_regex("*.{rs,toml}").unwrap();
        assert!(brace_re.is_match("Cargo.toml"));
        assert!(brace_re.is_match("lib.rs"));
        assert!(!brace_re.is_match("lib.rs.orig"));

        let q_re = glob_to_regex("a?.txt").unwrap();
        assert!(q_re.is_match("a1.txt"));
        assert!(!q_re.is_match("a12.txt"));
    }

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

    #[tokio::test]
    async fn fs_edit_dry_run_and_validation() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_edit_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.txt");
        fs::write(&file, "hello world\n").unwrap();

        let store = RollbackStore::new();

        // Empty old_string rejected
        let err_empty = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "",
                "new_string": "x"
            }),
            &store,
        )
        .await
        .unwrap_err();
        assert!(err_empty.to_string().contains("must not be empty"));

        // expected_replacements == 0 rejected
        let err_zero = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "hello",
                "new_string": "hi",
                "expected_replacements": 0
            }),
            &store,
        )
        .await
        .unwrap_err();
        assert!(err_zero.to_string().contains("must be >= 1"));

        // dry_run returns diff without modifying file or saving rollback
        let dry = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "hello",
                "new_string": "hi",
                "dry_run": true
            }),
            &store,
        )
        .await
        .unwrap();
        assert_eq!(dry["edited"], json!(false));
        assert_eq!(dry["dry_run"], json!(true));
        assert!(dry["diff"].as_str().unwrap().contains("-hello world"));
        assert!(dry["diff"].as_str().unwrap().contains("+hi world"));
        assert_eq!(fs::read_to_string(&file).unwrap(), "hello world\n");
        assert_eq!(
            store
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshots
                .len(),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_list_hidden_filtering() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_list_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join(".git/objects")).unwrap();
        fs::create_dir_all(dir.join("target/debug")).unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(dir.join("__pycache__")).unwrap();
        fs::create_dir_all(dir.join(".venv/bin")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join(".env"), "SECRET=1").unwrap();
        fs::write(dir.join("src/main.rs"), "fn main() {}").unwrap();

        let default_res = fs_list(&json!({
            "path": dir.to_string_lossy(),
            "depth": 3
        }))
        .await
        .unwrap();
        let default_paths: Vec<String> = default_res["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["path"].as_str().map(|s| s.to_string()))
            .collect();
        assert!(default_paths.contains(&"src".to_string()));
        assert!(default_paths.contains(&"src/main.rs".to_string()));
        assert!(!default_paths.iter().any(|p| p.contains(".git")));
        assert!(!default_paths.iter().any(|p| p.contains("target")));
        assert!(!default_paths.iter().any(|p| p.contains("node_modules")));
        assert!(!default_paths.iter().any(|p| p.contains("__pycache__")));
        assert!(!default_paths.iter().any(|p| p.contains(".venv")));
        assert!(!default_paths.iter().any(|p| p.contains(".env")));

        let hidden_res = fs_list(&json!({
            "path": dir.to_string_lossy(),
            "depth": 2,
            "include_hidden": true
        }))
        .await
        .unwrap();
        let hidden_paths: Vec<String> = hidden_res["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["path"].as_str().map(|s| s.to_string()))
            .collect();
        assert!(hidden_paths.contains(&".git".to_string()));
        assert!(hidden_paths.contains(&".env".to_string()));
        assert!(hidden_paths.contains(&"target".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_read_outline_and_max_chars_utf8() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_read_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let rs_file = dir.join("sample.rs");
        fs::write(
            &rs_file,
            "use std::io;\n\npub struct Config {\n    x: i32,\n}\n\npub async fn run() {\n    let msg = \"hello 🚀 world\";\n}\n",
        )
        .unwrap();

        let client = reqwest::Client::new();
        let outline = fs_read(
            &json!({
                "path": rs_file.to_string_lossy(),
                "mode": "outline"
            }),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(outline["mode"], json!("outline"));
        assert_eq!(outline["matched_lines"], json!(2));
        let outline_content = outline["content"].as_str().unwrap();
        assert!(outline_content.contains("3: pub struct Config"));
        assert!(outline_content.contains("7: pub async fn run()"));
        assert!(!outline_content.contains("use std::io;"));

        let utf8_file = dir.join("utf8.txt");
        fs::write(&utf8_file, "alpha 🚀🚀🚀 beta\nline2\nline3\n").unwrap();
        let capped = fs_read(
            &json!({
                "path": utf8_file.to_string_lossy(),
                "max_chars": 10
            }),
            &client,
        )
        .await
        .unwrap();
        assert_eq!(capped["truncated"], json!(true));
        let content = capped["content"].as_str().unwrap();
        assert!(content.len() <= 10);
        assert!(content.starts_with("alpha "));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_edit_replace_all_works_and_errors_on_zero() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_rall_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("multi.txt");
        fs::write(&file, "foo bar foo baz foo\n").unwrap();

        let store = RollbackStore::new();
        let res = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "foo",
                "new_string": "qux",
                "replace_all": true
            }),
            &store,
        )
        .await
        .unwrap();
        assert_eq!(res["edited"], json!(true));
        assert_eq!(fs::read_to_string(&file).unwrap(), "qux bar qux baz qux\n");

        let err = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "missing",
                "new_string": "x",
                "replace_all": true
            }),
            &store,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("0 matches"));

        let _ = fs::remove_dir_all(&dir);
    }
}
