use super::expand_path;
use anyhow::{anyhow, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Command;

const MAX_IMAGE_BYTES: u64 = 50 * 1024 * 1024;
const MAX_TAIL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STREAM_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_URL_BYTES: usize = 5 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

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
    #[cfg(windows)]
    let candidates: &[&str] = &["python", "python3"];
    #[cfg(not(windows))]
    let candidates: &[&str] = &["python3"];

    let mut last_err = None;
    for &py in candidates {
        let mut cmd = Command::new(py);
        cmd.arg("-c").arg(py_script).arg(path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.output() {
            Ok(out) if out.status.success() => {
                return Ok(String::from_utf8_lossy(&out.stdout).to_string());
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                last_err = Some(anyhow!("failed to extract .{ext} ({py}): {err}"));
            }
            Err(e) => {
                last_err = Some(anyhow!("failed to spawn {py} for .{ext}: {e}"));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to extract .{ext}")))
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
        let mut cmd = Command::new("pdftotext");
        cmd.arg("-layout").arg(&path).arg("-");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd.output()?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
