use super::truncate_utf8_chars;
use anyhow::{anyhow, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) const MAX_IMAGE_BYTES: u64 = 50 * 1024 * 1024;
pub(super) const MAX_OFFICE_XML_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn paginate_extracted_text(
    path: &Path,
    doc_type: &str,
    text: &str,
    offset: i64,
    limit: usize,
    max_chars: usize,
) -> Value {
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let start = if offset < 0 {
        total.saturating_sub(offset.unsigned_abs().min(usize::MAX as u64) as usize)
    } else {
        (offset as usize).min(total)
    };
    let end = start.saturating_add(limit).min(total);
    let joined = lines[start..end].join("\n");
    let (content, char_trunc) = truncate_utf8_chars(&joined, max_chars);
    let truncated = end < total || char_trunc;
    let mut res = json!({
        "path": path.to_string_lossy(),
        "type": doc_type,
        "total_lines": total,
        "start_line": start,
        "end_line": end,
        "truncated": truncated,
        "content": content
    });
    if end < total {
        res["next_offset"] = json!(end);
    }
    res
}

pub(super) fn read_image_file(path: &Path, ext: &str) -> Result<Value> {
    read_image_file_bounded(path, ext, MAX_IMAGE_BYTES)
}

pub(super) fn read_image_file_bounded(path: &Path, ext: &str, max_bytes: u64) -> Result<Value> {
    let (file, _) = super::open_regular_file_nonblocking(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(anyhow!(
            "image file too large (>{max_bytes} bytes, max {max_bytes} bytes): {}",
            path.display()
        ));
    }
    let mime = match ext {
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
    Ok(json!({
        "content": [
            {"type": "text", "text": meta.to_string()},
            {"type": "image", "data": b64, "mimeType": mime}
        ],
        "isError": false
    }))
}

pub(super) fn safe_cli_path(path: &Path) -> PathBuf {
    if path.is_relative() && path.to_string_lossy().starts_with('-') {
        PathBuf::from(".").join(path)
    } else {
        path.to_path_buf()
    }
}

pub(super) fn read_pdf_file(
    path: &Path,
    offset: i64,
    limit: usize,
    max_chars: usize,
) -> Result<Value> {
    let cli_path = safe_cli_path(path);
    let mut cmd = Command::new("pdftotext");
    cmd.arg("-layout").arg(&cli_path).arg("-");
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
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(paginate_extracted_text(
        path, "pdf_text", &text, offset, limit, max_chars,
    ))
}

pub(super) fn read_office_file(
    path: &Path,
    ext: &str,
    offset: i64,
    limit: usize,
    max_chars: usize,
) -> Result<Value> {
    let text = extract_office_text_bounded(path, ext, MAX_OFFICE_XML_BYTES)?;
    Ok(paginate_extracted_text(
        path, ext, &text, offset, limit, max_chars,
    ))
}

pub(super) fn extract_office_text_bounded(
    path: &Path,
    ext: &str,
    max_xml_bytes: usize,
) -> Result<String> {
    let py_script = if ext == "docx" {
        r#"import sys, zipfile, xml.etree.ElementTree as ET
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
max_bytes = int(sys.argv[2])
def read_capped(z, name, budget):
    with z.open(name) as f:
        data = f.read(budget + 1)
    if len(data) > budget:
        raise ValueError(f"office XML exceeds maximum of {max_bytes} bytes")
    low = data.lower()
    if b'<!doctype' in low or b'<!entity' in low:
        raise ValueError("office XML DTD/entity declarations are not allowed")
    return data
with zipfile.ZipFile(sys.argv[1]) as z:
    xml_data = read_capped(z, 'word/document.xml', max_bytes)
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
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
max_bytes = int(sys.argv[2])
budget = max_bytes
def read_capped(z, name):
    global budget
    with z.open(name) as f:
        data = f.read(budget + 1)
    if len(data) > budget:
        raise ValueError(f"office XML exceeds maximum of {max_bytes} bytes")
    low = data.lower()
    if b'<!doctype' in low or b'<!entity' in low:
        raise ValueError("office XML DTD/entity declarations are not allowed")
    budget -= len(data)
    return data
with zipfile.ZipFile(sys.argv[1]) as z:
    shared = []
    if 'xl/sharedStrings.xml' in z.namelist():
        sr = ET.fromstring(read_capped(z, 'xl/sharedStrings.xml'))
        for si in sr.findall('.//{*}si'):
            shared.append(''.join(t.text or '' for t in si.findall('.//{*}t')))
    sheets = sorted(n for n in z.namelist() if n.startswith('xl/worksheets/sheet') and n.endswith('.xml'))
    out = {}
    for sh in sheets[:10]:
        root = ET.fromstring(read_capped(z, sh))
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

    let max_arg = max_xml_bytes.to_string();
    let mut last_err = None;
    for &py in candidates {
        let mut cmd = Command::new(py);
        cmd.arg("-I")
            .arg("-c")
            .arg(py_script)
            .arg(path)
            .arg(&max_arg);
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
