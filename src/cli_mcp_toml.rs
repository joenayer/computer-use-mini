//! Zero-clobber TOML configuration helpers for Codex (`~/.codex/config.toml`).

use super::McpClient;
use anyhow::{bail, Result};
use std::path::Path;

pub(crate) fn is_toml_target(client: McpClient, target: &Path) -> bool {
    client.is_toml_config()
        || target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
}

fn toml_section_header(server_name: &str) -> String {
    let bare_ok = !server_name.is_empty()
        && server_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if bare_ok {
        format!("[mcp_servers.{server_name}]")
    } else {
        let escaped = toml_escape_basic_string(server_name);
        format!("[mcp_servers.\"{escaped}\"]")
    }
}

fn validate_toml_server_name(server_name: &str) -> Result<()> {
    if server_name.trim().is_empty() || server_name.chars().any(char::is_control) {
        bail!("invalid TOML MCP server name: must be non-empty and contain no control characters");
    }
    Ok(())
}

fn toml_escape_basic_string(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for c in val.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn find_closing_bracket(s: &str, double: bool) -> Option<usize> {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_basic {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_basic = false;
            }
        } else if in_literal {
            if b == b'\'' {
                in_literal = false;
            }
        } else {
            match b {
                b'"' => in_basic = true,
                b'\'' => in_literal = true,
                b'#' => return None,
                b']' if double && i + 1 < bytes.len() && bytes[i + 1] == b']' => return Some(i),
                b']' if !double => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_closing_double_bracket(s: &str) -> Option<usize> {
    find_closing_bracket(s, true)
}

fn find_closing_single_bracket(s: &str) -> Option<usize> {
    find_closing_bracket(s, false)
}

fn is_toml_table_boundary(line: &str) -> bool {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("[[") {
        if let Some(end) = find_closing_double_bracket(rest) {
            let inner = rest[..end].trim();
            let trailing = rest[end + 2..].trim();
            return !inner.is_empty() && (trailing.is_empty() || trailing.starts_with('#'));
        }
        return false;
    }
    parse_toml_header_name(trimmed).is_some()
}

pub(super) fn parse_toml_header_name(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') || trimmed.starts_with("[[") {
        return None;
    }
    let rest = &trimmed[1..];
    let end = find_closing_single_bracket(rest)?;
    let inner = rest[..end].trim();
    if inner.is_empty() {
        return None;
    }
    let trailing = rest[end + 1..].trim();
    if !trailing.is_empty() && !trailing.starts_with('#') {
        return None;
    }
    Some(trimmed[..=end + 1].trim())
}

pub(crate) fn validate_toml_basic(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.starts_with('{') || trimmed.starts_with("{\"") {
        bail!("file appears to be JSON rather than TOML");
    }
    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            if !t.contains(']') {
                bail!("invalid TOML table header on line {}", idx + 1);
            }
            continue;
        }
        // Allow key = value lines or multiline array/string continuations
        if t.contains('=')
            || t.starts_with('"')
            || t.starts_with('\'')
            || t.starts_with(']')
            || t.starts_with('}')
        {
            continue;
        }
        bail!("invalid TOML syntax on line {}", idx + 1);
    }
    Ok(())
}

fn section_matches_codex_server(header: &str, server_name: &str) -> bool {
    let canonical = toml_section_header(server_name);
    if header == canonical {
        return true;
    }
    let escaped = toml_escape_basic_string(server_name);
    if header == format!("[mcp_servers.\"{escaped}\"]") {
        return true;
    }
    !server_name.contains('\'') && header == format!("[mcp_servers.'{server_name}']")
}

pub(crate) fn merge_codex_toml(
    existing: Option<&str>,
    server_name: &str,
    url: &str,
) -> Result<(String, bool)> {
    validate_toml_server_name(server_name)?;
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!(
            "invalid TOML MCP server url: must be non-empty and contain no whitespace or control characters"
        );
    }
    let raw = existing.unwrap_or("");
    validate_toml_basic(raw)?;
    let header = toml_section_header(server_name);
    let desired_url_line = format!("url = \"{}\"", toml_escape_basic_string(url));

    if raw.trim().is_empty() {
        return Ok((format!("{header}\n{desired_url_line}\n"), true));
    }

    let lines: Vec<&str> = raw.lines().collect();
    let mut section_start: Option<usize> = None;
    let mut section_end: usize = lines.len();

    for (idx, line) in lines.iter().enumerate() {
        if section_start.is_some() {
            if is_toml_table_boundary(line) {
                section_end = idx;
                break;
            }
        } else if let Some(h) = parse_toml_header_name(line) {
            if section_matches_codex_server(h, server_name) {
                section_start = Some(idx);
            }
        }
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + 3);
    if let Some(start) = section_start {
        for line in &lines[..=start] {
            out_lines.push((*line).to_string());
        }
        let mut replaced_url = false;
        let mut changed = false;
        for line in &lines[start + 1..section_end] {
            let t = line.trim();
            if !replaced_url && t.starts_with("url") && t[3..].trim_start().starts_with('=') {
                if t != desired_url_line {
                    changed = true;
                }
                out_lines.push(desired_url_line.clone());
                replaced_url = true;
            } else {
                out_lines.push((*line).to_string());
            }
        }
        if !replaced_url {
            let mut trailing_blanks = Vec::new();
            while out_lines.len() > start + 1
                && out_lines.last().is_some_and(|l| l.trim().is_empty())
            {
                if let Some(blank) = out_lines.pop() {
                    trailing_blanks.push(blank);
                }
            }
            out_lines.push(desired_url_line);
            for blank in trailing_blanks.into_iter().rev() {
                out_lines.push(blank);
            }
            changed = true;
        }
        for line in &lines[section_end..] {
            out_lines.push((*line).to_string());
        }
        let mut rendered = out_lines.join("\n");
        rendered.push('\n');
        Ok((rendered, changed))
    } else {
        for line in &lines {
            out_lines.push((*line).to_string());
        }
        if out_lines.last().is_some_and(|l| !l.trim().is_empty()) {
            out_lines.push(String::new());
        }
        out_lines.push(header);
        out_lines.push(desired_url_line);
        let mut rendered = out_lines.join("\n");
        rendered.push('\n');
        Ok((rendered, true))
    }
}

pub(crate) fn remove_codex_toml(
    existing: Option<&str>,
    server_name: &str,
) -> Result<(String, bool)> {
    validate_toml_server_name(server_name)?;
    let Some(raw) = existing else {
        return Ok((String::new(), false));
    };
    if raw.trim().is_empty() {
        return Ok((String::new(), false));
    }
    validate_toml_basic(raw)?;
    let lines: Vec<&str> = raw.lines().collect();
    let mut section_start: Option<usize> = None;
    let mut section_end: usize = lines.len();

    for (idx, line) in lines.iter().enumerate() {
        if section_start.is_some() {
            if is_toml_table_boundary(line) {
                section_end = idx;
                break;
            }
        } else if let Some(h) = parse_toml_header_name(line) {
            if section_matches_codex_server(h, server_name) {
                section_start = Some(idx);
            }
        }
    }

    let Some(start) = section_start else {
        return Ok((raw.to_string(), false));
    };

    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
    let mut trim_before = start;
    while trim_before > 0 && lines[trim_before - 1].trim().is_empty() && section_end == lines.len()
    {
        trim_before -= 1;
    }
    for line in &lines[..trim_before] {
        out_lines.push((*line).to_string());
    }
    for line in &lines[section_end..] {
        out_lines.push((*line).to_string());
    }
    let mut rendered = out_lines.join("\n");
    if !rendered.is_empty() && !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    Ok((rendered, true))
}

pub(crate) fn inspect_toml_config(raw: &str, server_name: &str) -> Result<bool> {
    validate_toml_server_name(server_name)?;
    validate_toml_basic(raw)?;
    Ok(raw
        .lines()
        .filter_map(parse_toml_header_name)
        .any(|h| section_matches_codex_server(h, server_name)))
}
