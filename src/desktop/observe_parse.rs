use super::super::window_select::{
    extract_windows_array, is_mcp_tool_error, is_window_active, window_app_name,
};
use serde_json::{json, Value};

fn normalize_window_id(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn is_word_boundary_before(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    s[..idx]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
}

fn token_matches_after_prefix(line: &str, prefix: &str, target: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let mut offset = 0usize;
    while let Some(rel_idx) = line[offset..].find(prefix) {
        let abs_idx = offset + rel_idx;
        let after_idx = abs_idx + prefix.len();
        if is_word_boundary_before(line, abs_idx) {
            if let Some(tail) = line[after_idx..].strip_prefix(target) {
                let next_ok = tail
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
                if next_ok {
                    return true;
                }
            }
        }
        offset = after_idx;
    }
    false
}

pub(in crate::desktop) fn find_pid_for_window_id(
    payload: &Value,
    target_window_id: &Value,
) -> Option<u64> {
    let target = normalize_window_id(target_window_id)?;
    if let Some(windows) = extract_windows_array(payload) {
        for win in &windows {
            let wid_match = ["window_id", "windowId", "id", "hwnd"]
                .iter()
                .filter_map(|k| win.get(*k))
                .filter_map(normalize_window_id)
                .any(|cand| cand == target);
            if wid_match {
                let pid = win
                    .get("pid")
                    .or_else(|| win.get("process_id"))
                    .or_else(|| win.get("processId"))
                    .and_then(|v| v.as_u64())
                    .filter(|&p| p > 0);
                if pid.is_some() {
                    return pid;
                }
            }
        }
    }
    if let Some(arr) = payload.get("content").and_then(|c| c.as_array()) {
        for block in arr {
            if let Some(text) = block.get("text").and_then(|t| t.as_str()) {
                for line in text.lines() {
                    let matched = token_matches_after_prefix(line, "window_id=", &target)
                        || token_matches_after_prefix(line, "window_id: ", &target);
                    if matched {
                        if let Some(pid) = extract_pid_from_line(line).filter(|&p| p > 0) {
                            return Some(pid);
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_pid_from_line(line: &str) -> Option<u64> {
    let lower = line.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find("pid") {
        let abs = offset + pos;
        let after = abs + 3;
        if is_word_boundary_before(&lower, abs) {
            let rest = &line[after..];
            let trimmed = rest.trim_start();
            let digits_src = if let Some(r) = trimmed
                .strip_prefix('=')
                .or_else(|| trimmed.strip_prefix(':'))
            {
                r.trim_start()
            } else if rest.starts_with(char::is_whitespace) {
                trimmed
            } else {
                ""
            };
            let digits: String = digits_src
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                if let Ok(pid) = digits.parse::<u64>() {
                    return Some(pid);
                }
            }
        }
        offset = after;
    }
    // Fallback: leading `[1234]` or `1234 |`
    let trimmed = line.trim_start();
    if let Some(inner) = trimmed.strip_prefix('[') {
        let digits: String = inner.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() && inner[digits.len()..].starts_with(']') {
            if let Ok(pid) = digits.parse::<u64>() {
                return Some(pid);
            }
        }
    }
    if let Some((first, _)) = trimmed.split_once('|') {
        let first = first.trim();
        if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(pid) = first.parse::<u64>() {
                return Some(pid);
            }
        }
    }
    None
}

fn parse_kv_value(rest: &str) -> Option<String> {
    let trimmed = rest.trim_start();
    if let Some(after_q) = trimmed.strip_prefix('"') {
        let end = after_q.find('"')?;
        let val = after_q[..end].trim();
        return (!val.is_empty()).then(|| val.to_string());
    }
    if let Some(after_q) = trimmed.strip_prefix('\'') {
        let end = after_q.find('\'')?;
        let val = after_q[..end].trim();
        return (!val.is_empty()).then(|| val.to_string());
    }
    let end = trimmed
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ']' | '|'))
        .unwrap_or(trimmed.len());
    let val = trimmed[..end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn extract_app_from_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for key in [
        "app_name",
        "app",
        "process_name",
        "process",
        "executable",
        "exe",
    ] {
        let mut offset = 0usize;
        while let Some(pos) = lower[offset..].find(key) {
            let abs = offset + pos;
            let after = abs + key.len();
            if is_word_boundary_before(&lower, abs) {
                let rest = &line[after..];
                let rest_trim = rest.trim_start();
                if let Some(val_part) = rest_trim
                    .strip_prefix('=')
                    .or_else(|| rest_trim.strip_prefix(':'))
                {
                    if let Some(val) = parse_kv_value(val_part) {
                        return Some(val);
                    }
                }
            }
            offset = after;
        }
    }

    // Look for an explicit `.exe` token
    for raw_tok in line.split_whitespace() {
        let cleaned = raw_tok.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ':' | ';')
        });
        if cleaned.to_ascii_lowercase().ends_with(".exe") && cleaned.len() > 4 {
            return Some(cleaned.to_string());
        }
    }

    // Pipe-delimited format: e.g. `1001 | notepad | Draft 1 | active`
    let cols: Vec<&str> = line.split('|').map(str::trim).collect();
    if cols.len() >= 3 {
        let cand = cols[1].trim_matches(|c: char| matches!(c, '"' | '\''));
        if !cand.is_empty() && !cand.chars().all(|c| c.is_ascii_digit()) && !cand.contains('=') {
            return Some(cand.to_string());
        }
    }

    // Prefix before `(pid` or `[pid`, e.g. `- notepad (pid 1001): "Draft 1"`
    if let Some(idx) = lower.find("(pid").or_else(|| lower.find("[pid")) {
        let prefix = line[..idx]
            .trim()
            .trim_start_matches(['-', '*', '•'])
            .trim();
        if !prefix.is_empty() && !prefix.contains('=') {
            return Some(prefix.to_string());
        }
    }

    None
}

fn line_looks_active(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if [
        "[frontmost]",
        "[active]",
        "[focused]",
        "[foreground]",
        "(frontmost)",
        "(active)",
        "(focused)",
        "(foreground)",
        "active=true",
        "is_active=true",
        "focused=true",
        "is_focused=true",
        "frontmost=true",
        "is_frontmost=true",
        "foreground=true",
        "active: true",
        "focused: true",
        "frontmost: true",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return true;
    }
    for seg in lower.split('|') {
        if matches!(
            seg.trim(),
            "active" | "focused" | "frontmost" | "foreground"
        ) {
            return true;
        }
    }
    false
}

pub(in crate::desktop) fn annotate_plain_text_windows(
    text: &str,
    structured: Option<&Value>,
) -> String {
    let mut active_pids: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut pid_to_app: std::collections::HashMap<u64, String> = std::collections::HashMap::new();

    if let Some(s) = structured {
        if let Some(wins) = extract_windows_array(s) {
            for win in &wins {
                let pid = win.get("pid").and_then(|v| v.as_u64());
                let app = window_app_name(win);
                let is_active = is_window_active(win);
                if let Some(p) = pid {
                    if is_active {
                        active_pids.insert(p);
                    }
                    if let Some(a) = app {
                        pid_to_app.entry(p).or_insert_with(|| a.to_string());
                    }
                }
            }
        }
    }

    // Track (display_app_name, window_count, distinct_pids) per lowercase app name.
    let mut app_instances: std::collections::BTreeMap<String, (String, usize, Vec<u64>)> =
        std::collections::BTreeMap::new();
    let mut out_lines: Vec<String> = Vec::new();
    let mut already_has_hint = false;

    for line in text.lines() {
        if line.trim_start().starts_with("multi_instance_hint:") {
            already_has_hint = true;
            out_lines.push(line.to_string());
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out_lines.push(line.to_string());
            continue;
        }

        let pid = extract_pid_from_line(line);
        let app =
            extract_app_from_line(line).or_else(|| pid.and_then(|p| pid_to_app.get(&p).cloned()));
        let is_active = line_looks_active(line) || pid.is_some_and(|p| active_pids.contains(&p));

        if let Some(app_name) = app {
            let entry = app_instances
                .entry(app_name.to_ascii_lowercase())
                .or_insert_with(|| (app_name.clone(), 0, Vec::new()));
            entry.1 += 1;
            if let Some(p) = pid {
                if !entry.2.contains(&p) {
                    entry.2.push(p);
                }
            }
        }

        if is_active && !line.contains("[FRONTMOST]") {
            out_lines.push(format!("{line} [FRONTMOST]"));
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !already_has_hint {
        for (_lc, (display_app, count, pids)) in app_instances {
            if count > 1 || pids.len() > 1 {
                if pids.is_empty() {
                    out_lines.push(format!(
                        "multi_instance_hint: multiple windows share app '{display_app}' — pass pid or window_id to target the intended window."
                    ));
                } else {
                    let pid_list = pids
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    out_lines.push(format!(
                        "multi_instance_hint: multiple windows share app '{display_app}' (pids: {pid_list}) — pass pid or window_id to target the intended window."
                    ));
                }
            }
        }
    }

    out_lines.join("\n")
}

pub(in crate::desktop) fn filter_apps_result(
    mut res: Value,
    filter: Option<&str>,
    limit: usize,
) -> Value {
    if is_mcp_tool_error(&res) {
        return res;
    }
    let filter_lc = filter
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let content_arr = match res.get_mut("content").and_then(|c| c.as_array_mut()) {
        Some(arr) => arr,
        None => return res,
    };
    for block in content_arr.iter_mut() {
        if block.get("type").and_then(|t| t.as_str()) != Some("text") {
            continue;
        }
        let Some(text) = block.get("text").and_then(|t| t.as_str()) else {
            continue;
        };
        if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
            if let Some(arr) = parsed.as_array_mut() {
                if let Some(ref f) = filter_lc {
                    arr.retain(|item| item.to_string().to_lowercase().contains(f));
                }
                let total_matched = arr.len();
                if limit > 0 && arr.len() > limit {
                    arr.truncate(limit);
                }
                let out = json!({
                    "apps": arr,
                    "total_matched": total_matched,
                    "returned": arr.len(),
                    "truncated": arr.len() < total_matched
                });
                block["text"] = Value::String(out.to_string());
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
                return res;
            }
            if let Some(apps_arr) = parsed.get_mut("apps").and_then(|a| a.as_array_mut()) {
                if let Some(ref f) = filter_lc {
                    apps_arr.retain(|item| item.to_string().to_lowercase().contains(f));
                }
                let total_matched = apps_arr.len();
                if limit > 0 && apps_arr.len() > limit {
                    apps_arr.truncate(limit);
                }
                let returned = apps_arr.len();
                parsed["total_matched"] = json!(total_matched);
                parsed["returned"] = json!(returned);
                parsed["truncated"] = json!(returned < total_matched);
                block["text"] = Value::String(parsed.to_string());
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
                return res;
            }
        } else {
            let mut lines: Vec<&str> = text.lines().collect();
            if let Some(ref f) = filter_lc {
                lines.retain(|l| l.to_lowercase().contains(f));
            }
            let total_matched = lines.len();
            if limit > 0 && lines.len() > limit {
                lines.truncate(limit);
                lines.push("... (truncated; pass filter or higher limit)");
            }
            if filter_lc.is_some() || (limit > 0 && total_matched > limit) {
                block["text"] = Value::String(lines.join("\n"));
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
            }
            return res;
        }
    }
    res
}
