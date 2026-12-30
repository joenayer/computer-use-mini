use serde_json::{json, Value};

const DEFAULT_WINDOWS_LIMIT: usize = 50;

fn window_matches_filter(win: &Value, needle_lc: &str) -> bool {
    if let Some(obj) = win.as_object() {
        return [
            "title",
            "name",
            "window_title",
            "app",
            "app_name",
            "appName",
            "application",
            "process_name",
            "processName",
            "process",
            "wm_class",
            "wmClass",
            "class_name",
            "className",
            "executable",
            "exe",
            "bundle_id",
        ]
        .iter()
        .any(|key| {
            obj.get(*key)
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.to_lowercase().contains(needle_lc))
        });
    }
    win.as_str()
        .is_some_and(|s| s.to_lowercase().contains(needle_lc))
}

fn is_plain_text_windows_header(trimmed: &str) -> bool {
    let s = trimmed
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .trim_start();
    if let Some(rest) = s.strip_prefix("Found ") {
        let digits_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(0);
        if digits_end > 0 {
            let after = rest[digits_end..].trim_start();
            return after.starts_with("window");
        }
    }
    false
}

pub(in crate::desktop) fn filter_and_truncate_plain_text_windows(
    annotated: &str,
    filter_lc: Option<&str>,
    limit: usize,
) -> Option<String> {
    let mut header_lines: Vec<&str> = Vec::new();
    let mut window_lines: Vec<&str> = Vec::new();
    let mut hint_lines: Vec<&str> = Vec::new();
    for line in annotated.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("multi_instance_hint:") {
            hint_lines.push(line);
        } else if window_lines.is_empty() && is_plain_text_windows_header(trimmed) {
            header_lines.push(line);
        } else {
            window_lines.push(line);
        }
    }

    let total_windows = window_lines.len();
    let is_filtered = filter_lc.is_some();
    if let Some(needle) = filter_lc {
        window_lines.retain(|line| line.to_lowercase().contains(needle));
    }
    let is_truncated = limit > 0 && window_lines.len() > limit;
    if is_truncated {
        window_lines.truncate(limit);
    }
    if !is_filtered && !is_truncated {
        return None;
    }

    let returned_windows = window_lines.len();
    let mut out: Vec<String> = Vec::new();
    if !is_filtered {
        for h in header_lines {
            out.push(h.to_string());
        }
    }
    out.extend(window_lines.into_iter().map(str::to_string));
    if !is_filtered {
        for h in hint_lines {
            out.push(h.to_string());
        }
    }
    let mut meta = vec![
        format!("total_windows={total_windows}"),
        format!("returned_windows={returned_windows}"),
    ];
    if is_filtered {
        meta.push("filtered=true".to_string());
    }
    if is_truncated {
        meta.push("truncated=true".to_string());
    }
    let suffix = if is_truncated {
        " — pass filter/query or higher limit"
    } else {
        ""
    };
    out.push(format!("[windows: {}{suffix}]", meta.join(", ")));
    Some(out.join("\n"))
}

fn insert_windows_metadata(
    target: &mut serde_json::Map<String, Value>,
    frontmost_summary: Option<Value>,
    multi_apps: serde_json::Map<String, Value>,
    total_windows: usize,
    returned_windows: usize,
    is_filtered: bool,
    is_truncated: bool,
) {
    if let Some(fm) = frontmost_summary {
        target.insert("frontmost_window".into(), fm);
    }
    if !multi_apps.is_empty() {
        target.insert("multi_instance_apps".into(), Value::Object(multi_apps));
    }
    if is_filtered || is_truncated {
        target.insert("total_windows".into(), json!(total_windows));
        target.insert("returned_windows".into(), json!(returned_windows));
        if is_filtered {
            target.insert("filtered".into(), json!(true));
        }
        if is_truncated {
            target.insert("truncated".into(), json!(true));
        }
    }
}

#[cfg(test)]
pub(in crate::desktop) fn annotate_windows_result(res: Value) -> Value {
    filter_and_annotate_windows_result(res, None, None)
}

pub(in crate::desktop) fn filter_and_annotate_windows_result(
    mut res: Value,
    filter: Option<&str>,
    limit: Option<usize>,
) -> Value {
    if super::is_mcp_tool_error(&res) {
        return res;
    }
    let filter_lc = filter
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let effective_limit = limit.unwrap_or(DEFAULT_WINDOWS_LIMIT);
    let structured_snapshot = res.get("structuredContent").cloned();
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
        let Ok(mut parsed) = serde_json::from_str::<Value>(text) else {
            let annotated = super::super::observe::annotate_plain_text_windows(
                text,
                structured_snapshot.as_ref(),
            );
            let final_text = filter_and_truncate_plain_text_windows(
                &annotated,
                filter_lc.as_deref(),
                effective_limit,
            )
            .unwrap_or(annotated);
            if final_text != text {
                block["text"] = Value::String(final_text);
                if let Some(obj) = res.as_object_mut() {
                    obj.remove("structuredContent");
                }
            }
            return res;
        };
        let is_top_array = parsed.is_array();
        let windows_slice: Option<&mut Vec<Value>> = if is_top_array {
            parsed.as_array_mut()
        } else {
            parsed.get_mut("windows").and_then(|w| w.as_array_mut())
        };
        let Some(windows) = windows_slice else {
            return res;
        };

        let total_windows = windows.len();

        // Track distinct PIDs per app name (case-insensitive) for multi-instance disambiguation.
        let mut app_pids: std::collections::BTreeMap<String, Vec<u64>> =
            std::collections::BTreeMap::new();
        for win in windows.iter() {
            let app = super::window_app_name(win);
            let pid = win.get("pid").and_then(|v| v.as_u64());
            if let (Some(app_name), Some(p)) = (app, pid) {
                let entry = app_pids.entry(app_name.to_lowercase()).or_default();
                if !entry.contains(&p) {
                    entry.push(p);
                }
            }
        }

        let mut frontmost_summary: Option<Value> = None;
        for win in windows.iter_mut() {
            let is_active = super::is_window_active(win);
            let app_opt = super::window_app_name(win).map(str::to_string);
            let Some(obj) = win.as_object_mut() else {
                continue;
            };
            if is_active {
                obj.insert("frontmost".into(), json!(true));
                if frontmost_summary.is_none() {
                    frontmost_summary = Some(json!({
                        "pid": obj.get("pid").cloned().unwrap_or(Value::Null),
                        "window_id": obj.get("window_id").cloned().unwrap_or(Value::Null),
                        "app": app_opt.as_deref().map(|s| json!(s)).unwrap_or(Value::Null),
                        "title": obj.get("title").cloned().unwrap_or(Value::Null),
                    }));
                }
            }
            let pid_opt = obj.get("pid").and_then(|v| v.as_u64());
            if let (Some(app_name), Some(pid)) = (app_opt, pid_opt) {
                if app_pids
                    .get(&app_name.to_lowercase())
                    .is_some_and(|pids| pids.len() > 1)
                {
                    obj.insert(
                        "multi_instance_hint".into(),
                        json!(format!(
                            "multiple instances of '{app_name}' running; target by pid={pid}"
                        )),
                    );
                }
            }
        }

        let is_filtered = filter_lc.is_some();
        if let Some(ref f) = filter_lc {
            windows.retain(|win| window_matches_filter(win, f));
        }
        let is_truncated = effective_limit > 0 && windows.len() > effective_limit;
        if is_truncated {
            windows.truncate(effective_limit);
        }
        let returned_windows = windows.len();

        let multi_apps: serde_json::Map<String, Value> = app_pids
            .into_iter()
            .filter(|(_, pids)| pids.len() > 1)
            .map(|(app, pids)| (app, json!(pids)))
            .collect();

        if is_top_array {
            let mut wrapper = serde_json::Map::new();
            wrapper.insert("windows".into(), parsed);
            insert_windows_metadata(
                &mut wrapper,
                frontmost_summary,
                multi_apps,
                total_windows,
                returned_windows,
                is_filtered,
                is_truncated,
            );
            block["text"] = Value::String(Value::Object(wrapper).to_string());
        } else {
            if let Some(obj) = parsed.as_object_mut() {
                insert_windows_metadata(
                    obj,
                    frontmost_summary,
                    multi_apps,
                    total_windows,
                    returned_windows,
                    is_filtered,
                    is_truncated,
                );
            }
            block["text"] = Value::String(parsed.to_string());
        }
        if let Some(obj) = res.as_object_mut() {
            obj.remove("structuredContent");
        }
        return res;
    }
    res
}
