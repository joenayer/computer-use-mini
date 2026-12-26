//! Desktop action high-risk classifier extracted from `confirm_gate_classifier.rs`
//! to keep each classifier module cleanly focused and well under the 1,000-LOC ceiling.

use super::classifier::preview_text;
use serde_json::Value;

fn is_modifier_key(k: &str) -> bool {
    matches!(
        k,
        "alt"
            | "opt"
            | "option"
            | "ctrl"
            | "control"
            | "shift"
            | "cmd"
            | "command"
            | "meta"
            | "super"
            | "win"
            | "windows"
    )
}

pub(super) fn is_destructive_desktop_action(raw_step: &Value) -> Option<String> {
    let normalized = crate::desktop::normalize_step(raw_step);
    let step = &normalized;
    let action = step
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if action == "kill_app" {
        let target = step
            .get("app")
            .or_else(|| step.get("name"))
            .or_else(|| step.get("title"))
            .and_then(Value::as_str)
            .map(preview_text)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "target".to_string());
        return Some(format!("kill_app ({target})"));
    }
    if !matches!(
        action.as_str(),
        "press_key" | "key_combo" | "hotkey" | "key"
    ) {
        return None;
    }

    let mut mods: Vec<String> = step
        .get("modifiers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|m| m.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let mut base_keys: Vec<String> = Vec::new();

    if let Some(keys_arr) = step.get("keys").and_then(Value::as_array) {
        for item in keys_arr {
            if let Some(s) = item.as_str() {
                let k = s.trim().to_ascii_lowercase();
                if k.is_empty() {
                    continue;
                }
                if is_modifier_key(&k) {
                    mods.push(k);
                } else {
                    base_keys.push(k);
                }
            }
        }
    }

    if let Some(raw_key) = step
        .get("key")
        .or_else(|| step.get("keys"))
        .or_else(|| step.get("combo"))
        .and_then(Value::as_str)
    {
        let key = raw_key.trim().to_ascii_lowercase();
        if key.contains('+') {
            let parts: Vec<&str> = key
                .split('+')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            if let Some((last, prefix)) = parts.split_last() {
                base_keys.push((*last).to_string());
                for p in prefix {
                    mods.push((*p).to_string());
                }
            }
        } else if !key.is_empty() {
            base_keys.push(key);
        }
    }

    let has_alt = mods
        .iter()
        .any(|m| matches!(m.as_str(), "alt" | "opt" | "option"));
    let has_ctrl = mods
        .iter()
        .any(|m| matches!(m.as_str(), "ctrl" | "control"));
    let has_shift = mods.iter().any(|m| m == "shift");
    let has_meta = mods.iter().any(|m| {
        matches!(
            m.as_str(),
            "cmd" | "command" | "meta" | "super" | "win" | "windows"
        )
    });

    for base_key in &base_keys {
        if has_alt && base_key == "f4" {
            return Some("Alt+F4 (close window)".to_string());
        }
        if has_meta && base_key == "q" {
            return Some("Cmd/Super+Q (quit application)".to_string());
        }
        if has_ctrl && has_alt && matches!(base_key.as_str(), "delete" | "del") {
            return Some("Ctrl+Alt+Delete (system interrupt)".to_string());
        }
        if has_shift && matches!(base_key.as_str(), "delete" | "del") {
            return Some("Shift+Delete (permanent delete)".to_string());
        }
    }
    None
}
