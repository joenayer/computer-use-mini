use serde_json::Value;
use std::borrow::Cow;

pub fn strip_url_query(u: &str) -> Cow<'_, str> {
    let base = u.split(['?', '#']).next().unwrap_or(u);
    if let Some(scheme_pos) = base.find("://") {
        let authority_start = scheme_pos + 3;
        let after_scheme = &base[authority_start..];
        let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            return Cow::Owned(format!(
                "{}{}",
                &base[..authority_start],
                &after_scheme[at_pos + 1..]
            ));
        }
    }
    Cow::Borrowed(base)
}

pub fn summarize_handoff_outcome(response: &Value) -> Option<&'static str> {
    match response.get("status")?.as_str()? {
        "resolved" => Some("ask_user resolved"),
        "cancelled" => Some("ask_user cancelled"),
        "timeout" => Some("ask_user timeout"),
        _ => None,
    }
}

pub fn summarize_tool_call(
    name: &str,
    args: &Value,
    blocked: bool,
    reason_or_err: Option<&str>,
) -> String {
    if blocked {
        let r = reason_or_err.unwrap_or("blocked");
        return format!("blocked: {r}");
    }
    if let Some(err) = reason_or_err {
        return format!("error: {err}");
    }
    match name {
        "shell_exec" => {
            let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let first_word = cmd.split_whitespace().next().unwrap_or("cmd");
            let sudo = args.get("sudo").and_then(|v| v.as_bool()).unwrap_or(false);
            if sudo {
                format!("sudo {first_word}")
            } else {
                first_word.to_string()
            }
        }
        "pty_start" => {
            let cmd = args
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("shell");
            let first = cmd.split_whitespace().next().unwrap_or("shell");
            format!("start {first}")
        }
        "pty_io" => {
            let sid = args
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Some(sig) = args.get("signal").and_then(|v| v.as_str()) {
                format!("{sid} signal={sig}")
            } else if args.get("input").and_then(|v| v.as_str()).is_some() {
                format!("{sid} write+read")
            } else {
                format!("{sid} read")
            }
        }
        "pty_manage" => {
            let act = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            if let Some(sid) = args.get("session_id").and_then(|v| v.as_str()) {
                format!("{act} {sid}")
            } else if let Some(pid) = args.get("pid").and_then(|v| v.as_u64()) {
                format!("{act} pid={pid}")
            } else {
                act.to_string()
            }
        }
        "fs_read" => {
            if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                p.to_string()
            } else if let Some(arr) = args.get("paths").and_then(|v| v.as_array()) {
                format!("{} paths", arr.len())
            } else if let Some(u) = args.get("url").and_then(|v| v.as_str()) {
                format!("url {}", strip_url_query(u))
            } else {
                "read".to_string()
            }
        }
        "fs_write" => {
            let act = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("write");
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            format!("{act} {p}")
        }
        "fs_edit" => {
            if let Some(rb) = args.get("rollback_id").and_then(|v| v.as_str()) {
                format!("rollback {rb}")
            } else if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                p.to_string()
            } else if let Some(edits) = args.get("edits").and_then(|v| v.as_array()) {
                format!("{} edits", edits.len())
            } else {
                "edit".to_string()
            }
        }
        "fs_search" => {
            let mode = args
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("content");
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            format!("{mode} in {p}")
        }
        "fs_list" => args
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or(".")
            .to_string(),
        "browser_tabs" => {
            let act = args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            if let Some(u) = args.get("url").and_then(|v| v.as_str()) {
                format!("{act} {}", strip_url_query(u))
            } else {
                act.to_string()
            }
        }
        "browser_snapshot" => args
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("semantic")
            .to_string(),
        "browser_act" => {
            if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
                format!("{} steps", steps.len())
            } else {
                args.get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("act")
                    .to_string()
            }
        }
        "browser_eval" => {
            if let Some(u) = args.get("fetch_url").and_then(|v| v.as_str()) {
                format!("fetch {}", strip_url_query(u))
            } else {
                "eval".to_string()
            }
        }
        "browser_inspect" => {
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("text");
            if let Some(u) = args.get("url").and_then(|v| v.as_str()) {
                format!("{mode} {}", strip_url_query(u))
            } else {
                mode.to_string()
            }
        }
        "desktop_observe" => args
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("windows")
            .to_string(),
        "desktop_act" => {
            if let Some(steps) = args.get("steps").and_then(|v| v.as_array()) {
                format!("{} steps", steps.len())
            } else {
                args.get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("act")
                    .to_string()
            }
        }
        "desktop_clipboard" => args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("read")
            .to_string(),
        "desktop_advanced" => args
            .get("op")
            .and_then(|v| v.as_str())
            .unwrap_or("op")
            .to_string(),
        "batch" => {
            let n = args
                .get("calls")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let par = args
                .get("parallel")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if par {
                format!("{n} calls (parallel)")
            } else {
                format!("{n} calls")
            }
        }
        "system_info" => {
            if let Some(secs) = args.get("sections").and_then(|v| v.as_array()) {
                let joined: Vec<&str> = secs.iter().filter_map(|v| v.as_str()).collect();
                if !joined.is_empty() {
                    return joined.join(",");
                }
            }
            "all".to_string()
        }
        _ => "ok".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn handoff_activity_preserves_user_outcome() {
        for (status, summary) in [
            ("resolved", "ask_user resolved"),
            ("cancelled", "ask_user cancelled"),
            ("timeout", "ask_user timeout"),
        ] {
            let response = json!({"status": status, "user_reply": "private reply"});
            assert_eq!(summarize_handoff_outcome(&response), Some(summary));
        }
        assert_eq!(summarize_handoff_outcome(&json!({})), None);
    }

    #[test]
    fn strip_url_query_strips_query_fragment_and_userinfo() {
        assert_eq!(
            strip_url_query("https://user:pass@example.com/path?token=123#top"),
            "https://example.com/path"
        );
        assert_eq!(
            strip_url_query("https://user:p@ss@host:8443/api/v1"),
            "https://host:8443/api/v1"
        );
        assert_eq!(
            strip_url_query("http://token@internal.local"),
            "http://internal.local"
        );
        assert_eq!(
            strip_url_query("https://example.com/@handle/post?ref=home"),
            "https://example.com/@handle/post"
        );
        assert_eq!(strip_url_query("plain-text?a=1#b"), "plain-text");
    }

    #[test]
    fn summarize_tool_call_redacts_url_credentials() {
        let s = summarize_tool_call(
            "fs_read",
            &json!({"url": "https://alice:secret@example.com/file.txt?key=xyz"}),
            false,
            None,
        );
        assert_eq!(s, "url https://example.com/file.txt");
    }
}
