//! Best-effort OS desktop notifications for pending human-handoff requests.

/// Escape a string for safe embedding inside an AppleScript double-quoted literal.
/// Replaces CR/LF/TAB and Unicode line/paragraph separators with spaces, strips
/// remaining control characters, and escapes backslashes and double quotes so
/// arbitrary user/agent messages never break `osascript -e 'display notification ...'` syntax.
#[cfg(any(target_os = "macos", test))]
pub(super) fn escape_applescript_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Sanitize a Linux `notify-send` argument so embedded NUL bytes never cause
/// `Command::args` to fail with `InvalidInput` and control/line-break chars
/// stay clean in desktop notification popups.
#[cfg(any(target_os = "linux", test))]
pub(super) fn sanitize_linux_notification_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Build the `osascript` command body for a macOS desktop notification.
#[cfg(any(target_os = "macos", test))]
pub(super) fn build_macos_notification_script(agent_id: &str, message: &str) -> String {
    let title = format!("computer-use-mini ({agent_id}): Action Required");
    let body = super::truncate_chars(message, 160);
    let escaped_title = escape_applescript_string(&title);
    let escaped_body = escape_applescript_string(&body);
    format!("display notification \"{escaped_body}\" with title \"{escaped_title}\"")
}

pub(super) fn send_desktop_notification(agent_id: &str, message: &str) {
    #[cfg(target_os = "linux")]
    {
        let title = sanitize_linux_notification_arg(&format!(
            "computer-use-mini ({agent_id}): Action Required"
        ));
        let body = sanitize_linux_notification_arg(&super::truncate_chars(message, 160));
        let _ = std::process::Command::new("notify-send")
            .args(["--app-name=computer-use-mini", "--", &title, &body])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    #[cfg(target_os = "macos")]
    {
        let script = build_macos_notification_script(agent_id, message);
        let _ = std::process::Command::new("osascript")
            .args(["-e", &script])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (agent_id, message);
    }
}
