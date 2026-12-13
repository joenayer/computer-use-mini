use crate::guard;
use std::time::Instant;

pub(super) const MAX_PTY_BUFFER: usize = 512 * 1024;
pub(super) const MAX_PENDING_LINE_BYTES: usize = 4096;

pub(super) fn pty_enter_bytes() -> &'static [u8] {
    #[cfg(windows)]
    {
        b"\r"
    }
    #[cfg(not(windows))]
    {
        b"\n"
    }
}

fn skip_utf8_cont_bytes(slice: &[u8]) -> usize {
    let mut i = 0;
    while i < slice.len() && i < 3 && (slice[i] & 0xC0) == 0x80 {
        i += 1;
    }
    i
}

pub(super) struct PtyRing {
    buf: Vec<u8>,
    max_bytes: usize,
    total_written: usize,
    read_cursor: usize,
    last_output_at: Option<Instant>,
}

impl PtyRing {
    pub(super) fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(8192.min(max_bytes)),
            max_bytes,
            total_written: 0,
            read_cursor: 0,
            last_output_at: None,
        }
    }

    pub(super) fn base_offset(&self) -> usize {
        self.total_written.saturating_sub(self.buf.len())
    }

    pub(super) fn last_output_at(&self) -> Option<Instant> {
        self.last_output_at
    }

    pub(super) fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.last_output_at = Some(Instant::now());
        self.total_written = self.total_written.saturating_add(data.len());
        if data.len() >= self.max_bytes {
            self.buf.clear();
            let mut start = data.len() - self.max_bytes;
            if start > 0 {
                start += skip_utf8_cont_bytes(&data[start..]);
            }
            self.buf.extend_from_slice(&data[start..]);
        } else {
            self.buf.extend_from_slice(data);
            if self.buf.len() > self.max_bytes {
                let mut excess = self.buf.len() - self.max_bytes;
                excess += skip_utf8_cont_bytes(&self.buf[excess..]);
                self.buf.drain(0..excess);
            }
        }
    }

    pub(super) fn peek_unread(&self) -> &[u8] {
        let base = self.base_offset();
        let effective_cursor = self.read_cursor.max(base).min(self.total_written);
        let rel = effective_cursor.saturating_sub(base);
        &self.buf[rel..]
    }

    pub(super) fn read_new(&mut self) -> Vec<u8> {
        let out = self.peek_unread().to_vec();
        self.read_cursor = self.total_written;
        out
    }

    pub(super) fn read_all(&self) -> Vec<u8> {
        self.buf.clone()
    }

    pub(super) fn read_tail(&self, max_bytes: usize) -> Vec<u8> {
        let mut start = self.buf.len().saturating_sub(max_bytes);
        if start > 0 {
            start += skip_utf8_cont_bytes(&self.buf[start..]);
        }
        self.buf[start..].to_vec()
    }

    pub(super) fn len(&self) -> usize {
        self.buf.len()
    }

    pub(super) fn total_written(&self) -> usize {
        self.total_written
    }
}

/// Apply basic canonical terminal line-discipline edits (`\x08` BS, `\x7f` DEL, `\x15` Ctrl-U)
/// so erase-character decoy sequences (e.g., `"rmx\x7f -rf /etc\n"`) cannot evade command guards.
pub(super) fn apply_line_discipline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\x08' | '\x7f' => {
                if !matches!(out.chars().last(), None | Some('\n') | Some('\r')) {
                    out.pop();
                }
            }
            '\x15' => {
                if let Some(pos) = out.rfind(['\n', '\r']) {
                    out.truncate(pos + 1);
                } else {
                    out.clear();
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

pub(super) fn check_split_line_guard(pending: &str, input: &str, confirm: bool) -> Option<String> {
    if let Some(reason) = guard::check_command_guard(input, confirm) {
        return Some(reason);
    }
    let cooked_input = apply_line_discipline(input);
    if cooked_input != input {
        if let Some(reason) = guard::check_command_guard(&cooked_input, confirm) {
            return Some(reason);
        }
    }
    if pending.is_empty() {
        return None;
    }
    let combined_raw = format!("{pending}{input}");
    let combined = apply_line_discipline(&combined_raw);
    for candidate in [&combined_raw, &combined] {
        if let Some(reason) = guard::check_command_guard(candidate, confirm) {
            return Some(reason);
        }
        for line in candidate.split(['\n', '\r']) {
            if !line.is_empty() {
                if let Some(reason) = guard::check_command_guard(line, confirm) {
                    return Some(reason);
                }
            }
        }
    }
    None
}

pub(super) fn update_pending_line(pending: &mut String, input: &str, send_enter: bool) {
    if send_enter {
        pending.clear();
        return;
    }
    if let Some(pos) = input.rfind(['\n', '\r']) {
        pending.clear();
        pending.push_str(&input[pos + 1..]);
    } else {
        pending.push_str(input);
    }
    if pending.len() > MAX_PENDING_LINE_BYTES {
        let mut start = pending.len() - MAX_PENDING_LINE_BYTES;
        while start < pending.len() && !pending.is_char_boundary(start) {
            start += 1;
        }
        pending.drain(0..start);
    }
}

pub(super) fn format_unknown_pty_session_err(session_id: &str, active_ids: &[String]) -> String {
    if active_ids.is_empty() {
        format!(
            "unknown PTY session '{session_id}' (no active sessions. Call pty_manage(action=\"list\") or pty_start(...))"
        )
    } else {
        format!(
            "unknown PTY session '{session_id}' (active sessions: [{}])",
            active_ids.join(", ")
        )
    }
}
