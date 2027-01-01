use similar::TextDiff;

#[path = "edit_hints_multiline.rs"]
mod multiline;
#[cfg(test)]
#[path = "edit_hints_tests.rs"]
mod tests;

pub(super) const MAX_HINT_SNIPPET_CHARS: usize = 100;
pub(super) const MAX_REPORTED_MATCH_LINES: usize = 10;
pub(super) const MAX_FUZZY_LINE_CHARS: usize = 512;
pub(super) const MAX_FUZZY_SCAN_LINES: usize = 5_000;
const MAX_NEEDLE_HINT_LINES: usize = 16;

pub(super) fn clamp_snippet(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        if max_chars <= 3 {
            head
        } else {
            let truncated: String = head.chars().take(max_chars - 3).collect();
            format!("{truncated}...")
        }
    } else {
        head
    }
}

pub(super) fn match_line_numbers(content: &str, needle: &str, max_lines: usize) -> Vec<usize> {
    if needle.is_empty() || max_lines == 0 {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut search_from = 0;
    let mut current_line = 1usize;
    while let Some(rel_idx) = content[search_from..].find(needle) {
        let abs_idx = search_from + rel_idx;
        current_line += content[search_from..abs_idx]
            .bytes()
            .filter(|&b| b == b'\n')
            .count();
        lines.push(current_line);
        if lines.len() >= max_lines {
            break;
        }
        let next_from = abs_idx + needle.len();
        current_line += content[abs_idx..next_from]
            .bytes()
            .filter(|&b| b == b'\n')
            .count();
        search_from = next_from;
    }
    lines
}

pub(super) fn multi_match_hint(
    content: &str,
    needle: &str,
    total_count: usize,
    expected: usize,
) -> String {
    let line_nums = match_line_numbers(content, needle, MAX_REPORTED_MATCH_LINES);
    if line_nums.is_empty() {
        return String::new();
    }
    let joined = line_nums
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let lines_summary = if total_count > line_nums.len() {
        format!(
            "lines {joined} (showing first {} of {total_count})",
            line_nums.len()
        )
    } else {
        format!("line(s) {joined}")
    };
    if total_count > expected {
        format!(
            " — matched at {lines_summary}. Hint: add surrounding context to disambiguate or pass replace_all: true."
        )
    } else {
        format!(
            " — matched at {lines_summary}. Hint: verify expected_replacements or include surrounding context."
        )
    }
}

pub(super) fn closest_line_hint(content: &str, needle: &str) -> String {
    let content_has_crlf = content.contains("\r\n");
    let needle_has_crlf = needle.contains("\r\n");
    let has_eol_diff =
        content_has_crlf != needle_has_crlf && (needle.contains('\n') || needle_has_crlf);

    if has_eol_diff {
        let norm_content = content.replace("\r\n", "\n");
        let norm_needle = needle.replace("\r\n", "\n");
        if norm_content.contains(&norm_needle) {
            let line_nums = match_line_numbers(&norm_content, &norm_needle, 5);
            let loc = if line_nums.is_empty() {
                String::new()
            } else {
                let joined = line_nums
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(" at line(s) {joined}")
            };
            let detail = if content_has_crlf {
                "file uses CRLF (\\r\\n) while old_string uses LF (\\n)"
            } else {
                "file uses LF (\\n) while old_string uses CRLF (\\r\\n)"
            };
            return format!(
                " — Line ending mismatch (CRLF vs LF): {detail}; normalized match found{loc}."
            );
        }
    }

    let crlf_note = if has_eol_diff {
        if content_has_crlf {
            " (Line ending mismatch (CRLF vs LF): file uses CRLF \\r\\n while old_string uses LF \\n)"
        } else {
            " (Line ending mismatch (CRLF vs LF): file uses LF \\n while old_string uses CRLF \\r\\n)"
        }
    } else {
        ""
    };

    let needle_lines: Vec<(usize, &str)> = needle
        .lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let t = l.trim();
            if t.is_empty() {
                None
            } else {
                Some((i, t))
            }
        })
        .take(MAX_NEEDLE_HINT_LINES)
        .collect();
    let Some(&(_, first_line)) = needle_lines.first() else {
        return crlf_note.to_string();
    };

    if let Some(hint) = multiline::multiline_anchor_hint(content, &needle_lines, crlf_note) {
        return hint;
    }

    let can_fuzzy = first_line.chars().count() <= MAX_FUZZY_LINE_CHARS;

    let mut best_score = 0.0f32;
    let mut best_line_no = 0usize;
    let mut best_text = "";
    let mut fuzzy_checked = 0usize;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == first_line {
            let preview = clamp_snippet(trimmed, MAX_HINT_SNIPPET_CHARS);
            return format!(
                "{crlf_note} — Hint: trimmed first line matches at line {} (check indentation/whitespace): `{preview}`. Re-read around line {} with fs_read.",
                idx + 1,
                idx + 1
            );
        }
        if can_fuzzy
            && fuzzy_checked < MAX_FUZZY_SCAN_LINES
            && trimmed.chars().count() <= MAX_FUZZY_LINE_CHARS
        {
            fuzzy_checked += 1;
            let ratio = TextDiff::from_chars(first_line, trimmed).ratio();
            if ratio > best_score {
                best_score = ratio;
                best_line_no = idx + 1;
                best_text = trimmed;
            }
        }
    }
    if best_score >= 0.45 {
        let preview = clamp_snippet(best_text, MAX_HINT_SNIPPET_CHARS);
        format!(
            "{crlf_note} — Hint: closest line {best_line_no} ({:.0}% match): `{preview}`. Re-read around line {best_line_no} with fs_read.",
            best_score * 100.0
        )
    } else {
        crlf_note.to_string()
    }
}
