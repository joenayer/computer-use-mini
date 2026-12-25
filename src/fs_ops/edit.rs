use super::{atomic_write, expand_path, RollbackStore};
use crate::guard;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use similar::TextDiff;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

pub async fn fs_edit(args: &Value, rollbacks: &RollbackStore) -> Result<Value> {
    let confirm = args
        .get("confirm_destructive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let args_owned = args.clone();
    let rb = rollbacks.clone();

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if let Some(rb_id) = args_owned.get("rollback_id").and_then(|v| v.as_str()) {
            let restored = rb.restore(rb_id, confirm)?;
            guard::log_audit(
                "fs_rollback",
                json!({"rollback_id": rb_id, "restored": restored}),
            );
            return Ok(json!({"rolled_back": true, "rollback_id": rb_id, "files": restored}));
        }

        let dry_run = args_owned
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let default_path = args_owned.get("path").and_then(|v| v.as_str());

        let default_replace_all = args_owned
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // Build list of (PathBuf, old_string, new_string, expected_replacements, replace_all)
        let mut ops: Vec<(PathBuf, String, String, usize, bool)> = Vec::new();
        if let Some(edits) = args_owned.get("edits").and_then(|v| v.as_array()) {
            if edits.is_empty() {
                return Err(anyhow!("'edits' array is empty"));
            }
            for (idx, edit) in edits.iter().enumerate() {
                let p_str = edit
                    .get("path")
                    .and_then(|v| v.as_str())
                    .or(default_path)
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'path' (and no top-level 'path')"))?;
                let old_s = edit
                    .get("old_string")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'old_string'"))?;
                let new_s = edit
                    .get("new_string")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'new_string'"))?;
                let expected = edit
                    .get("expected_replacements")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as usize;
                let replace_all = edit
                    .get("replace_all")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(default_replace_all);
                ops.push((
                    expand_path(p_str),
                    old_s.to_string(),
                    new_s.to_string(),
                    expected,
                    replace_all,
                ));
            }
        } else {
            let p_str = default_path.ok_or_else(|| anyhow!("missing 'path' (or 'rollback_id')"))?;
            let old_s = args_owned
                .get("old_string")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("provide 'old_string'+'new_string' or 'edits' array"))?;
            let new_s = args_owned
                .get("new_string")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("missing 'new_string'"))?;
            let expected = args_owned
                .get("expected_replacements")
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as usize;
            ops.push((
                expand_path(p_str),
                old_s.to_string(),
                new_s.to_string(),
                expected,
                default_replace_all,
            ));
        }

        // Validate non-empty old_string and expected_replacements >= 1
        for (idx, (_, old_s, _, expected, replace_all)) in ops.iter().enumerate() {
            if old_s.is_empty() {
                return Err(anyhow!("edit[{idx}] 'old_string' must not be empty"));
            }
            if !*replace_all && *expected == 0 {
                return Err(anyhow!("edit[{idx}] 'expected_replacements' must be >= 1"));
            }
        }

        // Guard-check all target paths before reading or modifying anything
        const MAX_EDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;
        for (p, _, _, _, _) in &ops {
            if let Some(reason) = guard::check_path_guard(&p.to_string_lossy(), confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
            let meta = fs::metadata(p)
                .map_err(|e| anyhow!("failed to stat {}: {e}", p.display()))?;
            if meta.len() > MAX_EDIT_FILE_BYTES {
                return Err(anyhow!(
                    "file {} is {} bytes (exceeds MAX_EDIT_FILE_BYTES = {} bytes); use targeted shell/stream tools for huge files",
                    p.display(),
                    meta.len(),
                    MAX_EDIT_FILE_BYTES
                ));
            }
        }

        // Stage all originals & apply all replacements in memory first (all-or-nothing!)
        let mut originals: BTreeMap<PathBuf, String> = BTreeMap::new();
        let mut staged: BTreeMap<PathBuf, String> = BTreeMap::new();

        for (idx, (p, old_s, new_s, expected, replace_all)) in ops.into_iter().enumerate() {
            if !originals.contains_key(&p) {
                let content = fs::read_to_string(&p)
                    .map_err(|e| anyhow!("failed to read {}: {e}", p.display()))?;
                originals.insert(p.clone(), content.clone());
                staged.insert(p.clone(), content);
            }
            let current = staged
                .get_mut(&p)
                .ok_or_else(|| anyhow!("missing staged content for {}", p.display()))?;
            let count = current.matches(&old_s).count();
            if replace_all {
                if count == 0 {
                    let hint = closest_line_hint(current, &old_s);
                    return Err(anyhow!(
                        "edit[{idx}] on {} found 0 matches for old_string (replace_all=true){hint}",
                        p.display()
                    ));
                }
                *current = current.replace(&old_s, &new_s);
            } else {
                if count != expected {
                    let hint = if count == 0 {
                        closest_line_hint(current, &old_s)
                    } else {
                        multi_match_hint(current, &old_s, count, expected)
                    };
                    return Err(anyhow!(
                        "edit[{idx}] on {} expected {expected} match(es) for old_string, found {count}{hint}",
                        p.display()
                    ));
                }
                *current = current.replacen(&old_s, &new_s, expected);
            }
        }

        if dry_run {
            let mut diffs = Vec::new();
            for (p, new_content) in &staged {
                let orig = &originals[p];
                let diff = TextDiff::from_lines(orig, new_content)
                    .unified_diff()
                    .context_radius(2)
                    .to_string();
                diffs.push(json!({"path": p.to_string_lossy(), "diff": diff}));
            }
            if diffs.len() == 1 {
                return Ok(json!({
                    "edited": false,
                    "dry_run": true,
                    "path": diffs[0]["path"],
                    "diff": diffs[0]["diff"]
                }));
            } else {
                return Ok(json!({
                    "edited": false,
                    "dry_run": true,
                    "files_modified": diffs.len(),
                    "diffs": diffs
                }));
            }
        }

        let mut written_paths: Vec<&PathBuf> = Vec::new();
        let mut diffs = Vec::new();
        for (p, new_content) in &staged {
            if let Err(write_err) = atomic_write(p, new_content.as_bytes()) {
                for prev in written_paths.iter().rev() {
                    if let Some(orig) = originals.get(*prev) {
                        let _ = atomic_write(prev, orig.as_bytes());
                    }
                }
                return Err(anyhow!(
                    "failed to write {}: {write_err} (restored {} previously written file(s))",
                    p.display(),
                    written_paths.len()
                ));
            }
            written_paths.push(p);
            let orig = &originals[p];
            let diff = TextDiff::from_lines(orig, new_content)
                .unified_diff()
                .context_radius(2)
                .to_string();
            diffs.push(json!({"path": p.to_string_lossy(), "diff": diff}));
        }

        let rb_items: Vec<(PathBuf, String)> = originals
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let rb_id = rb.save(rb_items);

        if diffs.len() == 1 {
            Ok(json!({
                "edited": true,
                "path": diffs[0]["path"],
                "rollback_id": rb_id,
                "diff": diffs[0]["diff"]
            }))
        } else {
            Ok(json!({
                "edited": true,
                "files_modified": diffs.len(),
                "rollback_id": rb_id,
                "diffs": diffs
            }))
        }
    })
    .await?
}

const MAX_HINT_SNIPPET_CHARS: usize = 100;
const MAX_REPORTED_MATCH_LINES: usize = 10;

fn clamp_snippet(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let truncated: String = head.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{truncated}...")
    } else {
        head
    }
}

fn match_line_numbers(content: &str, needle: &str, max_lines: usize) -> Vec<usize> {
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

fn multi_match_hint(content: &str, needle: &str, total_count: usize, expected: usize) -> String {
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

fn closest_line_hint(content: &str, needle: &str) -> String {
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

    let Some(first_line) = needle.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return crlf_note.to_string();
    };

    let mut best_score = 0.0f32;
    let mut best_line_no = 0usize;
    let mut best_text = "";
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
        let ratio = TextDiff::from_chars(first_line, trimmed).ratio();
        if ratio > best_score {
            best_score = ratio;
            best_line_no = idx + 1;
            best_text = trimmed;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closest_line_hint_finds_typo() {
        let src = "fn main() {\n    println!(\"hello world\");\n}\n";
        let hint = closest_line_hint(src, "println!(\"helo world\");");
        assert!(hint.contains("line 2"), "got: {hint}");
    }

    #[test]
    fn closest_line_hint_detects_crlf_mismatch() {
        let src = "line1\r\nline2\r\n";
        let hint = closest_line_hint(src, "line1\nline2");
        assert!(hint.contains("CRLF"), "expected CRLF hint, got: {hint}");

        let src_lf = "line1\nline2\n";
        let hint_lf = closest_line_hint(src_lf, "line1\r\nline2");
        assert!(
            hint_lf.contains("CRLF"),
            "expected CRLF hint, got: {hint_lf}"
        );
    }

    #[tokio::test]
    async fn fs_edit_dry_run_and_validation() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_edit_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.txt");
        fs::write(&file, "hello world\n").unwrap();

        let store = RollbackStore::new();

        // Empty old_string rejected
        let err_empty = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "",
                "new_string": "x"
            }),
            &store,
        )
        .await
        .unwrap_err();
        assert!(err_empty.to_string().contains("must not be empty"));

        // expected_replacements == 0 rejected
        let err_zero = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "hello",
                "new_string": "hi",
                "expected_replacements": 0
            }),
            &store,
        )
        .await
        .unwrap_err();
        assert!(err_zero.to_string().contains("must be >= 1"));

        // dry_run returns diff without modifying file or saving rollback
        let dry = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "hello",
                "new_string": "hi",
                "dry_run": true
            }),
            &store,
        )
        .await
        .unwrap();
        assert_eq!(dry["edited"], json!(false));
        assert_eq!(dry["dry_run"], json!(true));
        assert!(dry["diff"].as_str().unwrap().contains("-hello world"));
        assert!(dry["diff"].as_str().unwrap().contains("+hi world"));
        assert_eq!(fs::read_to_string(&file).unwrap(), "hello world\n");
        assert_eq!(
            store
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshots
                .len(),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_edit_replace_all_works_and_errors_on_zero() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_rall_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("multi.txt");
        fs::write(&file, "foo bar foo baz foo\n").unwrap();

        let store = RollbackStore::new();
        let res = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "foo",
                "new_string": "qux",
                "replace_all": true
            }),
            &store,
        )
        .await
        .unwrap();
        assert_eq!(res["edited"], json!(true));
        assert_eq!(fs::read_to_string(&file).unwrap(), "qux bar qux baz qux\n");

        let err = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "missing",
                "new_string": "x",
                "replace_all": true
            }),
            &store,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("0 matches"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_edit_crlf_mismatch_reports_actionable_hint() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_crlf_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("win.txt");
        fs::write(&file, "header\r\nalpha\r\nbeta\r\n").unwrap();

        let store = RollbackStore::new();
        let err = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "alpha\nbeta",
                "new_string": "alpha\ngamma"
            }),
            &store,
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Line ending mismatch (CRLF vs LF)"),
            "expected CRLF vs LF hint, got: {msg}"
        );
        assert!(msg.contains("line(s) 2"), "expected line 2, got: {msg}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_edit_whitespace_and_closest_line_hint_with_clamped_snippet() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_ws_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("indent.rs");
        let long_line = format!("    let payload = \"{}\";", "a".repeat(140));
        fs::write(
            &file,
            format!("fn demo() {{\n    let x = 42;\n{long_line}\n}}\n"),
        )
        .unwrap();

        let store = RollbackStore::new();
        // Wrong indentation + leading blank line -> trimmed first non-empty line matches line 2
        let err_ws = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "\n  let x = 42;\n  let y = 0;",
                "new_string": "  let x = 99;"
            }),
            &store,
        )
        .await
        .unwrap_err();
        let msg_ws = err_ws.to_string();
        assert!(
            msg_ws.contains("line 2") && msg_ws.contains("let x = 42;"),
            "expected trimmed line 2 hint, got: {msg_ws}"
        );

        // Closest line match on a very long line -> 1-based line 3 + snippet clamped <= 100 chars
        let near_long = format!("let paylod = \"{}\";", "a".repeat(140));
        let err_close = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": near_long,
                "new_string": "let payload = \"ok\";"
            }),
            &store,
        )
        .await
        .unwrap_err();
        let msg_close = err_close.to_string();
        assert!(
            msg_close.contains("line 3"),
            "expected closest line 3, got: {msg_close}"
        );
        let snippet = msg_close
            .split('`')
            .nth(1)
            .expect("expected backtick-quoted snippet");
        assert!(
            snippet.chars().count() <= MAX_HINT_SNIPPET_CHARS,
            "snippet exceeded {} chars: {}",
            MAX_HINT_SNIPPET_CHARS,
            snippet.chars().count()
        );
        assert!(snippet.ends_with("..."), "expected ellipsis: {snippet}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_edit_multi_match_reports_exact_line_numbers_and_hint() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_mm_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("dups.txt");
        fs::write(&file, "one\ntarget\nthree\nfour\ntarget\nsix\ntarget\n").unwrap();

        let store = RollbackStore::new();
        let err = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "target",
                "new_string": "updated"
            }),
            &store,
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("found 3") && msg.contains("line(s) 2, 5, 7"),
            "expected exact line numbers 2, 5, 7, got: {msg}"
        );
        assert!(
            msg.contains("replace_all: true") && msg.contains("surrounding context"),
            "expected disambiguation hint, got: {msg}"
        );

        // 12 occurrences -> caps at first 10 line numbers and reports total count
        let many = dir.join("many.txt");
        let lines: Vec<String> = (1..=12).map(|_| "dup_token".to_string()).collect();
        fs::write(&many, format!("{}\n", lines.join("\n"))).unwrap();
        let err_many = fs_edit(
            &json!({
                "path": many.to_string_lossy(),
                "old_string": "dup_token",
                "new_string": "fixed"
            }),
            &store,
        )
        .await
        .unwrap_err();
        let msg_many = err_many.to_string();
        assert!(
            msg_many.contains("lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 (showing first 10 of 12)"),
            "expected capped 10-of-12 line list, got: {msg_many}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_edit_rejects_file_exceeding_max_edit_file_bytes() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_big_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("huge.txt");
        let f = fs::File::create(&file).unwrap();
        f.set_len(17 * 1024 * 1024).unwrap();
        drop(f);

        let store = RollbackStore::new();
        let err = fs_edit(
            &json!({
                "path": file.to_string_lossy(),
                "old_string": "a",
                "new_string": "b"
            }),
            &store,
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("MAX_EDIT_FILE_BYTES")
                || msg.contains("too large")
                || msg.contains("exceeds"),
            "expected size-cap error without reading huge file, got: {msg}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
