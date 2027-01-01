#[path = "edit_hints.rs"]
mod hints;
#[cfg(test)]
#[path = "edit_tests.rs"]
mod tests;

use super::{atomic_write, expand_path, validate, RollbackStore};
use crate::guard;
use anyhow::{anyhow, Result};
use hints::{closest_line_hint, multi_match_hint};
use serde_json::{json, Value};
use similar::TextDiff;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

type EditOp = (PathBuf, String, String, usize, bool);

/// Maximum file size `fs_edit` will load into memory (16 MiB).
const MAX_EDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(target_os = "macos")]
pub(crate) const UNIX_NOFOLLOW_FLAGS: i32 = 0x0100 | 0x0100_0000 | 0x0004; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
pub(crate) const UNIX_NOFOLLOW_FLAGS: i32 = 0x20000 | 0x80000 | 0x0800; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(crate) const UNIX_NOFOLLOW_FLAGS: i32 = 0x8000 | 0x80000 | 0x0800; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ))
))]
compile_error!("UNIX_NOFOLLOW_FLAGS must be defined for this Unix target");

/// Open a canonical edit target fail-closed without following symlinks or blocking on FIFOs,
/// verify it is a regular file via the open handle, and read at most `max_bytes` of UTF-8 text.
fn read_edit_file_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_NOFOLLOW_FLAGS);
    }
    let file = opts
        .open(path)
        .map_err(|e| anyhow!("failed to open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| anyhow!("failed to stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!(
            "refusing to edit non-regular file {}",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(anyhow!(
            "file {} is {} bytes (exceeds MAX_EDIT_FILE_BYTES = {} bytes); use targeted shell/stream tools for huge files",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| anyhow!("failed to read {}: {e}", path.display()))?;
    if (bytes.len() as u64) > max_bytes {
        return Err(anyhow!(
            "file {} exceeds MAX_EDIT_FILE_BYTES = {} bytes; use targeted shell/stream tools for huge files",
            path.display(),
            max_bytes
        ));
    }
    String::from_utf8(bytes).map_err(|e| anyhow!("file {} is not valid UTF-8: {e}", path.display()))
}

pub async fn fs_edit(args: &Value, rollbacks: &RollbackStore) -> Result<Value> {
    let confirm = validate::opt_bool(args, "confirm_destructive", false, "fs_edit")?;
    let rollback_id =
        validate::opt_nonempty_str(args, "rollback_id", "fs_edit")?.map(str::to_string);
    let dry_run = validate::opt_bool(args, "dry_run", false, "fs_edit")?;
    let default_path = validate::opt_nonempty_str(args, "path", "fs_edit")?;
    let default_replace_all = validate::opt_bool(args, "replace_all", false, "fs_edit")?;
    let top_old_s = validate::opt_str(args, "old_string", "fs_edit")?;
    let top_new_s = validate::opt_str(args, "new_string", "fs_edit")?;
    let top_expected_u64 = validate::opt_u64(args, "expected_replacements", 1, "fs_edit")?;
    let top_expected = usize::try_from(top_expected_u64)
        .map_err(|_| anyhow!("fs_edit 'expected_replacements' exceeds platform limit"))?;

    let parsed_edits: Option<Vec<EditOp>> = match args.get("edits") {
        Some(Value::Array(edits)) => {
            if edits.is_empty() {
                return Err(anyhow!("'edits' array is empty"));
            }
            let mut parsed = Vec::new();
            for (idx, edit) in edits.iter().enumerate() {
                if !edit.is_object() {
                    return Err(anyhow!("fs_edit 'edits[{idx}]' must be an object"));
                }
                let ctx = format!("fs_edit edit[{idx}]");
                let p_str = validate::opt_nonempty_str(edit, "path", &ctx)?
                    .or(default_path)
                    .ok_or_else(|| {
                        anyhow!("edit[{idx}] missing 'path' (and no top-level 'path')")
                    })?;
                let old_s = validate::opt_str(edit, "old_string", &ctx)?
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'old_string'"))?;
                let new_s = validate::opt_str(edit, "new_string", &ctx)?
                    .ok_or_else(|| anyhow!("edit[{idx}] missing 'new_string'"))?;
                let expected_u64 = validate::opt_u64(edit, "expected_replacements", 1, &ctx)?;
                let expected = usize::try_from(expected_u64)
                    .map_err(|_| anyhow!("{ctx} 'expected_replacements' exceeds platform limit"))?;
                let replace_all =
                    validate::opt_bool(edit, "replace_all", default_replace_all, &ctx)?;
                parsed.push((
                    expand_path(p_str),
                    old_s.to_string(),
                    new_s.to_string(),
                    expected,
                    replace_all,
                ));
            }
            Some(parsed)
        }
        None | Some(Value::Null) => None,
        Some(_) => return Err(anyhow!("fs_edit 'edits' must be an array")),
    };

    let ops: Vec<EditOp> = if rollback_id.is_some() {
        Vec::new()
    } else {
        let parsed = match parsed_edits {
            Some(parsed) => parsed,
            None => {
                let p_str =
                    default_path.ok_or_else(|| anyhow!("missing 'path' (or 'rollback_id')"))?;
                let old_s = top_old_s
                    .ok_or_else(|| anyhow!("provide 'old_string'+'new_string' or 'edits' array"))?;
                let new_s = top_new_s.ok_or_else(|| anyhow!("missing 'new_string'"))?;
                vec![(
                    expand_path(p_str),
                    old_s.to_string(),
                    new_s.to_string(),
                    top_expected,
                    default_replace_all,
                )]
            }
        };

        // Validate non-empty old_string and expected_replacements >= 1
        for (idx, (_, old_s, _, expected, replace_all)) in parsed.iter().enumerate() {
            if old_s.is_empty() {
                return Err(anyhow!("edit[{idx}] 'old_string' must not be empty"));
            }
            if !*replace_all && *expected == 0 {
                return Err(anyhow!("edit[{idx}] 'expected_replacements' must be >= 1"));
            }
        }
        parsed
    };

    let rb = rollbacks.clone();

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if let Some(rb_id) = rollback_id {
            let restored = rb.restore(&rb_id, confirm)?;
            guard::log_audit(
                "fs_rollback",
                json!({"rollback_id": rb_id, "restored": restored}),
            );
            return Ok(json!({"rolled_back": true, "rollback_id": rb_id, "files": restored}));
        }

        // Guard-check and canonicalize all target paths before reading or modifying anything.
        // Canonicalization both blocks symlink escapes past path guards and coalesces aliased paths
        // (e.g. `a.txt`, `./a.txt`, `sub/../a.txt`) onto a single staged entry.
        let mut resolved_ops: Vec<EditOp> = Vec::with_capacity(ops.len());
        for (p, old_s, new_s, expected, replace_all) in ops {
            if let Some(reason) = guard::check_path_guard(&p.to_string_lossy(), confirm) {
                return Ok(json!({"blocked": true, "reason": reason}));
            }
            let canon = fs::canonicalize(&p).map_err(|e| {
                let hint = if e.kind() == std::io::ErrorKind::NotFound {
                    super::path_hints::missing_path_hint(&p)
                } else {
                    String::new()
                };
                anyhow!("failed to resolve {}: {e}{hint}", p.display())
            })?;
            if canon != p {
                if let Some(reason) = guard::check_path_guard(&canon.to_string_lossy(), confirm) {
                    return Ok(json!({"blocked": true, "reason": reason}));
                }
            }
            resolved_ops.push((canon, old_s, new_s, expected, replace_all));
        }

        // Stage all originals & apply all replacements in memory first (all-or-nothing!)
        let mut originals: BTreeMap<PathBuf, String> = BTreeMap::new();
        let mut staged: BTreeMap<PathBuf, String> = BTreeMap::new();

        for (idx, (p, old_s, new_s, expected, replace_all)) in resolved_ops.into_iter().enumerate() {
            if !originals.contains_key(&p) {
                let content = read_edit_file_bounded(&p, MAX_EDIT_FILE_BYTES)?;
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
