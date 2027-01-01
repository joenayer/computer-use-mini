#[cfg(test)]
#[path = "path_hints_tests.rs"]
mod tests;

use similar::TextDiff;
use std::fs;
use std::path::Path;

const MAX_SUGGEST_DIR_ENTRIES: usize = 256;
const MAX_SUGGESTIONS: usize = 3;
const MAX_ANCESTOR_WALK: usize = 4;
const MAX_NAME_CHARS: usize = 256;
const MIN_SIMILARITY: f32 = 0.55;

/// Returns a bounded, self-healing hint when a file path does not exist:
/// - If the parent directory exists, suggests up to 3 closest sibling filenames
///   (skipping hidden dotfiles unless the caller asked for one).
/// - If the parent directory does not exist, reports the nearest existing ancestor
///   directory (up to 4 levels up) so the caller can inspect it with `fs_list`.
pub(super) fn missing_path_hint(path: &Path) -> String {
    missing_path_hint_scoped(path, false, None)
}

/// Directory-only variant of `missing_path_hint` for callers such as `validate_cwd`
/// that require an existing directory rather than a regular file.
pub(crate) fn missing_dir_hint(path: &Path) -> String {
    missing_path_hint_scoped(path, true, None)
}

pub(super) fn missing_path_hint_scoped(
    path: &Path,
    dirs_only: bool,
    perms: Option<&crate::policy::PermissionSet>,
) -> String {
    let Some(target_name) = path.file_name().and_then(|n| n.to_str()) else {
        return String::new();
    };
    let target_chars = target_name.chars().count();
    if target_name.is_empty() || target_chars > MAX_NAME_CHARS {
        return String::new();
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    match fs::read_dir(parent) {
        Ok(entries) => {
            let target_lc = target_name.to_ascii_lowercase();
            let wants_dotfile = target_name.starts_with('.');
            let mut scored: Vec<(f32, String)> = Vec::new();

            for entry in entries.take(MAX_SUGGEST_DIR_ENTRIES).flatten() {
                let os_name = entry.file_name();
                let Some(name) = os_name.to_str() else {
                    continue;
                };
                let cand_chars = name.chars().count();
                if name.is_empty() || cand_chars > MAX_NAME_CHARS {
                    continue;
                }
                if !wants_dotfile && name.starts_with('.') {
                    continue;
                }
                if dirs_only {
                    let is_dir = match entry.file_type() {
                        Ok(ft) if ft.is_dir() => true,
                        Ok(ft) if ft.is_symlink() => entry.path().is_dir(),
                        _ => false,
                    };
                    if !is_dir {
                        continue;
                    }
                }
                if let Some(p) = perms {
                    if crate::policy::check_path_scope(p, &entry.path().to_string_lossy()).is_err()
                    {
                        continue;
                    }
                }
                let cand_lc = name.to_ascii_lowercase();
                let score = if cand_lc == target_lc {
                    1.0
                } else {
                    let min_chars = target_chars.min(cand_chars);
                    let max_possible =
                        (2.0 * min_chars as f32) / ((target_chars + cand_chars) as f32);
                    if max_possible < MIN_SIMILARITY {
                        continue;
                    }
                    TextDiff::from_chars(&target_lc, &cand_lc).ratio()
                };
                if score >= MIN_SIMILARITY {
                    scored.push((score, name.to_string()));
                }
            }

            if scored.is_empty() {
                return String::new();
            }
            scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let top: Vec<String> = scored
                .into_iter()
                .take(MAX_SUGGESTIONS)
                .map(|(_, name)| format!("'{name}'"))
                .collect();
            format!(" — Hint: did you mean {}?", top.join(", "))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            for anc in parent.ancestors().skip(1).take(MAX_ANCESTOR_WALK) {
                if !anc.as_os_str().is_empty() && anc.is_dir() {
                    if let Some(p) = perms {
                        if crate::policy::check_path_scope(p, &anc.to_string_lossy()).is_err() {
                            continue;
                        }
                    }
                    return format!(
                        " — Hint: parent directory does not exist (nearest existing ancestor: '{}'). Use fs_list to inspect it.",
                        anc.display()
                    );
                }
            }
            String::new()
        }
        Err(_) => String::new(),
    }
}
