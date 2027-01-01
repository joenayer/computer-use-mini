#[cfg(test)]
#[path = "search_tests.rs"]
mod tests;

use super::{expand_path, validate};
use anyhow::{anyhow, Result};
use ignore::WalkBuilder;
use regex::{Regex, RegexBuilder};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const MAX_SEARCH_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GLOB_LEN: usize = 1024;
const MAX_GLOB_REGEX_BYTES: usize = 2 * 1024 * 1024;

#[cfg(target_os = "macos")]
const UNIX_NOFOLLOW_FLAGS: i32 = 0x0100 | 0x0100_0000 | 0x0004; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o400000 | 0o2000000 | 0o4000; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const UNIX_NOFOLLOW_FLAGS: i32 = 0o100000 | 0o2000000 | 0o4000; // O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK

fn format_permissions(meta: &fs::Metadata) -> String {
    #[cfg(unix)]
    {
        format!("{:o}", meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            "ro".to_string()
        } else {
            "rw".to_string()
        }
    }
}

fn read_search_file_bounded(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_NOFOLLOW_FLAGS);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes || bytes[..bytes.len().min(8192)].contains(&0) {
        return None;
    }
    Some(bytes)
}

fn glob_to_regex(glob: &str) -> Result<Regex> {
    if glob.len() > MAX_GLOB_LEN {
        return Err(anyhow!("glob too long (max {MAX_GLOB_LEN} chars)"));
    }
    let mut re = String::from("^");
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    let mut brace_depth = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    re.push_str(".*");
                    i += 2;
                    continue;
                } else {
                    re.push_str("[^/]*");
                }
            }
            '?' => re.push_str("[^/]"),
            '{' => {
                brace_depth += 1;
                re.push_str("(?:");
            }
            ',' if brace_depth > 0 => {
                re.push('|');
            }
            '}' if brace_depth > 0 => {
                brace_depth -= 1;
                re.push(')');
            }
            c => {
                if matches!(
                    c,
                    '.' | '+' | '(' | ')' | '[' | ']' | '^' | '$' | '|' | '\\'
                ) {
                    re.push('\\');
                }
                re.push(c);
            }
        }
        i += 1;
    }
    while brace_depth > 0 {
        re.push(')');
        brace_depth -= 1;
    }
    re.push('$');
    Ok(RegexBuilder::new(&re)
        .size_limit(MAX_GLOB_REGEX_BYTES)
        .build()?)
}

pub async fn fs_search(args: &Value, perms: &crate::policy::PermissionSet) -> Result<Value> {
    let started = std::time::Instant::now();
    let perms = perms.clone();
    let root = expand_path(validate::opt_nonempty_str(args, "path", "fs_search")?.unwrap_or("."));
    let pattern = validate::opt_str(args, "pattern", "fs_search")?
        .ok_or_else(|| anyhow!("missing 'pattern'"))?
        .to_string();
    let mode = validate::opt_str(args, "mode", "fs_search")?
        .map(str::trim)
        .unwrap_or("content")
        .to_string();
    if !matches!(mode.as_str(), "content" | "files") {
        return Err(anyhow!(
            "unknown fs_search mode '{mode}'; use 'content' or 'files'"
        ));
    }
    let ignore_case = validate::opt_bool(args, "ignore_case", true, "fs_search")?;
    let literal = validate::opt_bool(args, "literal", false, "fs_search")?;
    let include_hidden = validate::opt_bool(args, "include_hidden", false, "fs_search")?;
    let max_results = validate::opt_u64(args, "max_results", 100, "fs_search")?.min(2_000) as usize;
    let file_glob = validate::opt_nonempty_str(args, "glob", "fs_search")?.map(str::to_string);

    if pattern.is_empty() {
        return Err(anyhow!(
            "'pattern' must not be empty (use fs_list to browse files)"
        ));
    }
    if pattern.len() > 2048 {
        return Err(anyhow!("pattern too long (max 2048 chars)"));
    }

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if let Err(reason) = crate::policy::check_path_scope(&perms, &root.to_string_lossy()) {
            return Err(anyhow!(reason));
        }
        if let Err(e) = fs::metadata(&root) {
            if e.kind() == std::io::ErrorKind::NotFound {
                let hint = super::path_hints::missing_path_hint_scoped(&root, false, Some(&perms));
                return Err(anyhow!("path does not exist: {}{hint}", root.display()));
            }
            return Err(anyhow!("cannot access {}: {e}", root.display()));
        }
        let pat_str = if literal {
            regex::escape(&pattern)
        } else {
            pattern.clone()
        };
        let re = RegexBuilder::new(&pat_str)
            .case_insensitive(ignore_case)
            .multi_line(true)
            .crlf(true)
            .size_limit(10 * 1024 * 1024)
            .build()?;

        let glob_matcher: Option<(bool, Regex)> = match &file_glob {
            Some(g) => Some((g.contains('/'), glob_to_regex(g)?)),
            None => None,
        };

        let mut builder = WalkBuilder::new(&root);
        builder.hidden(!include_hidden).git_ignore(true);

        let mut matches = Vec::new();
        let mut truncated = false;

        for entry in builder.build().flatten() {
            if truncated {
                break;
            }
            if entry
                .file_type()
                .is_none_or(|ft| !ft.is_file() || ft.is_symlink())
            {
                continue;
            }
            let p = entry.path();
            if crate::policy::check_path_scope(&perms, &p.to_string_lossy()).is_err() {
                continue;
            }
            if let Some((match_path, ref gre)) = glob_matcher {
                let target = if match_path {
                    p.strip_prefix(&root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string()
                };
                #[cfg(windows)]
                let target = target.replace('\\', "/");
                if !gre.is_match(&target) {
                    continue;
                }
            }

            if mode == "files" {
                let s = p.to_string_lossy();
                if re.is_match(&s) {
                    if matches.len() >= max_results {
                        truncated = true;
                        break;
                    }
                    matches.push(json!({"path": s}));
                }
            } else if let Some(bytes) = read_search_file_bounded(p, MAX_SEARCH_FILE_BYTES) {
                let text = String::from_utf8_lossy(&bytes);
                if !re.is_match(&text) {
                    continue;
                }
                for (i, line) in text.lines().enumerate() {
                    if re.is_match(line) {
                        if matches.len() >= max_results {
                            truncated = true;
                            break;
                        }
                        matches.push(json!({
                            "path": p.to_string_lossy(),
                            "line": i + 1,
                            "text": line.chars().take(240).collect::<String>()
                        }));
                    }
                }
            }
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let mut out = json!({
            "root": root.to_string_lossy(),
            "mode": mode,
            "count": matches.len(),
            "truncated": truncated,
            "elapsed_ms": elapsed_ms,
            "matches": matches
        });
        if truncated {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "hint".to_string(),
                    json!(format!(
                        "Result cap reached ({max_results}). Narrow with glob, path, or higher max_results."
                    )),
                );
            }
        }
        Ok(out)
    })
    .await?
}

struct ListState<'a> {
    root: &'a Path,
    max_items: usize,
    include_hidden: bool,
    perms: &'a crate::policy::PermissionSet,
    out: Vec<Value>,
    truncated: bool,
}

fn list_dir_recursive(dir: &Path, depth: usize, state: &mut ListState<'_>) {
    if depth == 0 || state.truncated {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.flatten().collect();
    items.sort_by_key(|e| e.file_name());

    for entry in items {
        if state.truncated {
            return;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let ft = entry.file_type().ok();
        let is_symlink = ft.as_ref().map(|t| t.is_symlink()).unwrap_or(false);
        let is_dir = !is_symlink && ft.as_ref().map(|t| t.is_dir()).unwrap_or(false);

        if !state.include_hidden {
            if name_str.starts_with('.') {
                continue;
            }
            if is_dir
                && matches!(
                    name_str.as_ref(),
                    "target" | "node_modules" | "__pycache__" | ".venv"
                )
            {
                continue;
            }
        }

        let p = entry.path();
        if crate::policy::check_path_scope(state.perms, &p.to_string_lossy()).is_err() {
            continue;
        }
        if state.out.len() >= state.max_items {
            state.truncated = true;
            return;
        }
        let meta = if is_symlink {
            fs::symlink_metadata(&p).ok()
        } else {
            entry.metadata().ok()
        };
        let rel = p.strip_prefix(state.root).unwrap_or(&p).to_string_lossy();
        #[cfg(windows)]
        let rel = rel.replace('\\', "/");
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mode = meta.as_ref().map(format_permissions).unwrap_or_default();

        state.out.push(json!({
            "path": rel,
            "kind": if is_symlink { "symlink" } else if is_dir { "dir" } else { "file" },
            "size": size,
            "mode": mode
        }));
        if is_dir && depth > 1 {
            list_dir_recursive(&p, depth - 1, state);
        }
    }
}

pub async fn fs_list(args: &Value, perms: &crate::policy::PermissionSet) -> Result<Value> {
    let perms = perms.clone();
    let path = expand_path(validate::opt_nonempty_str(args, "path", "fs_list")?.unwrap_or("."));
    let depth = validate::opt_u64(args, "depth", 2, "fs_list")?.min(6) as usize;
    let max_items = validate::opt_u64(args, "max_items", 200, "fs_list")?.min(10_000) as usize;
    let include_hidden = validate::opt_bool(args, "include_hidden", false, "fs_list")?;

    tokio::task::spawn_blocking(move || -> Result<Value> {
        if let Err(reason) = crate::policy::check_path_scope(&perms, &path.to_string_lossy()) {
            return Err(anyhow!(reason));
        }
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let hint = super::path_hints::missing_path_hint_scoped(&path, false, Some(&perms));
                return Err(anyhow!("path does not exist: {}{hint}", path.display()));
            }
            Err(e) => return Err(anyhow!("cannot access {}: {e}", path.display())),
        };
        if meta.is_file() {
            return Ok(json!({
                "path": path.to_string_lossy(),
                "kind": "file",
                "size": meta.len(),
                "mode": format_permissions(&meta)
            }));
        }
        let mut state = ListState {
            root: &path,
            max_items,
            include_hidden,
            perms: &perms,
            out: Vec::new(),
            truncated: false,
        };
        list_dir_recursive(&path, depth, &mut state);
        Ok(json!({
            "path": path.to_string_lossy(),
            "count": state.out.len(),
            "truncated": state.truncated,
            "entries": state.out
        }))
    })
    .await?
}
