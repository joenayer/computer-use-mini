use super::{expand_path, validate};
use anyhow::{anyhow, Result};
use ignore::WalkBuilder;
use regex::{Regex, RegexBuilder};
use serde_json::{json, Value};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const MAX_SEARCH_FILE_BYTES: u64 = 4 * 1024 * 1024;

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

fn glob_to_regex(glob: &str) -> Result<Regex> {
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
    Ok(Regex::new(&re)?)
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
            if matches.len() >= max_results {
                truncated = true;
                break;
            }
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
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
                if !gre.is_match(&target) {
                    continue;
                }
            }

            if mode == "files" {
                let s = p.to_string_lossy();
                if re.is_match(&s) {
                    matches.push(json!({"path": s}));
                    if matches.len() >= max_results {
                        truncated = true;
                        break;
                    }
                }
            } else {
                if entry.metadata().map(|m| m.len()).unwrap_or(0) > MAX_SEARCH_FILE_BYTES {
                    continue;
                }
                if let Ok(bytes) = fs::read(p) {
                    if bytes.len() > MAX_SEARCH_FILE_BYTES as usize
                        || bytes[..bytes.len().min(8192)].contains(&0)
                    {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&bytes);
                    if !re.is_match(&text) {
                        continue;
                    }
                    for (i, line) in text.lines().enumerate() {
                        if re.is_match(line) {
                            matches.push(json!({
                                "path": p.to_string_lossy(),
                                "line": i + 1,
                                "text": line.chars().take(240).collect::<String>()
                            }));
                            if matches.len() >= max_results {
                                truncated = true;
                                break;
                            }
                        }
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

fn list_dir_recursive(
    dir: &Path,
    root: &Path,
    depth: usize,
    max_items: usize,
    include_hidden: bool,
    perms: &crate::policy::PermissionSet,
    out: &mut Vec<Value>,
) {
    if depth == 0 || out.len() >= max_items {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.flatten().collect();
    items.sort_by_key(|e| e.file_name());

    for entry in items {
        if out.len() >= max_items {
            break;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let ft = entry.file_type().ok();
        let is_symlink = ft.as_ref().map(|t| t.is_symlink()).unwrap_or(false);
        let is_dir = !is_symlink && ft.as_ref().map(|t| t.is_dir()).unwrap_or(false);
        let meta = if is_symlink {
            fs::symlink_metadata(entry.path()).ok()
        } else {
            entry.metadata().ok()
        };

        if !include_hidden {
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
        if crate::policy::check_path_scope(perms, &p.to_string_lossy()).is_err() {
            continue;
        }
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy();
        #[cfg(windows)]
        let rel = rel.replace('\\', "/");
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mode = meta.as_ref().map(format_permissions).unwrap_or_default();

        out.push(json!({
            "path": rel,
            "kind": if is_symlink { "symlink" } else if is_dir { "dir" } else { "file" },
            "size": size,
            "mode": mode
        }));
        if is_dir && depth > 1 {
            list_dir_recursive(&p, root, depth - 1, max_items, include_hidden, perms, out);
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
        if !path.exists() {
            return Err(anyhow!("path does not exist: {}", path.display()));
        }
        if let Err(reason) = crate::policy::check_path_scope(&perms, &path.to_string_lossy()) {
            return Err(anyhow!(reason));
        }
        if path.is_file() {
            let meta = fs::metadata(&path)?;
            return Ok(json!({
                "path": path.to_string_lossy(),
                "kind": "file",
                "size": meta.len(),
                "mode": format_permissions(&meta)
            }));
        }
        let mut out = Vec::new();
        list_dir_recursive(
            &path,
            &path,
            depth,
            max_items,
            include_hidden,
            &perms,
            &mut out,
        );
        Ok(json!({
            "path": path.to_string_lossy(),
            "count": out.len(),
            "truncated": out.len() >= max_items,
            "entries": out
        }))
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching_exact_and_wildcards() {
        let rs_re = glob_to_regex("*.rs").unwrap();
        assert!(rs_re.is_match("main.rs"));
        assert!(!rs_re.is_match("foo.rs.bak"));
        assert!(!rs_re.is_match("src/main.rs"));

        let py_re = glob_to_regex("test_*.py").unwrap();
        assert!(py_re.is_match("test_alpha.py"));
        assert!(py_re.is_match("test_.py"));
        assert!(!py_re.is_match("my_test_alpha.py"));
        assert!(!py_re.is_match("test_alpha.py.bak"));

        let brace_re = glob_to_regex("*.{rs,toml}").unwrap();
        assert!(brace_re.is_match("Cargo.toml"));
        assert!(brace_re.is_match("lib.rs"));
        assert!(!brace_re.is_match("lib.rs.orig"));

        let q_re = glob_to_regex("a?.txt").unwrap();
        assert!(q_re.is_match("a1.txt"));
        assert!(!q_re.is_match("a12.txt"));
    }

    #[tokio::test]
    async fn fs_list_hidden_filtering() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_list_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join(".git/objects")).unwrap();
        fs::create_dir_all(dir.join("target/debug")).unwrap();
        fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(dir.join("__pycache__")).unwrap();
        fs::create_dir_all(dir.join(".venv/bin")).unwrap();
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join(".env"), "SECRET=1").unwrap();
        fs::write(dir.join("src/main.rs"), "fn main() {}").unwrap();

        let perms = crate::policy::PermissionSet::default();
        let default_res = fs_list(
            &json!({
                "path": dir.to_string_lossy(),
                "depth": 3
            }),
            &perms,
        )
        .await
        .unwrap();
        let default_paths: Vec<String> = default_res["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["path"].as_str().map(|s| s.to_string()))
            .collect();
        assert!(default_paths.contains(&"src".to_string()));
        assert!(default_paths.contains(&"src/main.rs".to_string()));
        assert!(!default_paths.iter().any(|p| p.contains(".git")));
        assert!(!default_paths.iter().any(|p| p.contains("target")));
        assert!(!default_paths.iter().any(|p| p.contains("node_modules")));
        assert!(!default_paths.iter().any(|p| p.contains("__pycache__")));
        assert!(!default_paths.iter().any(|p| p.contains(".venv")));
        assert!(!default_paths.iter().any(|p| p.contains(".env")));

        let hidden_res = fs_list(
            &json!({
                "path": dir.to_string_lossy(),
                "depth": 2,
                "include_hidden": true
            }),
            &perms,
        )
        .await
        .unwrap();
        let hidden_paths: Vec<String> = hidden_res["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["path"].as_str().map(|s| s.to_string()))
            .collect();
        assert!(hidden_paths.contains(&".git".to_string()));
        assert!(hidden_paths.contains(&".env".to_string()));
        assert!(hidden_paths.contains(&"target".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fs_list_reports_cyclic_dir_symlink_without_recursing() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_sym_list_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let loop_link = dir.join("self_loop");
        std::os::unix::fs::symlink(&dir, &loop_link).unwrap();

        let perms = crate::policy::PermissionSet::default();
        let res = fs_list(
            &json!({
                "path": dir.to_string_lossy(),
                "depth": 4
            }),
            &perms,
        )
        .await
        .unwrap();
        let entries = res["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["path"], "self_loop");
        assert_eq!(entries[0]["kind"], "symlink");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_search_and_list_enforce_denied_paths_and_protected_files() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_scope_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("public")).unwrap();
        fs::create_dir_all(dir.join("secret")).unwrap();
        fs::write(dir.join("public/ok.txt"), "needle visible").unwrap();
        fs::write(dir.join("secret/hidden.txt"), "needle secret").unwrap();

        let mut perms = crate::policy::PermissionSet::from_preset("readonly");
        perms.allow_destructive = false;
        perms.denied_paths = vec![dir.join("secret").to_string_lossy().to_string()];

        let search_content = fs_search(
            &json!({
                "path": dir.to_string_lossy(),
                "pattern": "needle",
                "mode": "content"
            }),
            &perms,
        )
        .await
        .unwrap();
        let content_matches = search_content["matches"].as_array().unwrap();
        assert_eq!(content_matches.len(), 1);
        assert!(content_matches[0]["path"]
            .as_str()
            .unwrap()
            .ends_with("ok.txt"));

        let search_files = fs_search(
            &json!({
                "path": dir.to_string_lossy(),
                "pattern": "txt",
                "mode": "files"
            }),
            &perms,
        )
        .await
        .unwrap();
        let file_matches = search_files["matches"].as_array().unwrap();
        assert_eq!(file_matches.len(), 1);
        assert!(file_matches[0]["path"]
            .as_str()
            .unwrap()
            .ends_with("ok.txt"));

        let listed = fs_list(
            &json!({
                "path": dir.to_string_lossy(),
                "depth": 3
            }),
            &perms,
        )
        .await
        .unwrap();
        let paths: Vec<String> = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["path"].as_str().map(String::from))
            .collect();
        assert!(paths.iter().any(|p| p == "public/ok.txt"));
        assert!(!paths.iter().any(|p| p.contains("secret")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_search_reports_elapsed_ms_and_truncation_hint() {
        let dir = std::env::temp_dir().join(format!("mini_mcpd_trunc_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("a.txt"),
            "match one\nmatch two\nmatch three\nmatch four\nmatch five\n",
        )
        .unwrap();
        fs::write(dir.join("b.txt"), "other").unwrap();
        fs::write(dir.join("c.txt"), "other").unwrap();

        let perms = crate::policy::PermissionSet::default();

        // Under cap: truncated == false, elapsed_ms present, no hint
        let under = fs_search(
            &json!({
                "path": dir.to_string_lossy(),
                "pattern": "match",
                "mode": "content",
                "max_results": 10
            }),
            &perms,
        )
        .await
        .unwrap();
        assert_eq!(under["count"], json!(5));
        assert_eq!(under["truncated"], json!(false));
        assert!(under["elapsed_ms"].is_u64(), "expected elapsed_ms u64");
        assert!(
            under.get("hint").is_none(),
            "expected no hint when not truncated"
        );

        // Hit cap in content mode: truncated == true, elapsed_ms present, actionable hint
        let capped = fs_search(
            &json!({
                "path": dir.to_string_lossy(),
                "pattern": "match",
                "mode": "content",
                "max_results": 2
            }),
            &perms,
        )
        .await
        .unwrap();
        assert_eq!(capped["count"], json!(2));
        assert_eq!(capped["truncated"], json!(true));
        assert!(capped["elapsed_ms"].is_u64(), "expected elapsed_ms u64");
        let hint = capped["hint"].as_str().expect("expected truncation hint");
        assert!(
            hint.contains("(2)")
                && hint.contains("glob")
                && hint.contains("path")
                && hint.contains("max_results"),
            "unexpected hint: {hint}"
        );

        // Hit cap in files mode: truncated == true, elapsed_ms present, actionable hint
        let files_capped = fs_search(
            &json!({
                "path": dir.to_string_lossy(),
                "pattern": "\\.txt$",
                "mode": "files",
                "max_results": 2
            }),
            &perms,
        )
        .await
        .unwrap();
        assert_eq!(files_capped["count"], json!(2));
        assert_eq!(files_capped["truncated"], json!(true));
        assert!(files_capped["elapsed_ms"].is_u64());
        assert!(files_capped["hint"]
            .as_str()
            .unwrap_or("")
            .contains("Result cap reached (2)"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_search_rejects_empty_pattern() {
        let dir = std::env::temp_dir().join(format!("cum_search_empty_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let perms = crate::policy::PermissionSet::from_preset("full");
        let err = fs_search(
            &json!({"path": dir.to_string_lossy(), "pattern": ""}),
            &perms,
        )
        .await
        .expect_err("empty pattern must be rejected");
        assert!(
            err.to_string()
                .contains("'pattern' must not be empty (use fs_list to browse files)"),
            "unexpected error: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fs_search_and_list_reject_invalid_parameter_types() {
        let dir = std::env::temp_dir().join(format!("cum_srch_val_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let perms = crate::policy::PermissionSet::from_preset("full");

        for (case, args, expect) in [
            (
                "fs_search unknown mode",
                json!({"path": dir.to_string_lossy(), "pattern": "x", "mode": "typo"}),
                "unknown fs_search mode 'typo'",
            ),
            (
                "fs_search non-string mode",
                json!({"path": dir.to_string_lossy(), "pattern": "x", "mode": 123}),
                "'mode' must be a string",
            ),
            (
                "fs_search non-bool ignore_case",
                json!({"path": dir.to_string_lossy(), "pattern": "x", "ignore_case": "false"}),
                "'ignore_case' must be a boolean",
            ),
            (
                "fs_search non-bool literal",
                json!({"path": dir.to_string_lossy(), "pattern": "x", "literal": "true"}),
                "'literal' must be a boolean",
            ),
            (
                "fs_search non-bool include_hidden",
                json!({"path": dir.to_string_lossy(), "pattern": "x", "include_hidden": 1}),
                "'include_hidden' must be a boolean",
            ),
            (
                "fs_search negative max_results",
                json!({"path": dir.to_string_lossy(), "pattern": "x", "max_results": -5}),
                "'max_results' must be a non-negative integer",
            ),
            (
                "fs_search non-string glob",
                json!({"path": dir.to_string_lossy(), "pattern": "x", "glob": 99}),
                "'glob' must be a string",
            ),
            (
                "fs_search blank path",
                json!({"path": "  ", "pattern": "x"}),
                "'path' must be a non-empty string",
            ),
        ] {
            let err = fs_search(&args, &perms)
                .await
                .expect_err(&format!("expected error for {case}"))
                .to_string();
            assert!(err.contains(expect), "{case}: got {err}");
        }

        for (case, args, expect) in [
            (
                "fs_list negative depth",
                json!({"path": dir.to_string_lossy(), "depth": -1}),
                "'depth' must be a non-negative integer",
            ),
            (
                "fs_list non-int max_items",
                json!({"path": dir.to_string_lossy(), "max_items": "50"}),
                "'max_items' must be a non-negative integer",
            ),
            (
                "fs_list non-bool include_hidden",
                json!({"path": dir.to_string_lossy(), "include_hidden": "true"}),
                "'include_hidden' must be a boolean",
            ),
            (
                "fs_list blank path",
                json!({"path": "   "}),
                "'path' must be a non-empty string",
            ),
        ] {
            let err = fs_list(&args, &perms)
                .await
                .expect_err(&format!("expected error for {case}"))
                .to_string();
            assert!(err.contains(expect), "{case}: got {err}");
        }

        // Trimmed mode & explicit null defaults must succeed
        let ok_search = fs_search(
            &json!({
                "path": dir.to_string_lossy(),
                "pattern": ".*",
                "mode": " files ",
                "ignore_case": null,
                "literal": null,
                "include_hidden": null,
                "max_results": null,
                "glob": null
            }),
            &perms,
        )
        .await
        .unwrap();
        assert_eq!(ok_search["mode"], json!("files"));

        let ok_list = fs_list(
            &json!({
                "path": dir.to_string_lossy(),
                "depth": null,
                "max_items": null,
                "include_hidden": null
            }),
            &perms,
        )
        .await
        .unwrap();
        assert!(ok_list["entries"].is_array());
        let _ = fs::remove_dir_all(&dir);
    }
}
