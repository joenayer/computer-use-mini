//! Archive, transfer, VCS & build CLI exec wrapper payload extractors (Guardrail #147):
//! `tar`/`gtar`, `rsync`, `git`, `make`/`gmake`/`bmake`.
//! Chains DB, network, snap & tracing wrappers in `confirm_gate_exec_wrappers_gtfo_ext.rs`.

use super::exec_wrappers_infra::push_cmd_tail;
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "tar" | "gtar" => extract_tar_payloads(args, payloads),
        "rsync" => extract_rsync_payloads(args, payloads),
        "git" => extract_git_payloads(args, payloads),
        "make" | "gmake" | "bmake" => extract_make_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_ext::extract_gtfo_ext_payloads(bin, args, payloads),
    }
}

pub(super) fn push_nonempty(s: &str, payloads: &mut Vec<String>) {
    let trimmed = s.trim();
    if !trimmed.is_empty() {
        payloads.push(trimmed.to_string());
    }
}

/// Match `--name=val` or `--name val`, returning `(Some(val), step)` if matched.
pub(super) fn take_long_opt<'a>(
    args: &'a [String],
    i: usize,
    name: &str,
) -> Option<(&'a str, usize)> {
    let arg = args[i].as_str();
    if let Some(rest) = arg.strip_prefix(name) {
        if rest.is_empty() {
            return args.get(i + 1).map(|v| (v.as_str(), 2));
        }
        if let Some(val) = rest.strip_prefix('=') {
            return Some((val, 1));
        }
    }
    None
}

/// Match `--name` or any unambiguous prefix of `full` with length >= `min_len`.
pub(super) fn take_long_prefix_opt<'a>(
    args: &'a [String],
    i: usize,
    full: &str,
    min_len: usize,
) -> Option<(&'a str, usize)> {
    let arg = args[i].as_str();
    let (flag, eq_val) = arg.starts_with("--").then(|| {
        arg.split_once('=')
            .map_or((arg, None), |(f, v)| (f, Some(v)))
    })?;
    if flag.len() >= min_len && full.starts_with(flag) {
        return eq_val
            .map(|v| (v, 1))
            .or_else(|| args.get(i + 1).map(|v| (v.as_str(), 2)));
    }
    None
}

/// Match `-c val`, `-cval`, or bundled `-...c val` (when no earlier char in bundle is in `skip_short`).
pub(super) fn take_short_opt<'a>(
    args: &'a [String],
    i: usize,
    flag: char,
    skip_short: &[char],
) -> Option<(&'a str, usize)> {
    let arg = args[i].as_str();
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() < 2 {
        return None;
    }
    let body = &arg[1..];
    for (idx, ch) in body.char_indices() {
        if ch == flag {
            let tail = &body[idx + ch.len_utf8()..];
            if tail.is_empty() {
                return args.get(i + 1).map(|v| (v.as_str(), 2));
            }
            return Some((tail, 1));
        }
        if skip_short.contains(&ch) {
            return None;
        }
    }
    None
}

/// `tar`/`gtar`: `--checkpoint-action=exec=<cmd>`, `--to-command`, `--use-compress-program`/`-I`,
/// `--rsh-command`, `--info-script`/`--new-volume-script`/`-F`, plus dashless clusters.
fn extract_tar_payloads(args: &[String], payloads: &mut Vec<String>) {
    const EXEC_LONGS: &[(&str, usize)] = &[
        ("--to-command", 5),
        ("--use-compress-program", 5),
        ("--rsh-command", 6),
        ("--rmt-command", 6),
        ("--info-script", 7),
        ("--new-volume-script", 7),
    ];
    const SKIP_LONGS: &str = "--file --directory --files-from --exclude-from --exclude --checkpoint --format --blocking-factor --tape-length --label --newer --listed-incremental --starting-file --add-file --mode --owner --group --mtime --transform --xform";
    const VAL_SHORT: &[char] = &['b', 'C', 'f', 'g', 'H', 'K', 'L', 'N', 'T', 'V', 'X'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if i == 0 && !arg.starts_with('-') && arg.bytes().all(|b| b.is_ascii_alphanumeric()) {
            let mut consumed = 1usize;
            for ch in arg.chars() {
                if ch == 'I' || ch == 'F' {
                    if let Some(v) = args.get(i + consumed) {
                        push_nonempty(v, payloads);
                    }
                    consumed = consumed.saturating_add(1);
                } else if VAL_SHORT.contains(&ch) {
                    consumed = consumed.saturating_add(1);
                }
            }
            i = i.saturating_add(consumed);
            continue;
        }
        if let Some((val, step)) = take_long_prefix_opt(args, i, "--checkpoint-action", 14) {
            if let Some(cmd) = val.strip_prefix("exec=") {
                push_nonempty(cmd, payloads);
            }
            i = i.saturating_add(step);
            continue;
        }
        if let Some((val, step)) = EXEC_LONGS
            .iter()
            .find_map(|&(opt, min_len)| take_long_prefix_opt(args, i, opt, min_len))
        {
            push_nonempty(val, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() >= 2 {
            let body = &arg[1..];
            let mut consumed = 1usize;
            for (idx, ch) in body.char_indices() {
                if ch == 'I' || ch == 'F' {
                    let tail = &body[idx + ch.len_utf8()..];
                    if !tail.is_empty() {
                        push_nonempty(tail, payloads);
                    } else if let Some(v) = args.get(i + consumed) {
                        push_nonempty(v, payloads);
                        consumed = consumed.saturating_add(1);
                    }
                    break;
                }
                if VAL_SHORT.contains(&ch) {
                    if body[idx + ch.len_utf8()..].is_empty() {
                        consumed = consumed.saturating_add(1);
                    }
                    break;
                }
            }
            i = i.saturating_add(consumed);
            continue;
        }
        if arg.starts_with("--") {
            let step = step_flag_token(arg, SKIP_LONGS, &[], (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i = i.saturating_add(1);
    }
}

/// `rsync`: `-e`/`--rsh` and `--rsync-path`.
fn extract_rsync_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--temp-dir --filter --exclude --include --files-from --exclude-from --include-from --link-dest --copy-dest --compare-dest --backup-dir --suffix --bwlimit --port --address --password-file --log-file --out-format --chmod --chown --usermap --groupmap --iconv --max-size --min-size --modify-window --timeout --contimeout --block-size --compress-level --skip-compress --debug --info --remote-option --outbuf --early-input --write-batch --only-write-batch --read-batch --protocol --checksum-choice --cc --zc --zl --stop-after --stop-at";
    const SKIP_SHORT: &[char] = &['B', 'M', 'T', 'f'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((v, step)) = take_long_opt(args, i, "--rsh")
            .or_else(|| take_long_opt(args, i, "--rsync-path"))
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            push_nonempty(v, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i = i.saturating_add(1);
    }
}

fn is_git_exec_config_key(key: &str) -> bool {
    const EXACT: &str = "core.sshcommand core.fsmonitor core.pager core.editor core.askpass core.gitproxy sequence.editor diff.external credential.helper gpg.program gpg.ssh.program gpg.x509.program gpg.openpgp.program interactive.difffilter";
    let k = key.to_ascii_lowercase();
    EXACT.split_ascii_whitespace().any(|e| e == k)
        || k.starts_with("pager.")
        || (k.starts_with("credential.") && k.ends_with(".helper"))
        || (k.starts_with("filter.")
            && (k.ends_with(".clean") || k.ends_with(".smudge") || k.ends_with(".process")))
        || ((k.starts_with("mergetool.")
            || k.starts_with("difftool.")
            || k.starts_with("browser.")
            || k.starts_with("man."))
            && k.ends_with(".cmd"))
}

fn scan_git_subcmd_exec_opts(
    rest: &[String],
    exec_longs: &[&str],
    exec_short: Option<char>,
    skip_longs: &str,
    skip_short: &[char],
    payloads: &mut Vec<String>,
) {
    let mut j = 0usize;
    while j < rest.len() {
        let a = rest[j].as_str();
        if a == "--" {
            break;
        }
        if let Some((v, step)) = exec_longs
            .iter()
            .find_map(|opt| take_long_opt(rest, j, opt))
            .or_else(|| exec_short.and_then(|sh| take_short_opt(rest, j, sh, skip_short)))
        {
            push_nonempty(v, payloads);
            j = j.saturating_add(step);
            continue;
        }
        if a.starts_with('-') && a != "-" {
            let step = step_flag_token(a, skip_longs, skip_short, (false, false)).unwrap_or(1);
            j = j.saturating_add(step);
            continue;
        }
        j = j.saturating_add(1);
    }
}

/// `git`: `-c <exec-key>=<cmd>`, `submodule foreach`, `rebase -x/--exec`, `bisect run`,
/// `filter-branch`, `archive --exec`, `clone/fetch/pull/ls-remote --upload-pack`,
/// `push --receive-pack/--exec`, `difftool -x/--extcmd`.
fn extract_git_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONGS: &str = "--git-dir --work-tree --namespace --super-prefix --config-env";
    const GLOBAL_SHORT: &[char] = &['C'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if let Some((kv, step)) = take_short_opt(args, i, 'c', GLOBAL_SHORT) {
            if let Some((k, v)) = kv.split_once('=') {
                if k.to_ascii_lowercase().starts_with("alias.") {
                    if let Some(cmd) = v.trim_start().strip_prefix('!') {
                        push_nonempty(cmd, payloads);
                    }
                } else if is_git_exec_config_key(k) {
                    push_nonempty(v, payloads);
                }
            }
            i = i.saturating_add(step);
            continue;
        }
        let step = step_flag_token(arg, GLOBAL_LONGS, GLOBAL_SHORT, (false, false)).unwrap_or(1);
        i = i.saturating_add(step);
    }
    let Some(sub) = args.get(i).map(String::as_str) else {
        return;
    };
    let rest = &args[i + 1..];
    match sub {
        "submodule" => {
            if let Some(fe_idx) = rest.iter().position(|a| a == "foreach") {
                let mut j = fe_idx + 1;
                while j < rest.len() {
                    let a = rest[j].as_str();
                    if a == "--" {
                        j += 1;
                        break;
                    }
                    if a.starts_with('-') {
                        j += 1;
                        continue;
                    }
                    break;
                }
                if j < rest.len() {
                    push_cmd_tail(&rest[j..], payloads);
                }
            }
        }
        "bisect" => {
            if rest.first().map(String::as_str) == Some("run") && rest.len() > 1 {
                push_cmd_tail(&rest[1..], payloads);
            }
        }
        _ => {
            type Spec = (
                &'static [&'static str],
                Option<char>,
                &'static str,
                &'static [char],
            );
            const FILTER_BRANCH_OPTS: &[&str] = &[
                "--tree-filter",
                "--index-filter",
                "--env-filter",
                "--msg-filter",
                "--commit-filter",
                "--parent-filter",
                "--tag-name-filter",
            ];
            let spec: Option<Spec> = match sub {
                "rebase" => Some((
                    &["--exec"],
                    Some('x'),
                    "--onto --strategy --strategy-option --empty",
                    &['s', 'X', 'C'],
                )),
                "filter-branch" => Some((FILTER_BRANCH_OPTS, None, "", &[])),
                "archive" => Some((
                    &["--exec"],
                    None,
                    "--remote --format --output --prefix",
                    &['o'],
                )),
                "clone" => Some((
                    &["--upload-pack"],
                    Some('u'),
                    "--branch --depth --origin --config --reference",
                    &['b', 'o', 'c'],
                )),
                "fetch" | "pull" | "ls-remote" => Some((
                    &["--upload-pack"],
                    None,
                    "--depth --refmap --server-option",
                    &['o'],
                )),
                "push" => Some((
                    &["--receive-pack", "--exec"],
                    None,
                    "--repo --push-option",
                    &['o'],
                )),
                "difftool" => Some((&["--extcmd"], Some('x'), "--tool", &['t'])),
                _ => None,
            };
            if let Some((el, es, sl, ss)) = spec {
                scan_git_subcmd_exec_opts(rest, el, es, sl, ss, payloads);
            }
        }
    }
}

fn push_make_shell_exprs(text: &str, payloads: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 8 < bytes.len() {
        let open = if bytes[i..].starts_with(b"$(shell ") || bytes[i..].starts_with(b"$(shell\t") {
            Some((b'(', b')'))
        } else if bytes[i..].starts_with(b"${shell ") || bytes[i..].starts_with(b"${shell\t") {
            Some((b'{', b'}'))
        } else {
            None
        };
        if let Some((ob, cb)) = open {
            let start = i + 8;
            let mut depth = 1usize;
            let mut j = start;
            while j < bytes.len() && depth > 0 {
                if bytes[j] == ob {
                    depth += 1;
                } else if bytes[j] == cb {
                    depth -= 1;
                    if depth == 0 {
                        push_nonempty(&text[start..j], payloads);
                        break;
                    }
                }
                j += 1;
            }
            i = j.saturating_add(1);
            continue;
        }
        i += 1;
    }
}

/// `make`/`gmake`/`bmake`: `--eval`/`-E`, `$(shell ...)`, and `VAR!=cmd`.
fn extract_make_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str =
        "--directory --file --makefile --include-dir --old-file --assume-old --what-if --new-file --assume-new";
    const SKIP_SHORT: &[char] = &['C', 'f', 'I', 'o', 'W'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((ev, step)) =
            take_long_opt(args, i, "--eval").or_else(|| take_short_opt(args, i, 'E', SKIP_SHORT))
        {
            push_make_shell_exprs(ev, payloads);
            for line in ev.lines() {
                if let Some(tab_cmd) = line.strip_prefix('\t') {
                    push_nonempty(tab_cmd.trim_start_matches(['@', '-', '+']), payloads);
                } else if let Some((_, recipe)) = line.split_once(';') {
                    push_nonempty(recipe.trim_start_matches(['@', '-', '+']), payloads);
                } else if let Some((_, rhs)) = line.split_once("!=") {
                    push_nonempty(rhs, payloads);
                }
            }
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        if arg.contains('=') {
            push_make_shell_exprs(arg, payloads);
            if let Some((_, rhs)) = arg.split_once("!=") {
                push_nonempty(rhs, payloads);
            }
        }
        i += 1;
    }
}
