//! Polyglot, scientific, package-manager & interactive GTFOBins CLI exec wrappers (Guardrail #149):
//! `apt`/`apt-get`, `rpm`, `sftp`, `fzf` (plus `Rscript`/`R`, `julia`, `elixir`, `erl`,
//! `gnuplot`, `octave`/`octave-cli`, `guile`, `dc` in `confirm_gate_exec_wrappers_gtfo_polyglot_ext.rs`).

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_gtfo_unix::{push_fn_string_calls, read_quoted_literal};
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_polyglot_payloads(
    bin: &str,
    args: &[String],
    payloads: &mut Vec<String>,
) {
    match bin {
        "apt" | "apt-get" => extract_apt_payloads(args, payloads),
        "rpm" => extract_rpm_payloads(args, payloads),
        "sftp" => extract_sftp_payloads(args, payloads),
        "fzf" => extract_fzf_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_polyglot_ext::extract_gtfo_polyglot_ext_payloads(
            bin, args, payloads,
        ),
    }
}

/// Find the matching closing delimiter byte in `body` (after an opening `open`),
/// skipping single- and double-quoted literals and backslash escapes so quotes
/// containing closing delimiters do not truncate payloads.
pub(super) fn find_balanced_delim(body: &str, open: u8, close: u8) -> Option<usize> {
    let bytes = body.as_bytes();
    let (mut depth, mut j, mut quote) = (1usize, 0usize, 0u8);
    while j < bytes.len() {
        let b = bytes[j];
        if quote != 0 {
            if b == b'\\' && quote == b'"' {
                j = j.saturating_add(2);
                continue;
            }
            if b == quote {
                quote = 0;
            }
            j += 1;
            continue;
        }
        if b == b'\\' {
            j = j.saturating_add(2);
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = b;
        } else if open != close && b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(j);
            }
        }
        j += 1;
    }
    if quote != 0 {
        let mut raw_depth = 1usize;
        for (idx, &b) in bytes.iter().enumerate() {
            if open != close && b == open {
                raw_depth += 1;
            } else if b == close {
                raw_depth -= 1;
                if raw_depth == 0 {
                    return Some(idx);
                }
            }
        }
    }
    None
}

pub(super) fn push_balanced_paren_strings(
    tail: &str,
    allow_single: bool,
    payloads: &mut Vec<String>,
) -> usize {
    let (mut strs, mut depth, mut j) = (Vec::new(), 1usize, 0usize);
    let tb = tail.as_bytes();
    while j < tb.len() && depth > 0 {
        match tb[j] {
            b'"' => {
                if let Some((val, consumed)) = read_quoted_literal(&tail[j + 1..], '"') {
                    push_nonempty(&val, payloads);
                    strs.push(val);
                    j += 1 + consumed;
                    continue;
                }
            }
            b'\'' if allow_single => {
                if let Some((val, consumed)) = read_quoted_literal(&tail[j + 1..], '\'') {
                    push_nonempty(&val, payloads);
                    strs.push(val);
                    j += 1 + consumed;
                    continue;
                }
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    if strs.len() > 1 {
        push_nonempty(&strs.join(" "), payloads);
    }
    j
}

pub(super) fn push_multi_arg_calls(
    code: &str,
    fns: &[&str],
    allow_single: bool,
    payloads: &mut Vec<String>,
) {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched_len = 0usize;
        if i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_') {
            for &name in fns {
                if bytes[i..].starts_with(name.as_bytes()) {
                    matched_len = name.len();
                    break;
                }
            }
        }
        if matched_len > 0 {
            let after = code[i + matched_len..].trim_start();
            if let Some(tail) = after.strip_prefix('(') {
                let consumed = push_balanced_paren_strings(tail, allow_single, payloads);
                i = code.len() - tail.len() + consumed;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_apt_payloads(args: &[String], payloads: &mut Vec<String>) {
    const HOOKS: &[&str] = &[
        "apt::update::pre-invoke",
        "apt::update::post-invoke",
        "apt::update::post-invoke-success",
        "dpkg::pre-invoke",
        "dpkg::post-invoke",
        "dpkg::pre-install-pkgs",
    ];
    const SKIP_LONGS: &str = "--config-file --target-release --default-release";
    const SKIP_SHORT: &[char] = &['c', 't'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((opt, step)) =
            take_long_opt(args, i, "--option").or_else(|| take_short_opt(args, i, 'o', SKIP_SHORT))
        {
            if let Some((k, v)) = opt.split_once('=') {
                let kl = k.trim().trim_end_matches("::").to_ascii_lowercase();
                if HOOKS.iter().any(|&h| kl == h) {
                    push_nonempty(v, payloads);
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
        i += 1;
    }
}

fn push_rpm_macros(expr: &str, payloads: &mut Vec<String>) {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'%' && bytes[i + 1] == b'(' {
            let body = &expr[i + 2..];
            if let Some(pos) = find_balanced_delim(body, b'(', b')') {
                push_nonempty(&body[..pos], payloads);
                i += 2 + pos + 1;
                continue;
            }
        }
        i += 1;
    }
    push_fn_string_calls(
        expr,
        &["os.execute", "io.popen"],
        (true, false, true),
        payloads,
    );
    push_multi_arg_calls(expr, &["rpm.execute"], true, payloads);
}

fn extract_rpm_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--macros --rcfile --dbpath --root --queryformat";
    const SKIP_SHORT: &[char] = &['r'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((expr, step)) = take_long_opt(args, i, "--eval")
            .or_else(|| take_short_opt(args, i, 'E', SKIP_SHORT))
            .or_else(|| take_long_opt(args, i, "--define"))
            .or_else(|| take_short_opt(args, i, 'D', SKIP_SHORT))
        {
            push_rpm_macros(expr, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}

fn extract_sftp_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['B', 'b', 'c', 'F', 'i', 'J', 'l', 'P', 'R', 's'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((prog, step)) = take_short_opt(args, i, 'S', SKIP_SHORT)
            .or_else(|| take_short_opt(args, i, 'D', SKIP_SHORT))
        {
            push_nonempty(prog, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some((opt, step)) = take_short_opt(args, i, 'o', SKIP_SHORT) {
            let t = opt.trim();
            let lc = t.to_ascii_lowercase();
            for key in [
                "proxycommand",
                "localcommand",
                "remotecommand",
                "knownhostscommand",
            ] {
                if lc.starts_with(key) {
                    let rest = t[key.len()..].trim_start();
                    if let Some(cmd) = rest.strip_prefix('=') {
                        push_nonempty(cmd, payloads);
                    } else if !rest.is_empty()
                        && t.as_bytes()
                            .get(key.len())
                            .is_some_and(u8::is_ascii_whitespace)
                    {
                        push_nonempty(rest, payloads);
                    }
                }
            }
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, "", SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}

fn fzf_matching_close(open: u8) -> Option<u8> {
    match open {
        b'(' => Some(b')'),
        b'{' => Some(b'}'),
        b'[' => Some(b']'),
        b'<' => Some(b'>'),
        b'+' | b'~' | b'!' | b'@' | b'#' | b'$' | b'%' | b'^' | b'&' | b'*' | b';' | b'/'
        | b'|' => Some(open),
        _ => None,
    }
}

fn match_fzf_action_len(bytes: &[u8]) -> Option<usize> {
    const EXACT: &[&str] = &[
        "execute-silent",
        "execute",
        "become",
        "reload-sync",
        "reload",
        "change-preview",
        "preview",
        "transform",
    ];
    if bytes
        .get(..10)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"transform-"))
    {
        let mut len = 10usize;
        while len < bytes.len() && (bytes[len].is_ascii_alphanumeric() || bytes[len] == b'-') {
            len += 1;
        }
        return Some(len);
    }
    for &act in EXACT {
        if bytes
            .get(..act.len())
            .is_some_and(|b| b.eq_ignore_ascii_case(act.as_bytes()))
        {
            return Some(act.len());
        }
    }
    None
}

fn push_fzf_bind_actions(bind: &str, payloads: &mut Vec<String>) {
    let bytes = bind.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'-') {
            if let Some(act_len) = match_fzf_action_len(&bytes[i..]) {
                if let Some(&open) = bytes.get(i + act_len) {
                    if let Some(close) = fzf_matching_close(open) {
                        let body = &bind[i + act_len + 1..];
                        if let Some(pos) = find_balanced_delim(body, open, close) {
                            push_nonempty(&body[..pos], payloads);
                            i += act_len + 1 + pos + 1;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

fn extract_fzf_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--delimiter --nth --with-nth --tiebreak --height --min-height --layout --border --margin --padding --prompt --pointer --marker --header --query --filter --expect --color --history --preview-window";
    const SKIP_SHORT: &[char] = &['d', 'n', 'q', 'f', 'e'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((v, step)) = take_long_opt(args, i, "--preview") {
            push_nonempty(v, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some((v, step)) = take_long_opt(args, i, "--bind") {
            push_fzf_bind_actions(v, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}
