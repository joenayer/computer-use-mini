//! Classic Unix GTFOBins editor/archive/pager/net/script CLI exec wrapper extractors (Guardrail #148):
//! `emacs`/`emacsclient`, `zip`, `sort`, `split`, `tcpdump`, `scp`, `man`, `less`/`more`, `php`, `lua`/`luajit`.

use super::exec_wrappers_gtfo::{
    push_nonempty, take_long_opt, take_long_prefix_opt, take_short_opt,
};
use super::exec_wrappers_gtfo_unix::{push_fn_string_calls, read_quoted_literal};
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_unix_ext_payloads(
    bin: &str,
    args: &[String],
    payloads: &mut Vec<String>,
) {
    match bin {
        "emacs" | "emacsclient" => extract_emacs_payloads(args, payloads),
        "zip" => extract_zip_payloads(args, payloads),
        "sort" => extract_flag_exec_payloads(
            args,
            &[("--compress-program", 12)],
            &[],
            "--key --field-separator --output --temporary-directory --buffer-size --files0-from --batch-size --parallel --random-source --sort",
            &['k', 't', 'o', 'T', 'S'],
            payloads,
        ),
        "split" => extract_flag_exec_payloads(
            args,
            &[("--filter", 4)],
            &[],
            "--suffix-length --additional-suffix --bytes --line-bytes --lines --number --separator",
            &['a', 'b', 'C', 'l', 'n', 't'],
            payloads,
        ),
        "tcpdump" => extract_flag_exec_payloads(
            args,
            &[],
            &['z'],
            "--buffer-size --interface --time-stamp-type --time-stamp-precision --direction --snapshot-length --relinquish-privileges",
            &['B', 'c', 'C', 'E', 'F', 'G', 'i', 'j', 'm', 'M', 'Q', 'r', 's', 'T', 'V', 'w', 'W', 'y', 'Z'],
            payloads,
        ),
        "scp" => extract_scp_payloads(args, payloads),
        "man" => extract_man_payloads(args, payloads),
        "less" | "more" => extract_less_payloads(args, payloads),
        "php" => extract_php_payloads(args, payloads),
        "lua" | "luajit" => extract_lua_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_polyglot::extract_gtfo_polyglot_payloads(
            bin, args, payloads,
        ),
    }
}

fn extract_flag_exec_payloads(
    args: &[String],
    prefix_longs: &[(&str, usize)],
    exec_shorts: &[char],
    skip_longs: &str,
    skip_shorts: &[char],
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((v, step)) = prefix_longs
            .iter()
            .find_map(|&(opt, min_len)| take_long_prefix_opt(args, i, opt, min_len))
            .or_else(|| {
                exec_shorts
                    .iter()
                    .find_map(|&ch| take_short_opt(args, i, ch, skip_shorts))
            })
        {
            push_nonempty(v, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, skip_longs, skip_shorts, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}

fn extract_zip_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['b', 'n', 't', 'x', 'i', 'P', 'O', 's'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-TT" {
            if let Some(v) = args.get(i + 1) {
                push_nonempty(v, payloads);
            }
            i = i.saturating_add(2);
            continue;
        }
        if let Some((v, step)) = take_long_opt(args, i, "--unzip-command") {
            push_nonempty(v, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg == "-tt" || arg == "-ws" {
            i = i.saturating_add(2);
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

fn extract_scp_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['c', 'F', 'i', 'J', 'l', 'P'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((prog, step)) = take_short_opt(args, i, 'S', SKIP_SHORT) {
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

fn extract_man_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--config-file --locale --systems --manpath --prompt --recode --sections --preprocessor --encoding --troff-device";
    const SKIP_SHORT: &[char] = &['C', 'L', 'm', 'M', 'p', 'r', 'R', 's', 'S'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((v, step)) = take_long_prefix_opt(args, i, "--pager", 7)
            .or_else(|| take_short_opt(args, i, 'P', SKIP_SHORT))
        {
            push_nonempty(v, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some(v) = arg
            .strip_prefix("--html=")
            .or_else(|| arg.strip_prefix("-H").filter(|s| !s.is_empty()))
        {
            push_nonempty(v, payloads);
            i += 1;
            continue;
        }
        if arg == "--html" || arg == "-H" {
            i += 1;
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

fn extract_less_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['b', 'h', 'j', 'k', 'o', 'O', 'p', 'P', 't', 'T', 'x', 'z'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((v, step)) = take_long_opt(args, i, "--cmd") {
            if let Some(cmd) = v.trim_start().strip_prefix('!') {
                push_nonempty(cmd, payloads);
            }
            i = i.saturating_add(step);
            continue;
        }
        if let Some(cmd) = arg.strip_prefix("+!") {
            push_nonempty(cmd, payloads);
            i += 1;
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

fn push_php_backticks(code: &str, payloads: &mut Vec<String>) {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                if let Some((_, consumed)) = read_quoted_literal(&code[i + 1..], bytes[i] as char) {
                    i += 1 + consumed;
                    continue;
                }
                break;
            }
            b'`' => {
                if let Some((bt, consumed)) = read_quoted_literal(&code[i + 1..], '`') {
                    push_nonempty(&bt, payloads);
                    i += 1 + consumed;
                    continue;
                }
                break;
            }
            _ => i += 1,
        }
    }
}

fn extract_php_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FNS: &[&str] = &[
        "system",
        "exec",
        "passthru",
        "shell_exec",
        "popen",
        "proc_open",
    ];
    const SKIP_LONGS: &str = "--php-ini --define --file";
    const SKIP_SHORT: &[char] = &['c', 'd', 'f', 'F', 'z'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--run")
            .or_else(|| take_long_opt(args, i, "--process-code"))
            .or_else(|| take_long_opt(args, i, "--process-begin"))
            .or_else(|| take_long_opt(args, i, "--process-end"))
            .or_else(|| take_short_opt(args, i, 'r', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'R', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'B', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'E', SKIP_SHORT))
        {
            push_fn_string_calls(code, FNS, (true, true, false), payloads);
            push_php_backticks(code, payloads);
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

fn extract_lua_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FNS: &[&str] = &["os.execute", "io.popen"];
    const SKIP_SHORT: &[char] = &['l'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_short_opt(args, i, 'e', SKIP_SHORT) {
            push_fn_string_calls(code, FNS, (true, false, true), payloads);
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

fn push_emacs_lisp(expr: &str, payloads: &mut Vec<String>) {
    const FORMS: &[(&str, bool)] = &[
        ("(shell-command-to-string", false),
        ("(shell-command", false),
        ("(async-shell-command", false),
        ("(call-process-shell-command", false),
        ("(start-process-shell-command", true),
        ("(process-lines", true),
        ("(call-process", true),
    ];
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched = None;
        for &(form, multi_arg) in FORMS {
            if bytes[i..].starts_with(form.as_bytes())
                && bytes
                    .get(i + form.len())
                    .is_some_and(u8::is_ascii_whitespace)
            {
                matched = Some((form.len(), multi_arg));
                break;
            }
        }
        if let Some((mlen, multi_arg)) = matched {
            let tail = &expr[i + mlen..];
            if !multi_arg {
                if let Some(inner) = tail.trim_start().strip_prefix('"') {
                    if let Some((val, consumed)) = read_quoted_literal(inner, '"') {
                        push_nonempty(&val, payloads);
                        i = expr.len() - inner.len() + consumed;
                        continue;
                    }
                }
            } else {
                let (mut strs, mut depth, mut j) = (Vec::new(), 1usize, 0usize);
                let tb = tail.as_bytes();
                while j < tb.len() && depth > 0 {
                    match tb[j] {
                        b'"' => {
                            if let Some((val, consumed)) = read_quoted_literal(&tail[j + 1..], '"')
                            {
                                push_nonempty(&val, payloads);
                                strs.push(val);
                                j += 1 + consumed;
                                continue;
                            }
                            break;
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
                i += mlen + j;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_emacs_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str =
        "--load --funcall --socket-name --server-file --directory --chdir --script";
    const SKIP_SHORT: &[char] = &['l', 'f', 's', 'L', 'u'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((expr, step)) = take_long_opt(args, i, "--eval")
            .or_else(|| take_long_opt(args, i, "--execute"))
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            push_emacs_lisp(expr, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some((ed, step)) = take_long_opt(args, i, "--alternate-editor")
            .or_else(|| take_short_opt(args, i, 'a', SKIP_SHORT))
        {
            push_nonempty(ed, payloads);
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
