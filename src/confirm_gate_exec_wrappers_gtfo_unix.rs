//! Classic Unix GTFOBins text/editor CLI exec wrapper payload extractors (Guardrail #148):
//! `awk`/`gawk`/`mawk`/`nawk`, `sed`/`gsed`, `vim`/`vi`/`nvim`/`ex`/`view`/`vimdiff`.

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_unix_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "awk" | "gawk" | "mawk" | "nawk" => extract_awk_payloads(args, payloads),
        "sed" | "gsed" => extract_sed_payloads(args, payloads),
        "vim" | "vi" | "nvim" | "ex" | "view" | "vimdiff" => extract_vim_payloads(args, payloads),
        _ => {
            super::exec_wrappers_gtfo_unix_ext::extract_gtfo_unix_ext_payloads(bin, args, payloads)
        }
    }
}

pub(super) fn read_quoted_literal(inner: &str, quote: char) -> Option<(String, usize)> {
    let mut buf = String::new();
    let mut esc = false;
    for (rel, ch) in inner.char_indices() {
        if esc {
            buf.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == quote {
            return Some((buf, rel + ch.len_utf8()));
        } else {
            buf.push(ch);
        }
    }
    None
}

pub(super) fn push_fn_string_calls(
    code: &str,
    fns: &[&str],
    opts: (bool, bool, bool),
    payloads: &mut Vec<String>,
) {
    let (allow_single, case_insensitive, allow_bare_string) = opts;
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched_len = 0usize;
        if i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'.')
        {
            for &name in fns {
                if bytes[i..].get(..name.len()).is_some_and(|b| {
                    if case_insensitive {
                        b.eq_ignore_ascii_case(name.as_bytes())
                    } else {
                        b == name.as_bytes()
                    }
                }) {
                    matched_len = name.len();
                    break;
                }
            }
        }
        if matched_len > 0 {
            let after = code[i + matched_len..].trim_start();
            let target = after
                .strip_prefix('(')
                .map(str::trim_start)
                .or_else(|| allow_bare_string.then_some(after));
            if let Some(arg_src) = target {
                let quoted = arg_src.strip_prefix('"').map(|s| ('"', s)).or_else(|| {
                    allow_single
                        .then(|| arg_src.strip_prefix('\'').map(|s| ('\'', s)))
                        .flatten()
                });
                if let Some((q, inner)) = quoted {
                    if let Some((val, consumed)) = read_quoted_literal(inner, q) {
                        push_nonempty(&val, payloads);
                        i = code.len() - inner.len() + consumed;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

fn push_awk_pipes(prog: &str, payloads: &mut Vec<String>) {
    let bytes = prog.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'|' && (i == 0 || bytes[i - 1] != b'|') && bytes.get(i + 1) != Some(&b'|') {
            let rest = &prog[i + 1..];
            let after = rest.strip_prefix('&').unwrap_or(rest).trim_start();
            if let Some(inner) = after.strip_prefix('"') {
                if let Some((val, consumed)) = read_quoted_literal(inner, '"') {
                    push_nonempty(&val, payloads);
                    i = prog.len() - inner.len() + consumed;
                    continue;
                }
            }
        } else if bytes[i] == b'"' {
            let inner = &prog[i + 1..];
            if let Some((val, consumed)) = read_quoted_literal(inner, '"') {
                let tail = inner[consumed..].trim_start();
                if let Some(after_pipe) = tail
                    .strip_prefix("|&")
                    .or_else(|| tail.strip_prefix('|'))
                    .map(str::trim_start)
                {
                    if after_pipe.starts_with("getline") {
                        push_nonempty(&val, payloads);
                    }
                }
                i = i + 1 + consumed;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_awk_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--field-separator --assign --file --include --load --exec";
    const SKIP_SHORT: &[char] = &['F', 'v', 'f', 'i', 'l', 'E', 'W'];
    let (mut i, mut saw_prog_opt, mut end_opts) = (0usize, false, false);
    while i < args.len() {
        let arg = args[i].as_str();
        if !end_opts && arg == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts {
            if let Some((prog, step)) = take_long_opt(args, i, "--source")
                .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
            {
                saw_prog_opt = true;
                push_fn_string_calls(prog, &["system"], (false, false, false), payloads);
                push_awk_pipes(prog, payloads);
                i = i.saturating_add(step);
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                if arg.starts_with("-f")
                    || arg == "--file"
                    || arg.starts_with("--file=")
                    || arg.starts_with("-E")
                    || arg == "--exec"
                    || arg.starts_with("--exec=")
                {
                    saw_prog_opt = true;
                }
                let step =
                    step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
                i = i.saturating_add(step);
                continue;
            }
        }
        if !saw_prog_opt {
            saw_prog_opt = true;
            push_fn_string_calls(arg, &["system"], (false, false, false), payloads);
            push_awk_pipes(arg, payloads);
        }
        i += 1;
    }
}

fn skip_sed_regex(after: &str, delim: char) -> Option<usize> {
    let mut esc = false;
    for (idx, ch) in after.char_indices() {
        if esc {
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == delim {
            return Some(idx + ch.len_utf8());
        }
    }
    None
}

fn parse_sed_subst<'a>(after_s: &'a str, payloads: &mut Vec<String>) -> Option<&'a str> {
    let delim = after_s.chars().next()?;
    if delim.is_ascii_alphanumeric() || delim.is_ascii_whitespace() || delim == '\\' {
        return None;
    }
    let body = &after_s[delim.len_utf8()..];
    let (mut part, mut esc, mut repl, mut has_e, mut saw_w) =
        (0u8, false, String::new(), false, false);
    for (idx, ch) in body.char_indices() {
        if esc {
            if part == 1 {
                if ch != delim {
                    repl.push('\\');
                }
                repl.push(ch);
            }
            esc = false;
            continue;
        }
        if ch == '\\' {
            esc = true;
            continue;
        }
        if part < 2 && ch == delim {
            part += 1;
            continue;
        }
        if part == 1 {
            repl.push(ch);
        } else if part == 2 {
            if !saw_w && (ch == ';' || ch == '}') {
                if has_e {
                    push_nonempty(&repl, payloads);
                }
                return Some(&body[idx + 1..]);
            }
            if ch == 'w' || ch == 'W' {
                saw_w = true;
            } else if !saw_w && ch == 'e' {
                has_e = true;
            }
        }
    }
    if part == 2 && has_e {
        push_nonempty(&repl, payloads);
    }
    None
}

fn push_sed_line(line: &str, payloads: &mut Vec<String>) {
    let (mut rest, mut brace_depth) = (line, 0usize);
    while !rest.is_empty() {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix(';') {
            rest = after;
            continue;
        } else if let Some(after) = rest.strip_prefix('{') {
            brace_depth += 1;
            rest = after;
            continue;
        } else if let Some(after) = rest.strip_prefix('}') {
            brace_depth = brace_depth.saturating_sub(1);
            rest = after;
            continue;
        } else if rest.is_empty() || rest.starts_with('#') {
            break;
        }
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix('/') {
                let Some(pos) = skip_sed_regex(after, '/') else {
                    return;
                };
                rest = &after[pos..];
                continue;
            }
            if let Some(after_bs) = rest.strip_prefix('\\') {
                if let Some(delim) = after_bs.chars().next() {
                    let body = &after_bs[delim.len_utf8()..];
                    let Some(pos) = skip_sed_regex(body, delim) else {
                        return;
                    };
                    rest = &body[pos..];
                    continue;
                }
            }
            let trimmed = rest.trim_start_matches(|c: char| {
                c.is_ascii_digit() || matches!(c, '$' | ',' | '+' | '~' | '!')
            });
            if trimmed.len() == rest.len() {
                break;
            }
            rest = trimmed;
        }
        rest = rest.trim_start();
        if rest.starts_with('{') || rest.starts_with('}') {
            continue;
        }
        if let Some(after_e) = rest
            .strip_prefix('e')
            .filter(|s| s.starts_with(|c: char| c.is_ascii_whitespace()))
        {
            let cmd = if brace_depth > 0 {
                after_e.trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '}')
            } else {
                after_e
            };
            push_nonempty(cmd, payloads);
            return;
        }
        if let Some(after_s) = rest.strip_prefix('s') {
            let Some(next_rest) = parse_sed_subst(after_s, payloads) else {
                return;
            };
            rest = next_rest;
            continue;
        }
        let Some(pos) = rest.find([';', '{', '}']) else {
            break;
        };
        rest = rest[pos..].strip_prefix(';').unwrap_or(&rest[pos..]);
    }
}

fn extract_sed_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--file --line-length";
    const SKIP_SHORT: &[char] = &['f', 'l'];
    let (mut i, mut saw_script, mut end_opts) = (0usize, false, false);
    while i < args.len() {
        let arg = args[i].as_str();
        if !end_opts && arg == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts {
            if let Some((sc, step)) = take_long_opt(args, i, "--expression")
                .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
            {
                saw_script = true;
                for line in sc.lines() {
                    push_sed_line(line, payloads);
                }
                i = i.saturating_add(step);
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                if arg.starts_with("-f") || arg == "--file" || arg.starts_with("--file=") {
                    saw_script = true;
                }
                let step =
                    step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
                i = i.saturating_add(step);
                continue;
            }
        }
        if !saw_script {
            saw_script = true;
            for line in arg.lines() {
                push_sed_line(line, payloads);
            }
        }
        i += 1;
    }
}

fn push_vim_ex_cmd(cmd: &str, payloads: &mut Vec<String>) {
    let mut seg_start = 0usize;
    let (mut quote, mut esc) = (None, false);
    for (idx, ch) in cmd.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            esc = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == '|' {
            push_vim_ex_segment(&cmd[seg_start..idx], payloads);
            seg_start = idx + 1;
        }
    }
    push_vim_ex_segment(&cmd[seg_start..], payloads);
    push_fn_string_calls(
        cmd,
        &["system", "os.system", "os.popen", "os.execute", "io.popen"],
        (true, false, true),
        payloads,
    );
}

fn push_vim_ex_segment(seg: &str, payloads: &mut Vec<String>) {
    fn strip_range(s: &str) -> &str {
        s.trim_start_matches(|c: char| {
            c.is_ascii_digit() || matches!(c, '%' | '.' | '$' | ',' | ';')
        })
        .trim_start()
    }
    let mut rest = strip_range(seg.trim().trim_start_matches(':').trim_start());
    for prefix in [
        "silent!", "silent", "sil!", "sil", "read", "r", "write", "w",
    ] {
        if rest
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
        {
            let next = &rest[prefix.len()..];
            if next.starts_with(|c: char| c.is_ascii_whitespace() || c == '!') {
                rest = strip_range(next.trim_start());
            }
        }
    }
    if let Some(shell_cmd) = rest.strip_prefix('!') {
        push_nonempty(shell_cmd, payloads);
    }
}

fn extract_vim_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--listen --server --servername --remote-send --startuptime";
    const SKIP_SHORT: &[char] = &['S', 'u', 'U', 'i', 'T', 'w', 'W', 's', 't'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmd, step)) =
            take_long_opt(args, i, "--cmd").or_else(|| take_short_opt(args, i, 'c', SKIP_SHORT))
        {
            push_vim_ex_cmd(cmd, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some(plus_cmd) = arg.strip_prefix('+') {
            push_vim_ex_cmd(plus_cmd, payloads);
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
