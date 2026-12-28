//! Extended shell, multi-call & mail GTFOBins CLI exec wrappers (Guardrail #151):
//! `csh`/`tcsh`, `ksh93`/`mksh`/`oksh`/`pdksh`, `rc`, `yash`/`osh`/`ysh`/`ion`,
//! `toybox`, `mail`/`mailx`/`s-nail`.

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_gtfo_langs::is_ident_boundary;
use super::exec_wrappers_gtfo_polyglot::{find_balanced_delim, push_balanced_paren_strings};
use super::exec_wrappers_gtfo_shells::push_lisp_exec_forms;
use super::exec_wrappers_gtfo_unix::read_quoted_literal;
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_shells_ext_payloads(
    bin: &str,
    args: &[String],
    payloads: &mut Vec<String>,
) {
    match bin {
        "csi" => extract_csi_payloads(args, payloads),
        "rake" => extract_rake_payloads(args, payloads),
        "csh" | "tcsh" => extract_dash_c_shell(args, false, false, payloads),
        "ksh93" | "mksh" | "oksh" | "pdksh" => extract_dash_c_shell(args, true, false, payloads),
        "rc" => extract_dash_c_shell(args, false, false, payloads),
        "yash" | "osh" | "ysh" | "ion" => extract_dash_c_shell(args, true, true, payloads),
        "toybox" => extract_toybox_payloads(args, payloads),
        "mail" | "mailx" | "s-nail" => extract_mail_payloads(args, payloads),
        _ => {}
    }
}

fn extract_dash_c_shell(
    args: &[String],
    has_dash_o: bool,
    has_long_command: bool,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if has_long_command {
            if let Some((cmd, step)) = take_long_opt(args, i, "--command") {
                push_nonempty(cmd, payloads);
                i = i.saturating_add(step);
                continue;
            }
        }
        if has_dash_o
            && (arg.starts_with('-') || arg.starts_with('+'))
            && !arg.starts_with("--")
            && arg.len() > 1
        {
            let flags = &arg[1..];
            if let Some(o_pos) = flags.find('o') {
                if flags[..o_pos]
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() && b != b'c')
                {
                    i = if o_pos + 1 == flags.len() {
                        i.saturating_add(2)
                    } else {
                        i + 1
                    };
                    continue;
                }
            }
        }
        if arg == "-c" {
            if let Some(cmd) = args.get(i + 1) {
                push_nonempty(cmd, payloads);
            }
            break;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let flags = &arg[1..];
            // Clustered short flags like `-fc` or `-ec` or `-c<cmd>`
            if let Some(c_pos) = flags.find('c') {
                // Ensure preceding chars are ASCII short flag letters
                if flags[..c_pos].bytes().all(|b| b.is_ascii_alphabetic()) {
                    let rest = &flags[c_pos + 1..];
                    if !rest.is_empty() {
                        push_nonempty(rest, payloads);
                    } else if let Some(cmd) = args.get(i + 1) {
                        push_nonempty(cmd, payloads);
                    }
                    break;
                }
            }
            i += 1;
            continue;
        }
        if arg.starts_with('+') && arg.len() > 1 {
            i += 1;
            continue;
        }
        // First non-flag positional argument is the script file; stop scanning.
        break;
    }
}

fn quote_arg_for_shell(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@,+".contains(&b))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn extract_toybox_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        let joined: String = args[i..]
            .iter()
            .map(|a| quote_arg_for_shell(a))
            .collect::<Vec<_>>()
            .join(" ");
        push_nonempty(&joined, payloads);
    }
}

fn unquote_mail_val(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn push_mail_opt(opt: &str, payloads: &mut Vec<String>) {
    if let Some((k, v)) = opt.split_once('=') {
        let key = k.trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "sendmail" | "mta" | "editor" | "visual" | "pager"
        ) || key.starts_with("pipe-")
            || key.starts_with("on-compose-")
        {
            push_nonempty(unquote_mail_val(v), payloads);
        }
    }
}

fn extract_mail_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--subject --attach --bcc --cc --from --file --user --account";
    const SKIP_SHORT: &[char] = &['s', 'a', 'b', 'c', 'r', 'u', 'A', 'h', 'M', 'q'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((opt, step)) =
            take_long_opt(args, i, "--option").or_else(|| take_short_opt(args, i, 'S', SKIP_SHORT))
        {
            push_mail_opt(opt, payloads);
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

fn push_ruby_exec_calls(code: &str, payloads: &mut Vec<String>) {
    push_ruby_exec_calls_inner(code, payloads, 0);
}

fn push_ruby_exec_calls_inner(code: &str, payloads: &mut Vec<String>, depth: u8) {
    if depth >= 4 {
        return;
    }
    const MULTI_FNS: &[&str] = &[
        "Open3.capture3",
        "Open3.capture2e",
        "Open3.capture2",
        "Open3.popen3",
        "Open3.popen2e",
        "Open3.popen2",
        "IO.popen",
        "system",
        "exec",
        "spawn",
    ];
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if bytes[i] == b'\'' {
            if let Some((_, consumed)) = read_quoted_literal(&code[i + 1..], '\'') {
                i += 1 + consumed;
                continue;
            }
        }
        if bytes[i] == b'"' {
            let mut k = i + 1;
            while k < bytes.len() {
                if bytes[k] == b'\\' {
                    k = k.saturating_add(2);
                    continue;
                }
                if bytes[k] == b'#' && k + 1 < bytes.len() && bytes[k + 1] == b'{' {
                    let body = &code[k + 2..];
                    if let Some(close) = find_balanced_delim(body, b'{', b'}') {
                        push_ruby_exec_calls_inner(&body[..close], payloads, depth + 1);
                        k += 2 + close + 1;
                        continue;
                    }
                }
                if bytes[k] == b'"' {
                    k += 1;
                    break;
                }
                k += 1;
            }
            i = k;
            continue;
        }
        if bytes[i] == b'`' {
            if let Some(end) = code[i + 1..].find('`') {
                push_nonempty(&code[i + 1..i + 1 + end], payloads);
                i += end + 2;
                continue;
            }
        }
        if bytes[i..].starts_with(b"%x") && i + 2 < bytes.len() {
            let open = bytes[i + 2];
            let close = match open {
                b'{' => b'}',
                b'(' => b')',
                b'[' => b']',
                b'<' => b'>',
                b if b.is_ascii_punctuation() => b,
                _ => 0,
            };
            if close != 0 {
                let tail = &code[i + 3..];
                let end_opt = if open == close {
                    tail.find(close as char)
                } else {
                    find_balanced_delim(tail, open, close)
                };
                if let Some(end) = end_opt {
                    push_nonempty(&tail[..end], payloads);
                    i += 3 + end + 1;
                    continue;
                }
            }
        }
        if is_ident_boundary(bytes, i) {
            let mut matched = false;
            for &name in MULTI_FNS {
                if bytes[i..].starts_with(name.as_bytes()) {
                    let end = i + name.len();
                    if end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        continue;
                    }
                    let after = code[end..].trim_start();
                    if let Some(inside) = after.strip_prefix('(') {
                        let consumed = push_balanced_paren_strings(inside, true, payloads);
                        i = code.len() - inside.len() + consumed;
                        matched = true;
                        break;
                    }
                    if end < bytes.len() && bytes[end].is_ascii_whitespace() {
                        let mut cursor = code.len() - after.len();
                        let mut parts = Vec::new();
                        while cursor < bytes.len()
                            && (bytes[cursor] == b'"' || bytes[cursor] == b'\'')
                        {
                            let q = bytes[cursor] as char;
                            if let Some((s, c)) = read_quoted_literal(&code[cursor + 1..], q) {
                                push_nonempty(&s, payloads);
                                parts.push(s);
                                cursor += 1 + c;
                                let rest = code[cursor..].trim_start();
                                if let Some(after_comma) = rest.strip_prefix(',') {
                                    let next = after_comma.trim_start();
                                    cursor = code.len() - next.len();
                                    continue;
                                }
                            }
                            break;
                        }
                        if parts.len() > 1 {
                            push_nonempty(&parts.join(" "), payloads);
                        }
                        if !parts.is_empty() {
                            i = cursor;
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                continue;
            }
        }
        i += 1;
    }
}

fn extract_rake_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--rakefile --directory --libdir --require --rakelibdir";
    const SKIP_SHORT: &[char] = &['f', 'C', 'I', 'r', 'R'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--execute")
            .or_else(|| take_long_opt(args, i, "--execute-print"))
            .or_else(|| take_long_opt(args, i, "--execute-continue"))
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'p', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'E', SKIP_SHORT))
        {
            push_ruby_exec_calls(code, payloads);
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

fn extract_csi_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FORMS: &[&str] = &[
        "system*",
        "system",
        "process-spawn",
        "process-run",
        "process-execute",
        "process*",
        "process",
    ];
    const SKIP_VAL: &str = "-I -include-path -R -require-extension -s -script -ss";
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(
            arg,
            "-e" | "-p" | "-P" | "-eval" | "-print" | "-pretty-print"
        ) {
            if let Some(code) = args.get(i + 1) {
                push_lisp_exec_forms(code, FORMS, false, false, payloads);
            }
            i = i.saturating_add(2);
            continue;
        }
        if SKIP_VAL.split_whitespace().any(|f| f == arg) {
            i = i.saturating_add(2);
            continue;
        }
        i += 1;
    }
}
