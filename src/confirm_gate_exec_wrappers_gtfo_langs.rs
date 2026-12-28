//! Polyglot language runtime GTFOBins CLI exec wrappers (Guardrail #151):
//! `ghci`, `swipl`, `groovy`, `gforth`, `clisp`, `csi`, `rake` (plus extended shells,
//! `toybox` & `mail`/`mailx`/`s-nail` in `confirm_gate_exec_wrappers_gtfo_shells_ext.rs`).

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_gtfo_polyglot::{find_balanced_delim, push_balanced_paren_strings};
use super::exec_wrappers_gtfo_shells::push_lisp_exec_forms;
use super::exec_wrappers_gtfo_unix::{push_fn_string_calls, read_quoted_literal};
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_langs_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "ghci" => extract_ghci_payloads(args, payloads),
        "swipl" => extract_swipl_payloads(args, payloads),
        "groovy" => extract_groovy_payloads(args, payloads),
        "gforth" => extract_gforth_payloads(args, payloads),
        "clisp" => extract_clisp_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_shells_ext::extract_gtfo_shells_ext_payloads(
            bin, args, payloads,
        ),
    }
}

pub(super) fn is_ident_boundary(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || (!bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_')
}

fn push_ghci_expr(expr: &str, payloads: &mut Vec<String>) {
    const SINGLE_FNS: &[&str] = &["callCommand", "spawnCommand", "system", "shell"];
    const LIST_FNS: &[&str] = &["callProcess", "readProcess", "rawSystem", "spawnProcess"];
    for line in expr.lines() {
        if let Some(cmd) = line.trim_start().strip_prefix(":!") {
            push_nonempty(cmd, payloads);
        }
    }
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_ident_boundary(bytes, i) {
            i += 1;
            continue;
        }
        let mut matched: Option<(usize, bool)> = None;
        'outer: for &(fns, takes_list) in &[(SINGLE_FNS, false), (LIST_FNS, true)] {
            for &name in fns {
                if bytes[i..].starts_with(name.as_bytes()) {
                    let end = i + name.len();
                    if end < bytes.len()
                        && (bytes[end].is_ascii_whitespace()
                            || bytes[end] == b'('
                            || bytes[end] == b'"')
                    {
                        matched = Some((name.len(), takes_list));
                        break 'outer;
                    }
                }
            }
        }
        if let Some((len, takes_list)) = matched {
            let mut after = expr[i + len..].trim_start();
            while let Some(rest) = after.strip_prefix('$').or_else(|| after.strip_prefix('(')) {
                after = rest.trim_start();
            }
            if let Some(inner) = after.strip_prefix('"') {
                if let Some((first, consumed)) = read_quoted_literal(inner, '"') {
                    push_nonempty(&first, payloads);
                    let mut next_i = expr.len() - inner.len() + consumed;
                    if takes_list {
                        let tail = inner[consumed..].trim_start();
                        if let Some(list_body) = tail.strip_prefix('[') {
                            if let Some(close) = find_balanced_delim(list_body, b'[', b']') {
                                let mut parts = vec![first];
                                let slice = &list_body[..close];
                                let sb = slice.as_bytes();
                                let mut k = 0usize;
                                while k < sb.len() {
                                    if sb[k] == b'"' {
                                        if let Some((arg_s, c)) =
                                            read_quoted_literal(&slice[k + 1..], '"')
                                        {
                                            parts.push(arg_s);
                                            k += 1 + c;
                                            continue;
                                        }
                                    }
                                    k += 1;
                                }
                                if parts.len() > 1 {
                                    push_nonempty(&parts.join(" "), payloads);
                                }
                                next_i = expr.len() - list_body.len() + close + 1;
                            }
                        }
                    }
                    i = next_i;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn extract_ghci_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_VAL_FLAGS: &str =
        "-package -package-env -ghci-script -hidir -odir -outputdir -tmpdir -L -I";
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-e" {
            if let Some(expr) = args.get(i + 1) {
                push_ghci_expr(expr, payloads);
            }
            i = i.saturating_add(2);
            continue;
        }
        if let Some(expr) = arg.strip_prefix("-e") {
            if !expr.is_empty()
                && !expr.starts_with('-')
                && !expr
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                push_ghci_expr(expr, payloads);
                i += 1;
                continue;
            }
        }
        if SKIP_VAL_FLAGS.split_whitespace().any(|f| f == arg) {
            i = i.saturating_add(2);
            continue;
        }
        i += 1;
    }
}

fn extract_swipl_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--init-file --script --file --path --stack-limit --table-space";
    const SKIP_SHORT: &[char] = &['f', 's', 'l', 'p'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((goal, step)) = take_long_opt(args, i, "--goal")
            .or_else(|| take_long_opt(args, i, "--toplevel"))
            .or_else(|| take_short_opt(args, i, 'g', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 't', SKIP_SHORT))
        {
            push_fn_string_calls(goal, &["shell"], (true, true, false), payloads);
            let bytes = goal.as_bytes();
            let mut j = 0usize;
            while j < bytes.len() {
                if is_ident_boundary(bytes, j) && bytes[j..].starts_with(b"process_create") {
                    let after = goal[j + 14..].trim_start();
                    if let Some(inside) = after.strip_prefix('(') {
                        let consumed = push_balanced_paren_strings(inside, true, payloads);
                        j = goal.len() - inside.len() + consumed;
                        continue;
                    }
                }
                j += 1;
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

fn read_groovy_string(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let q = *bytes.first()?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    if bytes.len() >= 3 && bytes[1] == q && bytes[2] == q {
        let mut k = 3usize;
        while k + 2 < bytes.len() {
            if bytes[k] == b'\\' {
                k = k.saturating_add(2);
                continue;
            }
            if bytes[k] == q && bytes[k + 1] == q && bytes[k + 2] == q {
                return Some((s[3..k].to_string(), k + 3));
            }
            k += 1;
        }
        return None;
    }
    read_quoted_literal(&s[1..], q as char).map(|(v, c)| (v, 1 + c))
}

fn is_groovy_execute_call(after: &str) -> bool {
    let Some(rest) = after.strip_prefix(".execute") else {
        return false;
    };
    let rb = rest.as_bytes();
    if rb
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    let trimmed = rest.trim_start();
    trimmed.starts_with('(')
        || (!trimmed.is_empty() && rb.first().is_some_and(u8::is_ascii_whitespace))
}

fn push_groovy_script(code: &str, payloads: &mut Vec<String>) {
    // 1. Runtime.getRuntime().exec(...) and ProcessBuilder(...)
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // String literal (single/double/triple-quoted) or [...] array followed by .execute
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            if let Some((val, consumed)) = read_groovy_string(&code[i..]) {
                let after = code[i + consumed..].trim_start();
                if is_groovy_execute_call(after) {
                    push_nonempty(&val, payloads);
                }
                i += consumed;
                continue;
            }
        } else if bytes[i] == b'[' {
            if let Some(close) = find_balanced_delim(&code[i + 1..], b'[', b']') {
                let after = code[i + 2 + close..].trim_start();
                if is_groovy_execute_call(after) {
                    let inner = &code[i + 1..i + 1 + close];
                    let ib = inner.as_bytes();
                    let mut parts = Vec::new();
                    let mut k = 0usize;
                    while k < ib.len() {
                        if ib[k] == b'"' || ib[k] == b'\'' {
                            if let Some((s, c)) = read_groovy_string(&inner[k..]) {
                                push_nonempty(&s, payloads);
                                parts.push(s);
                                k += c;
                                continue;
                            }
                        }
                        k += 1;
                    }
                    if parts.len() > 1 {
                        push_nonempty(&parts.join(" "), payloads);
                    }
                    i += 2 + close;
                    continue;
                }
            }
        } else if is_ident_boundary(bytes, i) {
            let fname_len = if bytes[i..].starts_with(b"ProcessBuilder") {
                Some(14)
            } else if bytes[i..].starts_with(b"exec") {
                Some(4)
            } else {
                None
            };
            if let Some(flen) = fname_len {
                let after = code[i + flen..].trim_start();
                if let Some(inside) = after.strip_prefix('(') {
                    let consumed = push_balanced_paren_strings(inside, true, payloads);
                    i = code.len() - inside.len() + consumed;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn extract_groovy_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--classpath --encoding --configscript --basescript";
    const SKIP_SHORT: &[char] = &['c'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-cp" || arg == "-classpath" {
            i = i.saturating_add(2);
            continue;
        }
        if let Some((code, step)) = take_short_opt(args, i, 'e', SKIP_SHORT) {
            push_groovy_script(code, payloads);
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

fn push_gforth_code(code: &str, payloads: &mut Vec<String>) {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let is_start = i == 0 || bytes[i - 1].is_ascii_whitespace();
        if is_start && (bytes[i] == b's' || bytes[i] == b'S') {
            let (is_escaped, prefix_len) = if i + 2 < bytes.len()
                && bytes[i + 1] == b'"'
                && bytes[i + 2].is_ascii_whitespace()
            {
                (false, 3usize)
            } else if i + 3 < bytes.len()
                && bytes[i + 1] == b'\\'
                && bytes[i + 2] == b'"'
                && bytes[i + 3].is_ascii_whitespace()
            {
                (true, 4usize)
            } else {
                (false, 0usize)
            };
            if prefix_len > 0 {
                let start = i + prefix_len;
                let mut k = start;
                while k < bytes.len() {
                    if is_escaped && bytes[k] == b'\\' {
                        k = k.saturating_add(2);
                        continue;
                    }
                    if bytes[k] == b'"' {
                        let cmd = &code[start..k];
                        let tail = code[k + 1..].trim_start();
                        if tail.len() >= 6
                            && tail.as_bytes()[..6].eq_ignore_ascii_case(b"system")
                            && tail
                                .as_bytes()
                                .get(6)
                                .is_none_or(|b| b.is_ascii_whitespace())
                        {
                            push_nonempty(cmd, payloads);
                        }
                        i = k + 1;
                        break;
                    }
                    k += 1;
                }
                if k >= bytes.len() {
                    break;
                }
                continue;
            }
        }
        i += 1;
    }
}

fn extract_gforth_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str =
        "--dictionary-size --data-stack-size --return-stack-size --fp-stack-size --locals-stack-size --path --image-file";
    const SKIP_SHORT: &[char] = &['m', 'd', 'r', 'f', 'l', 'p', 'i'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--evaluate")
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            push_gforth_code(code, payloads);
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

fn extract_clisp_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FORMS: &[&str] = &[
        "ext:shell",
        "ext::shell",
        "ext:run-shell-command",
        "ext::run-shell-command",
        "ext:run-program",
        "ext::run-program",
        "shell",
        "run-shell-command",
        "run-program",
    ];
    const SKIP_SHORT: &[char] = &['B', 'K', 'M', 'm', 'L', 'N', 'E', 'p', 'i', 'o'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_short_opt(args, i, 'x', SKIP_SHORT) {
            push_lisp_exec_forms(code, FORMS, true, false, payloads);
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
