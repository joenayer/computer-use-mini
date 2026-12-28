//! Extended DB, modern-shell, Lisp & TeX GTFOBins CLI exec wrappers (Guardrail #150):
//! `mongosh`/`mongo`, `nu`/`nushell`, `elvish`, `xonsh`, `racket`, `sbcl`,
//! `pdflatex`/`latex`/`xelatex`/`lualatex`.

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_gtfo_polyglot::{find_balanced_delim, push_balanced_paren_strings};
use super::exec_wrappers_gtfo_unix::{push_fn_string_calls, read_quoted_literal};
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_shells_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "mongosh" | "mongo" => extract_mongosh_payloads(args, payloads),
        "nu" | "nushell" => extract_nu_payloads(args, payloads),
        "elvish" => extract_elvish_payloads(args, payloads),
        "xonsh" => extract_xonsh_payloads(args, payloads),
        "racket" => extract_racket_payloads(args, payloads),
        "sbcl" => extract_sbcl_payloads(args, payloads),
        "pdflatex" | "latex" | "xelatex" | "lualatex" => extract_latex_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_langs::extract_gtfo_langs_payloads(bin, args, payloads),
    }
}

fn push_js_exec_calls(code: &str, payloads: &mut Vec<String>) {
    const SINGLE_FNS: &[&str] = &["execSync", "exec"];
    const MULTI_FNS: &[&str] = &[
        "spawnSync",
        "spawn",
        "execFileSync",
        "execFile",
        "runProgram",
        "run",
    ];
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched: Option<(usize, bool)> = None;
        if bytes[i] == b'[' {
            let after_b = code[i + 1..].trim_start();
            let q = after_b
                .strip_prefix('"')
                .map(|s| ('"', s))
                .or_else(|| after_b.strip_prefix('\'').map(|s| ('\'', s)));
            if let Some((qc, inner)) = q {
                if let Some((prop, consumed)) = read_quoted_literal(inner, qc) {
                    let after_q = inner[consumed..].trim_start();
                    if let Some(after_close) = after_q.strip_prefix(']') {
                        let next_pos = code.len() - after_close.len();
                        if SINGLE_FNS.contains(&prop.as_str()) {
                            matched = Some((next_pos - i, false));
                        } else if MULTI_FNS.contains(&prop.as_str()) {
                            matched = Some((next_pos - i, true));
                        }
                    }
                }
            }
        } else if i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_') {
            for &name in SINGLE_FNS {
                if bytes[i..].starts_with(name.as_bytes()) {
                    matched = Some((name.len(), false));
                    break;
                }
            }
            if matched.is_none() {
                for &name in MULTI_FNS {
                    if bytes[i..].starts_with(name.as_bytes()) {
                        matched = Some((name.len(), true));
                        break;
                    }
                }
            }
        }
        if let Some((len, is_multi)) = matched {
            let after = code[i + len..].trim_start();
            let after = after
                .strip_prefix("?.")
                .map(str::trim_start)
                .unwrap_or(after);
            if let Some(inside) = after.strip_prefix('(') {
                if is_multi {
                    let consumed = push_balanced_paren_strings(inside, true, payloads);
                    i = code.len() - inside.len() + consumed;
                    continue;
                }
                let arg_src = inside.trim_start();
                let quoted = arg_src
                    .strip_prefix('"')
                    .map(|s| ('"', s))
                    .or_else(|| arg_src.strip_prefix('\'').map(|s| ('\'', s)))
                    .or_else(|| arg_src.strip_prefix('`').map(|s| ('`', s)));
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

fn extract_mongosh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str =
        "--host --port --username --password --authenticationDatabase --file --tlsCAFile --tlsCertificateKeyFile";
    const SKIP_SHORT: &[char] = &['u', 'p', 'f'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--eval") {
            push_js_exec_calls(code, payloads);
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

fn extract_nu_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str =
        "--config --env-config --include-path --log-level --log-target --table-mode --threads --plugin-config --plugins";
    const SKIP_SHORT: &[char] = &['I', 'm', 't'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmd, step)) = take_long_opt(args, i, "--commands")
            .or_else(|| take_long_opt(args, i, "--execute"))
            .or_else(|| take_short_opt(args, i, 'c', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            push_nonempty(cmd, payloads);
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

fn extract_elvish_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_VAL_FLAGS: &str =
        "-rc --rc -sock --sock -db --db -log --log -cpuprofile --cpuprofile";
    let mut i = 0usize;
    let mut eval_mode = false;
    let mut after_dd = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            let is_c_eval = arg == "-c"
                || arg == "--c"
                || arg
                    .strip_prefix("-c=")
                    .or_else(|| arg.strip_prefix("--c="))
                    .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "t" | "true"));
            if is_c_eval {
                eval_mode = true;
                i += 1;
                continue;
            }
            if SKIP_VAL_FLAGS.split_whitespace().any(|f| f == arg) {
                i = i.saturating_add(2);
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                i += 1;
                continue;
            }
        }
        if eval_mode {
            push_nonempty(arg, payloads);
        }
        break;
    }
}

fn extract_xonsh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--rc --shell-type";
    const SKIP_SHORT: &[char] = &['D'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmd, step)) = take_short_opt(args, i, 'c', SKIP_SHORT) {
            push_nonempty(cmd, payloads);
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

fn push_balanced_delim_strings(
    tail: &str,
    open: u8,
    close: u8,
    payloads: &mut Vec<String>,
) -> usize {
    if open == b'(' && close == b')' {
        return push_balanced_paren_strings(tail, false, payloads);
    }
    let (mut strs, mut depth, mut j) = (Vec::new(), 1usize, 0usize);
    let tb = tail.as_bytes();
    while j < tb.len() && depth > 0 {
        if tb[j] == b'"' {
            if let Some((val, consumed)) = read_quoted_literal(&tail[j + 1..], '"') {
                push_nonempty(&val, payloads);
                strs.push(val);
                j += 1 + consumed;
                continue;
            }
        } else if tb[j] == open {
            depth += 1;
        } else if tb[j] == close {
            depth -= 1;
        }
        j += 1;
    }
    if strs.len() > 1 {
        push_nonempty(&strs.join(" "), payloads);
    }
    j
}

pub(super) fn push_lisp_exec_forms(
    code: &str,
    forms: &[&str],
    case_insensitive: bool,
    allow_alt_delims: bool,
    payloads: &mut Vec<String>,
) {
    let bytes = code.as_bytes();
    let mut j = 0usize;
    while j < bytes.len() {
        let pair = match bytes[j] {
            b'(' => Some((b'(', b')')),
            b'[' if allow_alt_delims => Some((b'[', b']')),
            b'{' if allow_alt_delims => Some((b'{', b'}')),
            _ => None,
        };
        if let Some((open, close)) = pair {
            let mut k = j + 1;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            let mut matched = false;
            for &form in forms {
                let end = k + form.len();
                if end < bytes.len() && bytes[end].is_ascii_whitespace() {
                    let slice = &bytes[k..end];
                    let is_match = if case_insensitive {
                        slice.eq_ignore_ascii_case(form.as_bytes())
                    } else {
                        slice == form.as_bytes()
                    };
                    if is_match {
                        let consumed =
                            push_balanced_delim_strings(&code[end..], open, close, payloads);
                        j = end + consumed;
                        matched = true;
                        break;
                    }
                }
            }
            if matched {
                continue;
            }
        }
        j += 1;
    }
}

fn extract_racket_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FORMS: &[&str] = &["system*", "system", "process*", "process", "subprocess"];
    const SKIP_LONGS: &str = "--load --require --lib --collection --config --addon";
    const SKIP_SHORT: &[char] = &['f', 't', 'l', 'p', 'u', 'S', 'X', 'G', 'A'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) =
            take_long_opt(args, i, "--eval").or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            push_lisp_exec_forms(code, FORMS, false, true, payloads);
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

fn extract_sbcl_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FORMS: &[&str] = &[
        "uiop:run-program",
        "uiop::run-program",
        "uiop/run-program:run-program",
        "uiop/run-program::run-program",
        "sb-ext:run-program",
        "sb-ext::run-program",
        "asdf:run-shell-command",
        "asdf::run-shell-command",
    ];
    const SKIP_LONGS: &str =
        "--core --dynamic-space-size --control-stack-size --load --script --sysinit --userinit --tls-limit";
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--eval") {
            push_lisp_exec_forms(code, FORMS, true, false, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, &[], (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}

fn scan_tex_arg(arg: &str, payloads: &mut Vec<String>) {
    let bytes = arg.as_bytes();
    let mut j = 0usize;
    while j < bytes.len() {
        if bytes[j..].starts_with(b"\\write") {
            let mut k = j + 6;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if bytes[k..].starts_with(b"18") && !bytes.get(k + 2).is_some_and(u8::is_ascii_digit) {
                k += 2;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if bytes.get(k) == Some(&b'{') {
                    if let Some(close) = find_balanced_delim(&arg[k + 1..], b'{', b'}') {
                        push_nonempty(&arg[k + 1..k + 1 + close], payloads);
                        j = k + 2 + close;
                        continue;
                    }
                }
            }
        } else if bytes[j..].starts_with(b"\\directlua") {
            let mut k = j + 10;
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if bytes.get(k) == Some(&b'{') {
                if let Some(close) = find_balanced_delim(&arg[k + 1..], b'{', b'}') {
                    let lua = &arg[k + 1..k + 1 + close];
                    push_fn_string_calls(
                        lua,
                        &["os.execute", "io.popen"],
                        (true, true, false),
                        payloads,
                    );
                    j = k + 2 + close;
                    continue;
                }
            }
        }
        j += 1;
    }
}

fn extract_latex_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_VAL_FLAGS: &str = "-jobname --jobname -output-directory --output-directory \
        -aux-directory --aux-directory -fmt --fmt -progname --progname -interaction --interaction \
        -output-format --output-format -cnf-line --cnf-line -kpathsea-debug --kpathsea-debug \
        -translation-file --translation-file";
    let mut i = 0usize;
    let mut after_dd = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd {
            if SKIP_VAL_FLAGS.split_whitespace().any(|f| f == arg) {
                i = i.saturating_add(2);
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                i += 1;
                continue;
            }
        }
        scan_tex_arg(arg, payloads);
        i += 1;
    }
}
