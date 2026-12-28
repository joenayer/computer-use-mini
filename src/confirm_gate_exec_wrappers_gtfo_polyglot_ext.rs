//! Extended polyglot & scientific GTFOBins CLI exec wrappers (Guardrail #149):
//! `Rscript`/`R`, `julia`, `elixir`, `erl`, `gnuplot`, `octave`/`octave-cli`, `guile`, `dc`.

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_gtfo_polyglot::{push_balanced_paren_strings, push_multi_arg_calls};
use super::exec_wrappers_gtfo_unix::{push_fn_string_calls, read_quoted_literal};
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_polyglot_ext_payloads(
    bin: &str,
    args: &[String],
    payloads: &mut Vec<String>,
) {
    match bin {
        "rscript" | "r" => extract_r_payloads(args, payloads),
        "julia" => extract_julia_payloads(args, payloads),
        "elixir" => extract_elixir_payloads(args, payloads),
        "erl" => extract_erl_payloads(args, payloads),
        "gnuplot" => extract_gnuplot_payloads(args, payloads),
        "octave" | "octave-cli" => extract_octave_payloads(args, payloads),
        "guile" => extract_guile_payloads(args, payloads),
        "dc" => extract_dc_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_vcs::extract_gtfo_vcs_payloads(bin, args, payloads),
    }
}

fn extract_r_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['f'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_short_opt(args, i, 'e', SKIP_SHORT) {
            push_fn_string_calls(
                code,
                &["system", "shell", "pipe"],
                (true, false, false),
                payloads,
            );
            push_multi_arg_calls(code, &["system2"], true, payloads);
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

fn extract_julia_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--project --load --sysimage --threads --procs --machine-file";
    const SKIP_SHORT: &[char] = &['L', 'J', 't', 'p', 'C'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--eval")
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'E', SKIP_SHORT))
        {
            let bytes = code.as_bytes();
            let mut j = 0usize;
            while j < bytes.len() {
                match bytes[j] {
                    b'"' => {
                        if let Some((_, c)) = read_quoted_literal(&code[j + 1..], '"') {
                            j += 1 + c;
                            continue;
                        }
                        break;
                    }
                    b'\'' => {
                        if let Some((_, c)) = read_quoted_literal(&code[j + 1..], '\'') {
                            if c <= 4 {
                                j += 1 + c;
                                continue;
                            }
                        }
                        j += 1;
                    }
                    b'`' => {
                        if let Some((bt, c)) = read_quoted_literal(&code[j + 1..], '`') {
                            push_nonempty(&bt, payloads);
                            j += 1 + c;
                            continue;
                        }
                        break;
                    }
                    _ => j += 1,
                }
            }
            push_multi_arg_calls(code, &["Cmd"], false, payloads);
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

fn extract_elixir_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['r', 'S', 'I'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_short_opt(args, i, 'e', SKIP_SHORT) {
            push_multi_arg_calls(
                code,
                &["System.cmd", "System.shell", ":os.cmd", "Port.open"],
                true,
                payloads,
            );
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

fn extract_erl_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-eval" {
            if let Some(code) = args.get(i + 1) {
                push_fn_string_calls(code, &["os:cmd"], (false, false, false), payloads);
                push_multi_arg_calls(code, &["erlang:open_port", "open_port"], false, payloads);
            }
            i = i.saturating_add(2);
            continue;
        }
        i += 1;
    }
}

fn push_gnuplot_code(code: &str, payloads: &mut Vec<String>) {
    push_fn_string_calls(code, &["system"], (true, false, true), payloads);
    let bytes = code.as_bytes();
    let mut j = 0usize;
    while j < bytes.len() {
        match bytes[j] {
            b'"' | b'\'' => {
                let q = bytes[j] as char;
                if let Some((val, c)) = read_quoted_literal(&code[j + 1..], q) {
                    if let Some(cmd) = val.trim_start().strip_prefix('<') {
                        push_nonempty(cmd, payloads);
                    }
                    j += 1 + c;
                    continue;
                }
                break;
            }
            b'`' => {
                if let Some((bt, c)) = read_quoted_literal(&code[j + 1..], '`') {
                    push_nonempty(&bt, payloads);
                    j += 1 + c;
                    continue;
                }
                break;
            }
            _ => j += 1,
        }
    }
    let (mut start, mut quote, mut esc) = (0usize, None, false);
    for (idx, ch) in code.char_indices() {
        if esc {
            esc = false;
        } else if ch == '\\' && quote.is_some() {
            esc = true;
        } else if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == ';' || ch == '\n' {
            if let Some(c) = code[start..idx].trim().strip_prefix('!') {
                push_nonempty(c, payloads);
            }
            start = idx + 1;
        }
    }
    if let Some(c) = code[start..].trim().strip_prefix('!') {
        push_nonempty(c, payloads);
    }
}

fn extract_gnuplot_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['c'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_short_opt(args, i, 'e', SKIP_SHORT) {
            push_gnuplot_code(code, payloads);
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

fn extract_octave_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--path --image-path --exec-path --info-file --doc-cache-file";
    const SKIP_SHORT: &[char] = &['p'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--eval") {
            push_fn_string_calls(
                code,
                &["system", "unix", "dos", "popen"],
                (true, false, false),
                payloads,
            );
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

fn extract_guile_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FORMS: &[&str] = &["system*", "system", "open-input-pipe", "open-pipe"];
    const SKIP_SHORT: &[char] = &['l', 'L', 's', 'e', 'x'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_short_opt(args, i, 'c', SKIP_SHORT) {
            let bytes = code.as_bytes();
            let mut j = 0usize;
            while j < bytes.len() {
                if bytes[j] == b'(' {
                    let mut k = j + 1;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    let mut matched = false;
                    for &form in FORMS {
                        if bytes[k..].starts_with(form.as_bytes())
                            && bytes
                                .get(k + form.len())
                                .is_some_and(u8::is_ascii_whitespace)
                        {
                            let after = k + form.len();
                            let consumed =
                                push_balanced_paren_strings(&code[after..], false, payloads);
                            j = after + consumed;
                            matched = true;
                            break;
                        }
                    }
                    if matched {
                        continue;
                    }
                }
                j += 1;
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

fn extract_dc_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--file";
    const SKIP_SHORT: &[char] = &['f'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((code, step)) = take_long_opt(args, i, "--expression")
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            for line in code.lines() {
                let mut bracket_depth = 0usize;
                for (idx, ch) in line.char_indices() {
                    if ch == '[' {
                        bracket_depth += 1;
                    } else if ch == ']' {
                        bracket_depth = bracket_depth.saturating_sub(1);
                    } else if ch == '!' {
                        let rest = &line[idx + 1..];
                        if rest.starts_with(['<', '>', '=']) {
                            continue;
                        }
                        if bracket_depth == 0 {
                            push_nonempty(rest, payloads);
                            break;
                        }
                        let end = rest.find(']').unwrap_or(rest.len());
                        push_nonempty(&rest[..end], payloads);
                    }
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
