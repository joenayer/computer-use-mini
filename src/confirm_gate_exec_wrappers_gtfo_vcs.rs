//! VCS, mail, transfer, editor & DB GTFOBins CLI exec wrappers (Guardrail #150):
//! `hg`, `svn`, `mutt`/`neomutt`, `lftp`, `ed`/`red`, `duckdb` (plus `mongosh`/`mongo`,
//! `nu`/`nushell`, `elvish`, `xonsh`, `racket`, `sbcl`, `pdflatex`/`latex`/`xelatex`/`lualatex`
//! in `confirm_gate_exec_wrappers_gtfo_shells.rs`).

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_vm::step_flag_token;

pub(super) fn extract_gtfo_vcs_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "hg" => extract_hg_payloads(args, payloads),
        "svn" => extract_svn_payloads(args, payloads),
        "mutt" | "neomutt" => extract_mutt_payloads(args, payloads),
        "lftp" => extract_lftp_payloads(args, payloads),
        "ed" | "red" => extract_ed_payloads(args, payloads),
        "duckdb" => extract_duckdb_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_shells::extract_gtfo_shells_payloads(bin, args, payloads),
    }
}

fn unquote_trimmed(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn extract_hg_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--repository --cwd --encoding --encodingmode --color --pager";
    const SKIP_SHORT: &[char] = &['R'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cfg, step)) = take_long_opt(args, i, "--config") {
            if let Some((k, v)) = cfg.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = unquote_trimmed(v);
                if key.starts_with("alias.") {
                    if let Some(cmd) = val.strip_prefix('!') {
                        push_nonempty(cmd, payloads);
                    }
                } else if key.starts_with("hooks.") {
                    push_nonempty(val, payloads);
                    if val.len() >= 7 && val.as_bytes()[..7].eq_ignore_ascii_case(b"python:") {
                        push_nonempty(&val[7..], payloads);
                    }
                } else if key.starts_with("extensions.") {
                    if !val.starts_with('!') {
                        push_nonempty(val, payloads);
                    }
                } else if matches!(
                    key.as_str(),
                    "ui.ssh" | "ui.editor" | "ui.merge" | "pager.pager" | "email.method"
                ) || key.starts_with("extdiff.cmd.")
                    || (key.starts_with("merge-tools.") && key.ends_with(".executable"))
                {
                    push_nonempty(val, payloads);
                }
            }
            i = i.saturating_add(step);
            continue;
        }
        if let Some((ssh_cmd, step)) =
            take_long_opt(args, i, "--ssh").or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            push_nonempty(unquote_trimmed(ssh_cmd), payloads);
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

fn extract_svn_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str =
        "--message --file --revision --change --username --password --config-dir --extensions --changelist --depth --targets --encoding";
    const SKIP_SHORT: &[char] = &['m', 'F', 'r', 'c', 'x'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmd, step)) = take_long_opt(args, i, "--editor-cmd")
            .or_else(|| take_long_opt(args, i, "--diff-cmd"))
            .or_else(|| take_long_opt(args, i, "--diff3-cmd"))
            .or_else(|| take_long_opt(args, i, "--merge-tool-cmd"))
        {
            push_nonempty(unquote_trimmed(cmd), payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some((opt, step)) = take_long_opt(args, i, "--config-option") {
            if let Some((k, v)) = opt.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if key.ends_with(":editor-cmd")
                    || key.ends_with(":diff-cmd")
                    || key.ends_with(":diff3-cmd")
                    || key.ends_with(":merge-tool-cmd")
                    || key.contains(":tunnels:")
                {
                    push_nonempty(unquote_trimmed(v), payloads);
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

/// Split `s` into segments separated by `;` or `\n` (and optionally `&&` / `||`),
/// ignoring delimiters inside single- or double-quoted strings.
fn split_quoted_segments(s: &str, split_logic: bool) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let (mut start, mut i, mut quote) = (0usize, 0usize, 0u8);
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == b'\\' && quote == b'"' {
                i = i.saturating_add(2);
                continue;
            }
            if b == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = b;
            i += 1;
            continue;
        }
        if b == b';' || b == b'\n' {
            out.push(&s[start..i]);
            i += 1;
            start = i;
            continue;
        }
        if split_logic
            && i + 1 < bytes.len()
            && ((b == b'&' && bytes[i + 1] == b'&') || (b == b'|' && bytes[i + 1] == b'|'))
        {
            out.push(&s[start..i]);
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    if start <= s.len() {
        out.push(&s[start..]);
    }
    out
}

fn push_mutt_command(cmd_str: &str, payloads: &mut Vec<String>) {
    // 1. Backtick command expansion (`...`)
    let bytes = cmd_str.as_bytes();
    let mut j = 0usize;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j = j.saturating_add(2);
            continue;
        }
        if bytes[j] == b'`' {
            if let Some(end) = cmd_str[j + 1..].find('`') {
                push_nonempty(&cmd_str[j + 1..j + 1 + end], payloads);
                j += end + 2;
                continue;
            }
        }
        j += 1;
    }
    // 2. Semicolon/newline-separated muttrc commands
    for seg in split_quoted_segments(cmd_str, false) {
        let t = seg.trim();
        if let Some(sh) = t.strip_prefix('!') {
            push_nonempty(sh, payloads);
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("push ") || lower.starts_with("push\t") {
            let rest = unquote_trimmed(&t[4..]);
            push_mutt_push_keys(rest, payloads);
            continue;
        }
        if lower.starts_with("set ") || lower.starts_with("set\t") {
            let rest = t[3..].trim();
            if let Some((var, val)) = rest.split_once('=') {
                let vname = var.trim().to_ascii_lowercase();
                if matches!(
                    vname.as_str(),
                    "editor"
                        | "visual"
                        | "sendmail"
                        | "display_filter"
                        | "pager"
                        | "print_command"
                        | "ispell"
                        | "query_command"
                        | "shell"
                ) {
                    push_nonempty(unquote_trimmed(val), payloads);
                }
            }
        }
    }
}

fn push_mutt_push_keys(keys: &str, payloads: &mut Vec<String>) {
    let bytes = keys.as_bytes();
    let (mut start, mut j) = (0usize, 0usize);
    let mut parts = Vec::new();
    while j < bytes.len() {
        if bytes[j] == b'\r' || bytes[j] == b'\n' {
            parts.push(&keys[start..j]);
            j += 1;
            start = j;
            continue;
        }
        if bytes[j] == b'<' {
            let rem = &bytes[j..];
            let sep_len = if rem.len() >= 7 && rem[..7].eq_ignore_ascii_case(b"<enter>") {
                7
            } else if rem.len() >= 8 && rem[..8].eq_ignore_ascii_case(b"<return>") {
                8
            } else {
                0
            };
            if sep_len > 0 {
                parts.push(&keys[start..j]);
                j += sep_len;
                start = j;
                continue;
            }
        }
        j += 1;
    }
    if start <= keys.len() {
        parts.push(&keys[start..]);
    }
    for part in parts {
        let p = part.trim();
        if let Some(sh) = p.strip_prefix('!') {
            push_nonempty(sh, payloads);
        } else if p.len() >= 14 && p.as_bytes()[..14].eq_ignore_ascii_case(b"<shell-escape>") {
            push_nonempty(&p[14..], payloads);
        }
    }
}

fn extract_mutt_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &[
        'a', 'b', 'c', 'F', 'f', 'H', 'i', 'm', 'Q', 's', 'u', 'A', 'd',
    ];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmd_str, step)) = take_short_opt(args, i, 'e', SKIP_SHORT) {
            push_mutt_command(cmd_str, payloads);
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

fn extract_lftp_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['f', 'u', 'p', 's'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmds, step)) = take_long_opt(args, i, "--command")
            .or_else(|| take_short_opt(args, i, 'c', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            for seg in split_quoted_segments(cmds, true) {
                let t = seg.trim();
                if let Some(sh) = t.strip_prefix('!') {
                    push_nonempty(sh, payloads);
                    continue;
                }
                if let Some(src_rest) = t.strip_prefix("source") {
                    if src_rest.starts_with(char::is_whitespace) {
                        let after_src = src_rest.trim_start();
                        if let Some(e_rest) = after_src.strip_prefix("-e") {
                            if e_rest.starts_with(char::is_whitespace) {
                                push_nonempty(unquote_trimmed(e_rest), payloads);
                                continue;
                            }
                        }
                    }
                }
                // Check for unquoted single pipe `| <cmd>`
                let bytes = t.as_bytes();
                let (mut j, mut quote) = (0usize, 0u8);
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
                    } else if b == b'\\' {
                        j = j.saturating_add(2);
                        continue;
                    } else if b == b'"' || b == b'\'' {
                        quote = b;
                    } else if b == b'|' {
                        push_nonempty(&t[j + 1..], payloads);
                        break;
                    }
                    j += 1;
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

fn extract_ed_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--prompt";
    const SKIP_SHORT: &[char] = &['p'];
    let mut i = 0usize;
    let mut after_dd = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd && arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        if let Some(cmd) = arg.strip_prefix('!') {
            push_nonempty(cmd, payloads);
        }
        i += 1;
    }
}

fn extract_duckdb_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_FLAGS: &[&str] = &[
        "-init",
        "-s",
        "-separator",
        "-newline",
        "-nullvalue",
        "-storage-version",
        "-ui-port",
    ];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        let sql_opt = if arg == "-c" || arg == "-cmd" {
            args.get(i + 1).map(|s| (s.as_str(), 2usize))
        } else {
            arg.strip_prefix("-c=")
                .or_else(|| arg.strip_prefix("-cmd="))
                .map(|rest| (rest, 1usize))
        };
        if let Some((sql, step)) = sql_opt {
            for line in sql.lines() {
                let mut pos = 0usize;
                for seg in split_quoted_segments(line, false) {
                    let t = seg.trim_start();
                    let lead = seg.len().saturating_sub(t.len());
                    let seg_lower = t.to_ascii_lowercase();
                    let plen = if seg_lower.starts_with(".shell") {
                        6
                    } else if seg_lower.starts_with(".system") {
                        7
                    } else {
                        0
                    };
                    if plen > 0 && t.as_bytes().get(plen).is_some_and(u8::is_ascii_whitespace) {
                        if let Some(rest) = line.get(pos + lead + plen..) {
                            push_nonempty(rest, payloads);
                        }
                        break;
                    }
                    pos = pos.saturating_add(seg.len() + 1);
                }
            }
            i = i.saturating_add(step);
            continue;
        }
        if SKIP_FLAGS.contains(&arg) {
            i = i.saturating_add(2);
            continue;
        }
        i += 1;
    }
}
