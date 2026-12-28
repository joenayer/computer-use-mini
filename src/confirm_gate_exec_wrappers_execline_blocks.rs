//! skarnet `execline` block-based control-flow wrapper payload extraction
//! (`foreground`, `background`, `pipeline`, `backtick`, `ifelse`, `ifthenelse`,
//! `ifte`, `tryexec`). Kept in its own sibling module so every Confirm Gate
//! module stays well below its 450-LOC modular ceiling.

use super::exec_wrappers_execline::{skip_bool_opts_index, skip_short_opts_index};
use super::wrappers::quote_shell_argv;

pub(super) fn is_execline_block_wrapper(bin: &str) -> bool {
    matches!(
        bin,
        "foreground"
            | "background"
            | "pipeline"
            | "backtick"
            | "ifelse"
            | "ifthenelse"
            | "ifte"
            | "tryexec"
    )
}

pub(super) fn extract_execline_block_payloads(
    bin: &str,
    args: &[String],
    payloads: &mut Vec<String>,
) {
    match bin {
        "foreground" => extract_foreground_payloads(args, payloads),
        "background" => extract_background_payloads(args, payloads),
        "pipeline" => extract_pipeline_payloads(args, payloads),
        "backtick" => extract_backtick_payloads(args, payloads),
        "ifelse" => extract_ifelse_payloads(args, payloads),
        "ifthenelse" => extract_ifthenelse_payloads(args, payloads),
        "ifte" => extract_ifte_payloads(args, payloads),
        "tryexec" => extract_tryexec_payloads(args, payloads),
        _ => {}
    }
}

/// Parses one execline block starting at `args[start]`:
/// - Braced script form (`execlineb -c '...'`): `{ tok... }` with nested `{` / `}` depth.
/// - Pre-parsed `el_semicolon` argv form: space-prefixed tokens terminated by `""`.
///
/// Returns `(block_argv, next_index)` or `None` if unterminated.
fn parse_execline_block(args: &[String], start: usize) -> Option<(Vec<String>, usize)> {
    let first = args.get(start)?;
    if first == "{" {
        let mut depth = 1usize;
        let mut block = Vec::new();
        let mut j = start + 1;
        while j < args.len() {
            let tok = args[j].as_str();
            if tok == "{" {
                depth += 1;
                block.push(args[j].clone());
            } else if tok == "}" {
                depth -= 1;
                if depth == 0 {
                    return Some((block, j + 1));
                }
                block.push(args[j].clone());
            } else {
                block.push(args[j].clone());
            }
            j += 1;
        }
        return None;
    }

    let mut block = Vec::new();
    let mut j = start;
    while j < args.len() {
        if args[j].is_empty() {
            return Some((block, j + 1));
        }
        let unquoted = args[j].strip_prefix(' ').unwrap_or(args[j].as_str());
        block.push(unquoted.to_string());
        j += 1;
    }
    None
}

fn push_non_empty_argv(argv: &[String], payloads: &mut Vec<String>) {
    if !argv.is_empty() {
        payloads.push(quote_shell_argv(argv));
    }
}

fn extract_foreground_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet foreground(1): `foreground { prog1... } prog2...` (no options)
    let Some((b1, next)) = parse_execline_block(args, 0) else {
        return;
    };
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&args[next..], payloads);
}

fn extract_background_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet background(1): `background [-d] { prog1... } [prog2...]`
    // Upstream `subgetopt_r(argc, argv, "d", &l)`, rejects empty/unterminated block.
    let i = skip_bool_opts_index(args, false);
    let Some((b1, next)) = parse_execline_block(args, i) else {
        return;
    };
    if b1.is_empty() {
        return;
    }
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&args[next..], payloads);
}

fn extract_pipeline_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet pipeline(1): `pipeline [-d] [-r|-w] { prog1... } prog2...`
    // Upstream `subgetopt_r(argc, argv, "drw", &l)`, rejects empty block or empty remainder.
    let i = skip_bool_opts_index(args, false);
    let Some((b1, next)) = parse_execline_block(args, i) else {
        return;
    };
    if b1.is_empty() || next >= args.len() {
        return;
    }
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&args[next..], payloads);
}

fn extract_backtick_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet backtick(1): `backtick [-i|-I|-x|-D default] [-N|-n] [-E|-e] var { prog... } remainder...`
    // Upstream `subgetopt_r(argc, argv, "iINnxD:Ee", &localopt)`: rejects empty/`=` var or empty block.
    let (i, _) = skip_short_opts_index(args, &['D'], None);
    let Some(var) = args.get(i) else {
        return;
    };
    if var.is_empty() || var.contains('=') {
        return;
    }
    let Some((b1, next)) = parse_execline_block(args, i + 1) else {
        return;
    };
    if b1.is_empty() {
        return;
    }
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&args[next..], payloads);
}

fn extract_ifelse_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet ifelse(1): `ifelse [-n] [-X] { prog-if } { prog-then } prog-else...`
    // Upstream `subgetopt_r(argc, argv, "nX", &l)`: 2 required blocks + optional remainder.
    let i = skip_bool_opts_index(args, false);
    let Some((b1, next1)) = parse_execline_block(args, i) else {
        return;
    };
    let Some((b2, next2)) = parse_execline_block(args, next1) else {
        return;
    };
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&b2, payloads);
    push_non_empty_argv(&args[next2..], payloads);
}

fn extract_ifthenelse_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet ifthenelse(1): `ifthenelse [-X] [-s] { prog-if } { prog-then } { prog-else } [remainder...]`
    // Upstream `subgetopt_r(argc, argv, "Xs", &l)`: 3 required blocks + optional remainder.
    let i = skip_bool_opts_index(args, false);
    let Some((b1, next1)) = parse_execline_block(args, i) else {
        return;
    };
    let Some((b2, next2)) = parse_execline_block(args, next1) else {
        return;
    };
    let Some((b3, next3)) = parse_execline_block(args, next2) else {
        return;
    };
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&b2, payloads);
    push_non_empty_argv(&b3, payloads);
    push_non_empty_argv(&args[next3..], payloads);
}

fn extract_ifte_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet ifte(1): `ifte [-X] [-n] { prog-then } { prog-else } prog-if...`
    // Upstream `subgetopt_r(argc, argv, "Xn", &l)`: 2 required blocks + required `prog-if...`.
    let i = skip_bool_opts_index(args, false);
    let Some((b1, next1)) = parse_execline_block(args, i) else {
        return;
    };
    let Some((b2, next2)) = parse_execline_block(args, next1) else {
        return;
    };
    if next2 >= args.len() {
        return;
    }
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&b2, payloads);
    push_non_empty_argv(&args[next2..], payloads);
}

fn extract_tryexec_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet tryexec(1): `tryexec [-n] [-c] [-l] [-a argv0] { prog1... } prog2...`
    // Upstream `subgetopt_r(argc, argv, "ncla:", &l)`: rejects empty block, and with `-n`
    // rejects empty remainder.
    let (i, negated) = skip_short_opts_index(args, &['a'], Some('n'));
    let Some((b1, next)) = parse_execline_block(args, i) else {
        return;
    };
    if b1.is_empty() || (negated && next >= args.len()) {
        return;
    }
    push_non_empty_argv(&b1, payloads);
    push_non_empty_argv(&args[next..], payloads);
}
