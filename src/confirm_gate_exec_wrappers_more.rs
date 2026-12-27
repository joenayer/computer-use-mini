//! Additional POSIX/Linux exec-wrapper payload extractors (`watchexec`,
//! `proot`, and future Guardrail #109+ wrappers) split out from
//! `confirm_gate_exec_wrappers_extra.rs` (frozen at 697/800 LOC) to keep every
//! Confirm Gate module well below the 800-LOC modular ceiling.

use super::exec_wrappers_ext::{scan_posix_wrapper_payloads, PosixWrapperLongOptKind};
use super::wrappers::quote_shell_argv;

pub(super) fn extract_watchexec_payloads(args: &[String], payloads: &mut Vec<String>) {
    // watchexec(1) (clap v2.9+): `watchexec [@argfile] [OPTIONS] [--] [COMMAND...]`
    // Runs `[COMMAND...]` joined with a single space via `$SHELL -c` by default;
    // `-n` / `--shell=none` / `--shell none` disables shell execution (`execvp`),
    // with last-flag-wins semantics across `-n` and `--shell` (strict lowercase
    // `"none"` to fail closed). Optional-value flags (`-c`/`--clear`, `-N`/
    // `--notify`, `--poll`/`--force-poll`, `--log-file`) can consume a following
    // space-separated token or take no value, so we branch boundedly to cover both.
    let start = usize::from(args.first().is_some_and(|a| a.starts_with('@')));
    scan_watchexec_from(args, start, false, 0, payloads);
}

fn scan_watchexec_from(
    args: &[String],
    mut i: usize,
    mut shell_none: bool,
    branch_depth: usize,
    payloads: &mut Vec<String>,
) {
    const VALUE_LONG_OPTS: &[&str] = &[
        "--color",
        "--debounce",
        "--delay-run",
        "--emit-events-to",
        "--env",
        "--exts",
        "--filter",
        "--filter-file",
        "--filter-prog",
        "--fs-events",
        "--ignore",
        "--ignore-file",
        "--initial-events",
        "--map-signal",
        "--on-busy-update",
        "--project-origin",
        "--signal",
        "--socket",
        "--stop-signal",
        "--stop-timeout",
        "--timeout",
        "--watch",
        "--watch-file",
        "--watch-non-recursive",
        "--workdir",
        "--wrap-process",
    ];
    const OPTIONAL_VALUE_LONG_OPTS: &[&str] = &[
        "--clear",
        "--force-poll",
        "--log-file",
        "--notify",
        "--poll",
    ];
    const MAX_OPTIONAL_BRANCH_DEPTH: usize = 4;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if matches!(
            arg,
            "-h" | "--help"
                | "-V"
                | "--version"
                | "--manual"
                | "--completions"
                | "--only-emit-events"
        ) || arg.starts_with("--completions=")
        {
            return;
        }
        if let Some(shell_val) = arg.strip_prefix("--shell=") {
            shell_none = shell_val == "none";
            i += 1;
            continue;
        }
        if arg == "--shell" {
            if let Some(shell_val) = args.get(i + 1) {
                shell_none = shell_val == "none";
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if arg.contains('=') {
                i += 1;
            } else if VALUE_LONG_OPTS.contains(&arg) {
                i += 2;
            } else if OPTIONAL_VALUE_LONG_OPTS.contains(&arg) {
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with('-') {
                        if branch_depth < MAX_OPTIONAL_BRANCH_DEPTH {
                            scan_watchexec_from(
                                args,
                                i + 2,
                                shell_none,
                                branch_depth + 1,
                                payloads,
                            );
                        }
                        i += 1;
                        break;
                    }
                }
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        // Short option or short-option bundle (e.g. `-rn`, `-pw src`, `-nEFOO=bar`, `-c=reset`).
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        let mut optional_next = false;
        while let Some(ch) = chars.next() {
            if ch == '=' {
                break;
            }
            if matches!(ch, 'h' | 'V') {
                return;
            }
            if ch == 'n' {
                shell_none = true;
                continue;
            }
            if "deEfFijoswW".contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
            if matches!(ch, 'c' | 'N') {
                optional_next = chars.peek().is_none();
                break;
            }
        }
        if optional_next {
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    if branch_depth < MAX_OPTIONAL_BRANCH_DEPTH {
                        scan_watchexec_from(args, i + 2, shell_none, branch_depth + 1, payloads);
                    }
                    i += 1;
                    break;
                }
            }
            i += 1;
            continue;
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i < args.len() {
        let payload = if shell_none {
            quote_shell_argv(&args[i..])
        } else {
            args[i..].join(" ")
        };
        if !payload.is_empty() {
            payloads.push(payload);
        }
    }
}

pub(super) fn extract_proot_payloads(args: &[String], payloads: &mut Vec<String>) {
    // proot(1) (PRoot 5.4.0): `proot [option]... [command]`
    // Regular/extension/alias value-taking short flags: `-r`, `-b`, `-m`, `-q`,
    // `-w`, `-v`, `-k`, `-i`, `-p`, `-R`, `-S`. NonExec flags: `-h`/`--help`/
    // `--usage`, `-V`/`--version`/`--about`. Executes `[command]` directly.
    const PROOT_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--about", PosixWrapperLongOptKind::NonExec),
        ("--bind", PosixWrapperLongOptKind::TakesValue),
        ("--change-id", PosixWrapperLongOptKind::TakesValue),
        ("--cwd", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--kernel-release", PosixWrapperLongOptKind::TakesValue),
        ("--mount", PosixWrapperLongOptKind::TakesValue),
        ("--netcoop", PosixWrapperLongOptKind::Other),
        ("--port", PosixWrapperLongOptKind::TakesValue),
        ("--pwd", PosixWrapperLongOptKind::TakesValue),
        ("--qemu", PosixWrapperLongOptKind::TakesValue),
        ("--root-id", PosixWrapperLongOptKind::Other),
        ("--rootfs", PosixWrapperLongOptKind::TakesValue),
        ("--usage", PosixWrapperLongOptKind::NonExec),
        ("--verbose", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(
        args,
        PROOT_LONG_OPTS,
        "rbmqwvkipRS",
        "Vh",
        None,
        None,
        payloads,
    );
}
