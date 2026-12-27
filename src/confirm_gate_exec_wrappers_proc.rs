//! Process-throttling, bandwidth-shaping, and privilege-bind exec-wrapper
//! payload extractors (`cpulimit`, `trickle`, `authbind`, and future Guardrail
//! #114+ wrappers) split out from `confirm_gate_exec_wrappers_sys.rs` (frozen
//! at 786/800 LOC) to keep every Confirm Gate module well below 800 LOC.

use super::exec_wrappers_ext::{scan_posix_wrapper_payloads, PosixWrapperLongOptKind};
use super::wrappers::quote_shell_argv;

pub(super) fn extract_proc_limit_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "cpulimit" => extract_cpulimit_payloads(args, payloads),
        "trickle" => extract_trickle_payloads(args, payloads),
        "authbind" => extract_authbind_payloads(args, payloads),
        _ => {}
    }
}

pub(super) fn extract_cpulimit_payloads(args: &[String], payloads: &mut Vec<String>) {
    // cpulimit(1) / LimitCPU: `cpulimit [TARGET] [OPTIONS...] [--] [PROGRAM [ARGS...]]`
    // Target flags `-p`/`--pid`, `-e`/`--exe`, `-P`/`--path` attach to an existing
    // process without launching a new command; `-h`/`--help` prints usage and exits.
    const CPULIMIT_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--background", PosixWrapperLongOptKind::Other),
        ("--cpu", PosixWrapperLongOptKind::TakesValue),
        ("--exe", PosixWrapperLongOptKind::NonExec),
        ("--foreground", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--include-children", PosixWrapperLongOptKind::Other),
        ("--kill", PosixWrapperLongOptKind::Other),
        ("--lazy", PosixWrapperLongOptKind::Other),
        ("--limit", PosixWrapperLongOptKind::TakesValue),
        ("--monitor-forks", PosixWrapperLongOptKind::Other),
        ("--path", PosixWrapperLongOptKind::NonExec),
        ("--pid", PosixWrapperLongOptKind::NonExec),
        ("--quiet", PosixWrapperLongOptKind::Other),
        ("--restore", PosixWrapperLongOptKind::Other),
        ("--signal", PosixWrapperLongOptKind::TakesValue),
        ("--verbose", PosixWrapperLongOptKind::Other),
    ];
    scan_posix_wrapper_payloads(
        args,
        CPULIMIT_LONG_OPTS,
        "lcs",
        "hpeP",
        None,
        None,
        payloads,
    );
}

pub(super) fn extract_trickle_payloads(args: &[String], payloads: &mut Vec<String>) {
    // trickle(1): `trickle [-h] [-v] [-V] [-s] [-d rate] [-u rate] [-w len] [-t sec] [-l len] [-n path] [--] command ...`
    // POSIX getopt short options only; `-h` and `-V` exit without executing command.
    scan_posix_wrapper_payloads(args, &[], "duwtln", "hV", None, None, payloads);
}

pub(super) fn extract_authbind_payloads(args: &[String], payloads: &mut Vec<String>) {
    // authbind(1): `authbind [--deep] [--depth levels] [--] program [argument ...]`
    // Unknown leading `-...` options print usage and exit without executing program.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--" => {
                i += 1;
                break;
            }
            "--deep" => i += 1,
            "--depth" => i += 2,
            _ if arg.starts_with("--depth=") => i += 1,
            _ if arg.starts_with('-') && arg != "-" => return,
            _ => break,
        }
    }

    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}
