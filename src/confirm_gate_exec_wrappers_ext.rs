//! Extended POSIX exec-wrapper payload extractors (`watch`, `runuser`, `strace`,
//! `systemd-run`, `busybox`, `systemd-inhibit`, `aa-exec`, `fakeroot`,
//! `bwrap`, `pkexec`, `dbus-run-session`, `ssh-agent`, `xvfb-run`, `numactl`,
//! and `sg`) split from `confirm_gate_exec_wrappers.rs` to keep every Confirm
//! Gate module compact and well below the 800-LOC ceiling.

use super::classifier::match_long_opt;
use super::wrappers::quote_shell_argv;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WatchLongOptKind {
    Exec,
    TakesValue,
    Other,
}

fn watch_long_opt_kind(arg: &str) -> WatchLongOptKind {
    if arg.contains('=') {
        return WatchLongOptKind::Other;
    }
    const WATCH_LONG_OPTS: &[(&str, WatchLongOptKind)] = &[
        ("--beep", WatchLongOptKind::Other),
        ("--chgexit", WatchLongOptKind::Other),
        ("--color", WatchLongOptKind::Other),
        ("--differences", WatchLongOptKind::Other),
        ("--equexit", WatchLongOptKind::TakesValue),
        ("--errexit", WatchLongOptKind::Other),
        ("--exec", WatchLongOptKind::Exec),
        ("--follow", WatchLongOptKind::Other),
        ("--help", WatchLongOptKind::Other),
        ("--interval", WatchLongOptKind::TakesValue),
        ("--no-color", WatchLongOptKind::Other),
        ("--no-rerun", WatchLongOptKind::Other),
        ("--no-title", WatchLongOptKind::Other),
        ("--no-wrap", WatchLongOptKind::Other),
        ("--precise", WatchLongOptKind::Other),
        ("--shotsdir", WatchLongOptKind::TakesValue),
        ("--version", WatchLongOptKind::Other),
    ];
    match_long_opt(arg, WATCH_LONG_OPTS).unwrap_or(WatchLongOptKind::Other)
}

pub(super) fn extract_watch_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    let mut exec_mode = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            match watch_long_opt_kind(arg) {
                WatchLongOptKind::Exec => {
                    exec_mode = true;
                    i += 1;
                }
                WatchLongOptKind::TakesValue => {
                    i += 2;
                }
                WatchLongOptKind::Other => {
                    i += 1;
                }
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'x' {
                exec_mode = true;
            } else if ch == 'd' {
                break;
            } else if matches!(ch, 'n' | 'q' | 's') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i < args.len() {
        if exec_mode {
            payloads.push(quote_shell_argv(&args[i..]));
        } else {
            payloads.push(args[i..].join(" "));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunuserLongOptKind {
    Command,
    User,
    TakesValue,
    Other,
}

fn runuser_long_opt_kind(opt: &str) -> RunuserLongOptKind {
    if opt.contains('=') {
        return RunuserLongOptKind::Other;
    }
    const RUNUSER_LONG_OPTS: &[(&str, RunuserLongOptKind)] = &[
        ("--command", RunuserLongOptKind::Command),
        ("--fast", RunuserLongOptKind::Other),
        ("--group", RunuserLongOptKind::TakesValue),
        ("--help", RunuserLongOptKind::Other),
        ("--login", RunuserLongOptKind::Other),
        ("--preserve-environment", RunuserLongOptKind::Other),
        ("--pty", RunuserLongOptKind::Other),
        ("--session-command", RunuserLongOptKind::Command),
        ("--shell", RunuserLongOptKind::TakesValue),
        ("--supp-group", RunuserLongOptKind::TakesValue),
        ("--user", RunuserLongOptKind::User),
        ("--version", RunuserLongOptKind::Other),
        ("--whitelist-environment", RunuserLongOptKind::TakesValue),
    ];
    match_long_opt(opt, RUNUSER_LONG_OPTS).unwrap_or(RunuserLongOptKind::Other)
}

pub(super) fn extract_runuser_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    let mut has_user = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if has_user && i + 1 < args.len() {
                payloads.push(quote_shell_argv(&args[i + 1..]));
            }
            break;
        }
        if arg.starts_with("--") {
            if let Some((opt, val)) = arg.split_once('=') {
                match runuser_long_opt_kind(opt) {
                    RunuserLongOptKind::Command => {
                        if !val.is_empty() {
                            payloads.push(val.to_string());
                        }
                    }
                    RunuserLongOptKind::User => has_user = true,
                    RunuserLongOptKind::TakesValue | RunuserLongOptKind::Other => {}
                }
                i += 1;
                continue;
            }
            match runuser_long_opt_kind(arg) {
                RunuserLongOptKind::Command => {
                    if let Some(next) = args.get(i + 1) {
                        payloads.push(next.clone());
                    }
                    i += 2;
                }
                RunuserLongOptKind::User => {
                    has_user = true;
                    i += 2;
                }
                RunuserLongOptKind::TakesValue => {
                    i += 2;
                }
                RunuserLongOptKind::Other => {
                    i += 1;
                }
            }
            continue;
        }
        if !arg.starts_with('-') || arg.len() == 1 {
            if has_user {
                payloads.push(quote_shell_argv(&args[i..]));
                break;
            }
            i += 1;
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if ch == 'c' {
                let rest = &arg[1 + byte_idx + ch.len_utf8()..];
                if !rest.is_empty() {
                    payloads.push(rest.to_string());
                } else {
                    if let Some(next) = args.get(i + 1) {
                        payloads.push(next.clone());
                    }
                    takes_next = true;
                }
                break;
            }
            if ch == 'u' {
                has_user = true;
                takes_next = chars.peek().is_none();
                break;
            }
            if "sgGw".contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PosixWrapperLongOptKind {
    TakesValue,
    OutputPipe,
    ExecValue,
    NonExec,
    Other,
}

fn push_pipe_payload(val: &str, payloads: &mut Vec<String>) {
    if let Some(cmd) = val.strip_prefix('|').or_else(|| val.strip_prefix('!')) {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            payloads.push(trimmed.to_string());
        }
    }
}

fn push_exec_value_payload(val: &str, payloads: &mut Vec<String>) {
    let trimmed = val.trim();
    if !trimmed.is_empty() {
        payloads.push(trimmed.to_string());
    }
}

pub(super) fn scan_posix_wrapper_payloads(
    args: &[String],
    long_opts: &[(&str, PosixWrapperLongOptKind)],
    short_value_chars: &str,
    short_non_exec_chars: &str,
    output_pipe_short: Option<char>,
    exec_value_short: Option<char>,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    let mut extra_payloads = Vec::new();
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            if let Some((opt, val)) = arg.split_once('=') {
                match match_long_opt(opt, long_opts) {
                    Some(PosixWrapperLongOptKind::NonExec) => return,
                    Some(PosixWrapperLongOptKind::OutputPipe) => {
                        push_pipe_payload(val, &mut extra_payloads);
                    }
                    Some(PosixWrapperLongOptKind::ExecValue) => {
                        push_exec_value_payload(val, &mut extra_payloads);
                    }
                    _ => {}
                }
                i += 1;
                continue;
            }
            match match_long_opt(arg, long_opts).unwrap_or(PosixWrapperLongOptKind::Other) {
                PosixWrapperLongOptKind::NonExec => return,
                PosixWrapperLongOptKind::OutputPipe => {
                    if let Some(val) = args.get(i + 1) {
                        push_pipe_payload(val, &mut extra_payloads);
                    }
                    i += 2;
                }
                PosixWrapperLongOptKind::ExecValue => {
                    if let Some(val) = args.get(i + 1) {
                        push_exec_value_payload(val, &mut extra_payloads);
                    }
                    i += 2;
                }
                PosixWrapperLongOptKind::TakesValue => i += 2,
                PosixWrapperLongOptKind::Other => i += 1,
            }
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if short_non_exec_chars.contains(ch) {
                return;
            }
            if output_pipe_short == Some(ch) {
                let rest = &arg[1 + byte_idx + ch.len_utf8()..];
                if !rest.is_empty() {
                    push_pipe_payload(rest, &mut extra_payloads);
                } else {
                    if let Some(val) = args.get(i + 1) {
                        push_pipe_payload(val, &mut extra_payloads);
                    }
                    takes_next = true;
                }
                break;
            }
            if exec_value_short == Some(ch) {
                let rest = &arg[1 + byte_idx + ch.len_utf8()..];
                if !rest.is_empty() {
                    push_exec_value_payload(rest, &mut extra_payloads);
                } else {
                    if let Some(val) = args.get(i + 1) {
                        push_exec_value_payload(val, &mut extra_payloads);
                    }
                    takes_next = true;
                }
                break;
            }
            if short_value_chars.contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    payloads.extend(extra_payloads);
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

pub(super) fn extract_strace_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Compiled strace v6.8 optstring:
    // `+a:Ab:cCdDe:E:fFhiI:kno:O:p:P:qrs:S:tTu:U:vVwxX:yYzZ`
    // Note: `-p`/`--attach` still spawns a positional PROG if provided.
    const STRACE_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--abbrev", PosixWrapperLongOptKind::TakesValue),
        ("--absolute-timestamps", PosixWrapperLongOptKind::Other),
        ("--argv0", PosixWrapperLongOptKind::TakesValue),
        ("--attach", PosixWrapperLongOptKind::TakesValue),
        ("--columns", PosixWrapperLongOptKind::TakesValue),
        ("--const-print-style", PosixWrapperLongOptKind::TakesValue),
        ("--daemonize", PosixWrapperLongOptKind::Other),
        ("--debug", PosixWrapperLongOptKind::Other),
        ("--decode-fds", PosixWrapperLongOptKind::Other),
        ("--decode-pids", PosixWrapperLongOptKind::TakesValue),
        ("--detach-on", PosixWrapperLongOptKind::TakesValue),
        ("--env", PosixWrapperLongOptKind::TakesValue),
        ("--failed-only", PosixWrapperLongOptKind::Other),
        ("--fault", PosixWrapperLongOptKind::TakesValue),
        ("--follow-forks", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--inject", PosixWrapperLongOptKind::TakesValue),
        ("--instruction-pointer", PosixWrapperLongOptKind::Other),
        ("--interruptible", PosixWrapperLongOptKind::TakesValue),
        ("--kill-on-exit", PosixWrapperLongOptKind::Other),
        ("--kvm", PosixWrapperLongOptKind::TakesValue),
        ("--no-abbrev", PosixWrapperLongOptKind::Other),
        ("--output", PosixWrapperLongOptKind::OutputPipe),
        ("--output-append-mode", PosixWrapperLongOptKind::Other),
        ("--output-separately", PosixWrapperLongOptKind::Other),
        ("--quiet", PosixWrapperLongOptKind::Other),
        ("--raw", PosixWrapperLongOptKind::TakesValue),
        ("--read", PosixWrapperLongOptKind::TakesValue),
        ("--relative-timestamps", PosixWrapperLongOptKind::Other),
        ("--seccomp-bpf", PosixWrapperLongOptKind::Other),
        ("--signal", PosixWrapperLongOptKind::TakesValue),
        ("--stack-trace", PosixWrapperLongOptKind::Other),
        (
            "--stack-trace-frame-limit",
            PosixWrapperLongOptKind::TakesValue,
        ),
        ("--status", PosixWrapperLongOptKind::TakesValue),
        ("--string-limit", PosixWrapperLongOptKind::TakesValue),
        ("--strings-in-hex", PosixWrapperLongOptKind::Other),
        ("--successful-only", PosixWrapperLongOptKind::Other),
        ("--summary", PosixWrapperLongOptKind::Other),
        ("--summary-columns", PosixWrapperLongOptKind::TakesValue),
        ("--summary-only", PosixWrapperLongOptKind::Other),
        ("--summary-sort-by", PosixWrapperLongOptKind::TakesValue),
        (
            "--summary-syscall-overhead",
            PosixWrapperLongOptKind::TakesValue,
        ),
        ("--summary-wall-clock", PosixWrapperLongOptKind::Other),
        ("--syscall-limit", PosixWrapperLongOptKind::TakesValue),
        ("--syscall-number", PosixWrapperLongOptKind::Other),
        ("--syscall-times", PosixWrapperLongOptKind::Other),
        ("--tips", PosixWrapperLongOptKind::Other),
        ("--trace", PosixWrapperLongOptKind::TakesValue),
        ("--trace-fds", PosixWrapperLongOptKind::TakesValue),
        ("--trace-path", PosixWrapperLongOptKind::TakesValue),
        ("--user", PosixWrapperLongOptKind::TakesValue),
        ("--verbose", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
        ("--write", PosixWrapperLongOptKind::TakesValue),
    ];
    scan_posix_wrapper_payloads(
        args,
        STRACE_LONG_OPTS,
        "abeEIoOpPsSuUX",
        "hV",
        Some('o'),
        None,
        payloads,
    );
}

pub(super) fn extract_systemd_run_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Compiled systemd-run v255 optstring: `+hrH:M:E:p:tPqGdSu:`
    // Plus v256–v259 required_argument long options (--background, --job-mode, --root-directory).
    const SYSTEMD_RUN_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--background", PosixWrapperLongOptKind::TakesValue),
        ("--collect", PosixWrapperLongOptKind::Other),
        ("--description", PosixWrapperLongOptKind::TakesValue),
        ("--expand-environment", PosixWrapperLongOptKind::TakesValue),
        ("--gid", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--host", PosixWrapperLongOptKind::TakesValue),
        ("--job-mode", PosixWrapperLongOptKind::TakesValue),
        ("--machine", PosixWrapperLongOptKind::TakesValue),
        ("--nice", PosixWrapperLongOptKind::TakesValue),
        ("--no-ask-password", PosixWrapperLongOptKind::Other),
        ("--no-block", PosixWrapperLongOptKind::Other),
        ("--on-active", PosixWrapperLongOptKind::TakesValue),
        ("--on-boot", PosixWrapperLongOptKind::TakesValue),
        ("--on-calendar", PosixWrapperLongOptKind::TakesValue),
        ("--on-clock-change", PosixWrapperLongOptKind::Other),
        ("--on-startup", PosixWrapperLongOptKind::TakesValue),
        ("--on-timezone-change", PosixWrapperLongOptKind::Other),
        ("--on-unit-active", PosixWrapperLongOptKind::TakesValue),
        ("--on-unit-inactive", PosixWrapperLongOptKind::TakesValue),
        ("--path-property", PosixWrapperLongOptKind::TakesValue),
        ("--pipe", PosixWrapperLongOptKind::Other),
        ("--property", PosixWrapperLongOptKind::TakesValue),
        ("--pty", PosixWrapperLongOptKind::Other),
        ("--quiet", PosixWrapperLongOptKind::Other),
        ("--remain-after-exit", PosixWrapperLongOptKind::Other),
        ("--root-directory", PosixWrapperLongOptKind::TakesValue),
        ("--same-dir", PosixWrapperLongOptKind::Other),
        ("--same-root-dir", PosixWrapperLongOptKind::Other),
        ("--scope", PosixWrapperLongOptKind::Other),
        ("--send-sighup", PosixWrapperLongOptKind::Other),
        ("--service-type", PosixWrapperLongOptKind::TakesValue),
        ("--setenv", PosixWrapperLongOptKind::TakesValue),
        ("--shell", PosixWrapperLongOptKind::Other),
        ("--slice", PosixWrapperLongOptKind::TakesValue),
        ("--slice-inherit", PosixWrapperLongOptKind::Other),
        ("--socket-property", PosixWrapperLongOptKind::TakesValue),
        ("--system", PosixWrapperLongOptKind::Other),
        ("--timer-property", PosixWrapperLongOptKind::TakesValue),
        ("--uid", PosixWrapperLongOptKind::TakesValue),
        ("--unit", PosixWrapperLongOptKind::TakesValue),
        ("--user", PosixWrapperLongOptKind::Other),
        ("--version", PosixWrapperLongOptKind::NonExec),
        ("--wait", PosixWrapperLongOptKind::Other),
        ("--working-directory", PosixWrapperLongOptKind::TakesValue),
    ];
    scan_posix_wrapper_payloads(
        args,
        SYSTEMD_RUN_LONG_OPTS,
        "HMEpu",
        "h",
        None,
        None,
        payloads,
    );
}

pub(super) fn extract_busybox_payloads(args: &[String], payloads: &mut Vec<String>) {
    // BusyBox multi-call binary: `busybox <applet> [args...]`.
    // Leading `--list`, `--list-full`, `--install`, `--help`, or `--` are not applets.
    if args.first().is_some_and(|a| !a.starts_with('-')) {
        payloads.push(quote_shell_argv(args));
    }
}

pub(super) fn extract_systemd_inhibit_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Compiled systemd-inhibit v255–v263 optstring: `+h`
    // `--list` prints active inhibitors and does not execute COMMAND.
    const SYSTEMD_INHIBIT_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--json", PosixWrapperLongOptKind::TakesValue),
        ("--list", PosixWrapperLongOptKind::NonExec),
        ("--mode", PosixWrapperLongOptKind::TakesValue),
        ("--no-ask-password", PosixWrapperLongOptKind::Other),
        ("--no-legend", PosixWrapperLongOptKind::Other),
        ("--no-pager", PosixWrapperLongOptKind::Other),
        ("--signal", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
        ("--what", PosixWrapperLongOptKind::TakesValue),
        ("--who", PosixWrapperLongOptKind::TakesValue),
        ("--why", PosixWrapperLongOptKind::TakesValue),
    ];
    scan_posix_wrapper_payloads(
        args,
        SYSTEMD_INHIBIT_LONG_OPTS,
        "",
        "h",
        None,
        None,
        payloads,
    );
}

pub(super) fn extract_aa_exec_payloads(args: &[String], payloads: &mut Vec<String>) {
    // AppArmor aa-exec optstring: `+p:n:divh`
    const AA_EXEC_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--debug", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--immediate", PosixWrapperLongOptKind::Other),
        ("--namespace", PosixWrapperLongOptKind::TakesValue),
        ("--profile", PosixWrapperLongOptKind::TakesValue),
        ("--verbose", PosixWrapperLongOptKind::Other),
    ];
    scan_posix_wrapper_payloads(args, AA_EXEC_LONG_OPTS, "pn", "h", None, None, payloads);
}

pub(super) fn extract_fakeroot_payloads(args: &[String], payloads: &mut Vec<String>) {
    // GNU/Debian fakeroot getopt: `+l:f:i:s:ub:vh`
    // `-f`/`--faked` is executed via `eval $FAKED ...` in /usr/bin/fakeroot.
    const FAKEROOT_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--faked", PosixWrapperLongOptKind::ExecValue),
        ("--fd-base", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--lib", PosixWrapperLongOptKind::TakesValue),
        ("--unknown-is-real", PosixWrapperLongOptKind::Other),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(
        args,
        FAKEROOT_LONG_OPTS,
        "lisb",
        "hv",
        None,
        Some('f'),
        payloads,
    );
}

pub(super) fn extract_bwrap_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Bubblewrap (bwrap v0.9–v0.13+/main) uses exact `strcmp` option matching with
    // 0-, 1-, 2-, and 3-argument long options (no short flags or `--opt=val`).
    // Note: `--args FD` reads NUL-separated argv from an open file descriptor at
    // runtime, so static argv inspection parses its 1-arg arity for trailing argv
    // commands but cannot observe commands injected solely through `FD`.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if matches!(arg, "--help" | "--version") {
            return;
        }
        let arity = match arg {
            "--overlay" => 3,
            "--bind" | "--bind-try" | "--dev-bind" | "--dev-bind-try" | "--ro-bind"
            | "--ro-bind-try" | "--bind-fd" | "--ro-bind-fd" | "--file" | "--bind-data"
            | "--ro-bind-data" | "--symlink" | "--setenv" | "--chmod" => 2,
            "--args" | "--argv0" | "--userns" | "--userns2" | "--pidns" | "--uid" | "--gid"
            | "--hostname" | "--chdir" | "--unsetenv" | "--lock-file" | "--sync-fd"
            | "--remount-ro" | "--exec-label" | "--file-label" | "--proc" | "--dev" | "--tmpfs"
            | "--mqueue" | "--dir" | "--seccomp" | "--add-seccomp-fd" | "--block-fd"
            | "--userns-block-fd" | "--info-fd" | "--json-status-fd" | "--cap-add"
            | "--cap-drop" | "--perms" | "--size" | "--overlay-src" | "--tmp-overlay"
            | "--ro-overlay" | "--umask" => 1,
            _ => 0,
        };
        i += 1 + arity;
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

pub(super) fn extract_pkexec_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Polkit pkexec uses exact `strcmp` matching: `--help`/`--version` (NonExec),
    // `--disable-internal-agent`/`--keep-cwd` (0-arg), `--user`/`-u <username>` (1-arg).
    // `--` is not a pkexec flag upstream, so skipping it is a safe over-approximation.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if matches!(arg, "--help" | "--version") {
            return;
        }
        if matches!(arg, "--user" | "-u") {
            i += 2;
            continue;
        }
        if matches!(arg, "--disable-internal-agent" | "--keep-cwd") {
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

pub(super) fn extract_dbus_run_session_payloads(args: &[String], payloads: &mut Vec<String>) {
    // D-Bus dbus-run-session accepts `--help`/`-h`/`-?`/`--version` (NonExec),
    // `--config-file[=FILENAME]`, `--dbus-daemon[=BINARY]` (executed via execlp), and `--`.
    let mut i = 0usize;
    let mut daemon_bin: Option<&str> = None;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if matches!(arg, "--help" | "-h" | "-?" | "--version") {
            return;
        }
        if arg == "--config-file" {
            i += 2;
            continue;
        }
        if arg == "--dbus-daemon" {
            if let Some(bin) = args
                .get(i + 1)
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            {
                daemon_bin = Some(bin);
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--config-file=") {
            i += 1;
            continue;
        }
        if let Some(bin) = arg.strip_prefix("--dbus-daemon=") {
            if !bin.is_empty() {
                daemon_bin = Some(bin);
            }
            i += 1;
            continue;
        }
        break;
    }
    if i < args.len() {
        if let Some(bin) = daemon_bin {
            payloads.push(quote_shell_argv(&[bin.to_string()]));
        }
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

pub(super) fn extract_ssh_agent_payloads(args: &[String], payloads: &mut Vec<String>) {
    // OpenSSH ssh-agent getopt: `cDdksTuUVA:E:a:O:P:t:` (`-k`/`-u`/`-V` exit without exec).
    scan_posix_wrapper_payloads(args, &[], "AEaOPt", "kuV", None, None, payloads);
}

pub(super) fn extract_xvfb_run_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Debian/xorg-server & Fedora/Arch xvfb-run uses GNU `getopt --options +ade:f:hn:lp:s:w:`
    // (`-h`/`--help` prints usage without executing command; `-d`/`--auto-display` is 0-arg).
    const XVFB_RUN_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--auto-display", PosixWrapperLongOptKind::Other),
        ("--auto-servernum", PosixWrapperLongOptKind::Other),
        ("--error-file", PosixWrapperLongOptKind::TakesValue),
        ("--auth-file", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--server-num", PosixWrapperLongOptKind::TakesValue),
        ("--listen-tcp", PosixWrapperLongOptKind::Other),
        ("--xauth-protocol", PosixWrapperLongOptKind::TakesValue),
        ("--server-args", PosixWrapperLongOptKind::TakesValue),
        ("--wait", PosixWrapperLongOptKind::TakesValue),
    ];
    scan_posix_wrapper_payloads(
        args,
        XVFB_RUN_LONG_OPTS,
        "efnpsw",
        "h",
        None,
        None,
        payloads,
    );
}

pub(super) fn extract_numactl_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Linux numactl v2 getopt_long (`--show`/`-s`, `--hardware`/`-H`, `--verify`/`-V`,
    // and `--version` exit without exec; `-w`/`--weighted-interleave` takes 1 arg).
    const NUMACTL_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--all", PosixWrapperLongOptKind::Other),
        ("--balancing", PosixWrapperLongOptKind::Other),
        ("--cpu-compress", PosixWrapperLongOptKind::Other),
        ("--cpubind", PosixWrapperLongOptKind::TakesValue),
        ("--cpunodebind", PosixWrapperLongOptKind::TakesValue),
        ("--dump", PosixWrapperLongOptKind::Other),
        ("--dump-nodes", PosixWrapperLongOptKind::Other),
        ("--file", PosixWrapperLongOptKind::TakesValue),
        ("--hardware", PosixWrapperLongOptKind::NonExec),
        ("--huge", PosixWrapperLongOptKind::Other),
        ("--interleave", PosixWrapperLongOptKind::TakesValue),
        ("--length", PosixWrapperLongOptKind::TakesValue),
        ("--localalloc", PosixWrapperLongOptKind::Other),
        ("--membind", PosixWrapperLongOptKind::TakesValue),
        ("--offset", PosixWrapperLongOptKind::TakesValue),
        ("--physcpubind", PosixWrapperLongOptKind::TakesValue),
        ("--preferred", PosixWrapperLongOptKind::TakesValue),
        ("--preferred-many", PosixWrapperLongOptKind::TakesValue),
        ("--shm", PosixWrapperLongOptKind::TakesValue),
        ("--shmid", PosixWrapperLongOptKind::TakesValue),
        ("--shmmode", PosixWrapperLongOptKind::TakesValue),
        ("--show", PosixWrapperLongOptKind::NonExec),
        ("--strict", PosixWrapperLongOptKind::Other),
        ("--touch", PosixWrapperLongOptKind::Other),
        ("--verify", PosixWrapperLongOptKind::NonExec),
        ("--version", PosixWrapperLongOptKind::NonExec),
        ("--weighted-interleave", PosixWrapperLongOptKind::TakesValue),
    ];
    scan_posix_wrapper_payloads(
        args,
        NUMACTL_LONG_OPTS,
        "iwpPCNcmLoMISf",
        "sHV",
        None,
        None,
        payloads,
    );
}

pub(super) fn extract_sg_payloads(args: &[String], payloads: &mut Vec<String>) {
    // shadow-utils sg: `sg [-] [group [-c] command]` executes `command` via `/bin/sh -c`.
    let Some(first) = args.first().map(String::as_str) else {
        return;
    };
    if matches!(first, "--help" | "-h") {
        return;
    }
    let mut i = usize::from(first == "-");
    if i >= args.len() {
        return;
    }
    // Skip target group name.
    i += 1;
    if args.get(i).map(String::as_str) == Some("-c") {
        i += 1;
    }
    if let Some(cmd) = args.get(i) {
        if !cmd.trim().is_empty() {
            payloads.push(cmd.clone());
        }
    }
}
