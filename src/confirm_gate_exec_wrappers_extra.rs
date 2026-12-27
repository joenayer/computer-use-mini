//! Additional POSIX/Linux exec-wrapper payload extractors (`capsh`,
//! `start-stop-daemon`, `ltrace`, `sshpass`, `gosu`/`su-exec`,
//! `proxychains`/`proxychains4`, `eatmydata`, `torsocks`, `chpst`,
//! `chronic`, `unbuffer`, `softlimit`, `setlock`, `setuidgid`/`envuidgid`/
//! `envdir`, `pgrphack`, `runcon`, `caffeinate`, `dumb-init`, `tini`, `ifne`,
//! `entr`, `sandbox-exec`, `arch`, `flatpak-spawn`, `valgrind`, and `firejail`)
//! split out from `confirm_gate_exec_wrappers_ext.rs` to keep every Confirm
//! Gate module well below the 800-LOC modular ceiling.

use super::classifier::match_long_opt;
use super::exec_wrappers_ext::{scan_posix_wrapper_payloads, PosixWrapperLongOptKind};
use super::wrappers::quote_shell_argv;

fn push_quoted_payload(args: &[String], payloads: &mut Vec<String>) {
    if !args.is_empty() {
        let payload = quote_shell_argv(args);
        if !payload.is_empty() {
            payloads.push(payload);
        }
    }
}

pub(super) fn extract_capsh_payloads(args: &[String], payloads: &mut Vec<String>) {
    // libcap capsh scans argv left-to-right (`--help`/`-h` exits immediately;
    // `--shell=/path` overrides default `/bin/bash`; `==`/`=+` re-execs capsh;
    // `--`/`-+` passes remaining arguments to the configured shell).
    let mut shell = "/bin/bash";
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "--help" | "-h") {
            return;
        }
        if let Some(sh) = arg.strip_prefix("--shell=") {
            if !sh.is_empty() {
                shell = sh;
            }
            i += 1;
            continue;
        }
        if matches!(arg, "==" | "=+") {
            i += 1;
            continue;
        }
        if matches!(arg, "--" | "-+") {
            let mut argv = Vec::with_capacity(1 + args.len().saturating_sub(i + 1));
            argv.push(shell.to_string());
            argv.extend(args[i + 1..].iter().cloned());
            let payload = quote_shell_argv(&argv);
            if !payload.is_empty() {
                payloads.push(payload);
            }
            return;
        }
        i += 1;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartStopOptKind {
    Start,
    Startas,
    Exec,
    TakesValue,
    NonExec,
    Other,
}

pub(super) fn extract_start_stop_daemon_payloads(args: &[String], payloads: &mut Vec<String>) {
    // dpkg start-stop-daemon: launches `--startas`/`-a` (or `--exec`/`-x`) with
    // arguments after `--` when `--start`/`-S` is set and no NonExec mode
    // (`-K`/`--stop`, `-T`/`--status`, `-H`/`--help`, `-V`/`--version`, `-t`/`--test`) is given.
    const SSD_LONG_OPTS: &[(&str, StartStopOptKind)] = &[
        ("--background", StartStopOptKind::Other),
        ("--chdir", StartStopOptKind::TakesValue),
        ("--chroot", StartStopOptKind::TakesValue),
        ("--chuid", StartStopOptKind::TakesValue),
        ("--exec", StartStopOptKind::Exec),
        ("--group", StartStopOptKind::TakesValue),
        ("--help", StartStopOptKind::NonExec),
        ("--iosched", StartStopOptKind::TakesValue),
        ("--make-pidfile", StartStopOptKind::Other),
        ("--name", StartStopOptKind::TakesValue),
        ("--nicelevel", StartStopOptKind::TakesValue),
        ("--no-close", StartStopOptKind::Other),
        ("--notify-await", StartStopOptKind::Other),
        ("--notify-timeout", StartStopOptKind::TakesValue),
        ("--oknodo", StartStopOptKind::Other),
        ("--output", StartStopOptKind::TakesValue),
        ("--pid", StartStopOptKind::TakesValue),
        ("--pidfile", StartStopOptKind::TakesValue),
        ("--pidof", StartStopOptKind::NonExec),
        ("--ppid", StartStopOptKind::TakesValue),
        ("--procsched", StartStopOptKind::TakesValue),
        ("--quiet", StartStopOptKind::Other),
        ("--remove-pidfile", StartStopOptKind::Other),
        ("--retry", StartStopOptKind::TakesValue),
        ("--signal", StartStopOptKind::TakesValue),
        ("--start", StartStopOptKind::Start),
        ("--startas", StartStopOptKind::Startas),
        ("--status", StartStopOptKind::NonExec),
        ("--stop", StartStopOptKind::NonExec),
        ("--test", StartStopOptKind::NonExec),
        ("--umask", StartStopOptKind::TakesValue),
        ("--user", StartStopOptKind::TakesValue),
        ("--verbose", StartStopOptKind::Other),
        ("--version", StartStopOptKind::NonExec),
    ];
    let mut has_start = false;
    let mut startas: Option<&str> = None;
    let mut exec_bin: Option<&str> = None;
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
        if arg.starts_with("--") {
            if let Some((opt, val)) = arg.split_once('=') {
                match match_long_opt(opt, SSD_LONG_OPTS) {
                    Some(StartStopOptKind::NonExec) => return,
                    Some(StartStopOptKind::Start) => has_start = true,
                    Some(StartStopOptKind::Startas) => startas = Some(val),
                    Some(StartStopOptKind::Exec) => exec_bin = Some(val),
                    _ => {}
                }
                i += 1;
            } else {
                match match_long_opt(arg, SSD_LONG_OPTS) {
                    Some(StartStopOptKind::NonExec) => return,
                    Some(StartStopOptKind::Start) => {
                        has_start = true;
                        i += 1;
                    }
                    Some(StartStopOptKind::Startas) => {
                        startas = args.get(i + 1).map(String::as_str);
                        i += 2;
                    }
                    Some(StartStopOptKind::Exec) => {
                        exec_bin = args.get(i + 1).map(String::as_str);
                        i += 2;
                    }
                    Some(StartStopOptKind::TakesValue) => i += 2,
                    _ => i += 1,
                }
            }
            continue;
        }
        let short_str = &arg[1..];
        let mut takes_next = false;
        for (idx, ch) in short_str.char_indices() {
            let rest = &short_str[idx + ch.len_utf8()..];
            match ch {
                'K' | 'T' | 'H' | 'V' | 't' => return,
                'S' => has_start = true,
                'a' => {
                    if !rest.is_empty() {
                        startas = Some(rest);
                    } else {
                        startas = args.get(i + 1).map(String::as_str);
                        takes_next = true;
                    }
                    break;
                }
                'x' => {
                    if !rest.is_empty() {
                        exec_bin = Some(rest);
                    } else {
                        exec_bin = args.get(i + 1).map(String::as_str);
                        takes_next = true;
                    }
                    break;
                }
                c if "pnugcsrdNPIkOR".contains(c) => {
                    if rest.is_empty() {
                        takes_next = true;
                    }
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if !has_start {
        return;
    }
    let Some(prog) = startas
        .filter(|s| !s.trim().is_empty())
        .or_else(|| exec_bin.filter(|s| !s.trim().is_empty()))
    else {
        return;
    };
    let mut argv = Vec::with_capacity(1 + args.len().saturating_sub(i));
    argv.push(prog.to_string());
    argv.extend(args[i..].iter().cloned());
    let payload = quote_shell_argv(&argv);
    if !payload.is_empty() {
        payloads.push(payload);
    }
}

pub(super) fn extract_ltrace_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Linux ltrace(1) getopt_long (`-h`/`--help` and `-V`/`--version` exit without exec).
    const LTRACE_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--align", PosixWrapperLongOptKind::TakesValue),
        ("--config", PosixWrapperLongOptKind::TakesValue),
        ("--debug", PosixWrapperLongOptKind::TakesValue),
        ("--demangle", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--indent", PosixWrapperLongOptKind::TakesValue),
        ("--library", PosixWrapperLongOptKind::TakesValue),
        ("--max-depth", PosixWrapperLongOptKind::TakesValue),
        ("--no-signals", PosixWrapperLongOptKind::Other),
        ("--output", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
        ("--where", PosixWrapperLongOptKind::TakesValue),
    ];
    scan_posix_wrapper_payloads(
        args,
        LTRACE_LONG_OPTS,
        "aAdDeFlnopsuwx",
        "hV",
        None,
        None,
        payloads,
    );
}

pub(super) fn extract_sshpass_payloads(args: &[String], payloads: &mut Vec<String>) {
    // sshpass getopt: `+f:d:p:P:e::hVv` (`-h`/`-V` exit without exec; `-e[env_var]`
    // takes an optional attached arg only, so any trailing chars in `-eVAR` belong
    // to the env-var name rather than short flags).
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
        if arg.starts_with("--") {
            if matches!(arg, "--help" | "--version") {
                return;
            }
            i += 1;
            continue;
        }
        let short_str = &arg[1..];
        let mut takes_next = false;
        for (idx, ch) in short_str.char_indices() {
            let rest = &short_str[idx + ch.len_utf8()..];
            match ch {
                'h' | 'V' => return,
                'e' => {
                    // Optional attached env-var name consumes remainder of this token only.
                    break;
                }
                'f' | 'd' | 'p' | 'P' => {
                    if rest.is_empty() {
                        takes_next = true;
                    }
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i < args.len() {
        let payload = quote_shell_argv(&args[i..]);
        if !payload.is_empty() {
            payloads.push(payload);
        }
    }
}

pub(super) fn extract_gosu_su_exec_payloads(args: &[String], payloads: &mut Vec<String>) {
    // tianon/gosu & Alpine su-exec: `gosu user-spec command [args]`
    // (`--help`, `-h`, `-?`, `--version`, `-v` as first arg exit without exec).
    let Some(first) = args.first().map(String::as_str) else {
        return;
    };
    if matches!(first, "--help" | "-h" | "-?" | "--version" | "-v") {
        return;
    }
    if args.len() < 2 {
        return;
    }
    let payload = quote_shell_argv(&args[1..]);
    if !payload.is_empty() {
        payloads.push(payload);
    }
}

pub(super) fn extract_proxychains_payloads(args: &[String], payloads: &mut Vec<String>) {
    // proxychains / proxychains4 (proxychains-ng): `[-q] [-f config_file] program [args]`.
    const PROXYCHAINS_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] =
        &[("--help", PosixWrapperLongOptKind::NonExec)];
    scan_posix_wrapper_payloads(args, PROXYCHAINS_LONG_OPTS, "f", "h", None, None, payloads);
}

pub(super) fn extract_eatmydata_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Debian eatmydata(1): `eatmydata [--] command [args...]` (strips at most one leading `--`).
    let rest = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };
    push_quoted_payload(rest, payloads);
}

pub(super) fn extract_torsocks_payloads(args: &[String], payloads: &mut Vec<String>) {
    // torsocks(1): `torsocks [OPTIONS] [COMMAND [ARG ...]]`
    // (`-h`/`--help`, `--version`, `--shell` do not execute positional commands).
    const TORSOCKS_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--address", PosixWrapperLongOptKind::TakesValue),
        ("--debug", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--isolate", PosixWrapperLongOptKind::Other),
        ("--pass", PosixWrapperLongOptKind::TakesValue),
        ("--port", PosixWrapperLongOptKind::TakesValue),
        ("--quiet", PosixWrapperLongOptKind::Other),
        ("--shell", PosixWrapperLongOptKind::NonExec),
        ("--user", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(args, TORSOCKS_LONG_OPTS, "upaP", "h", None, None, payloads);
}

pub(super) fn extract_chpst_payloads(args: &[String], payloads: &mut Vec<String>) {
    // runit / BusyBox chpst(8): `getopt("u:U:b:e:m:d:o:p:f:c:r:t:/:C:n:l:L:vP012V")`
    // plus BusyBox `softlimit`-shared `-a BYTES` (`RLIMIT_AS`) and `-s BYTES`
    // (`RLIMIT_STACK`); `-V` prints version and exits without exec.
    scan_posix_wrapper_payloads(args, &[], "uUbeC/nlLmdopfcrtas", "V", None, None, payloads);
}

pub(super) fn extract_chronic_payloads(args: &[String], payloads: &mut Vec<String>) {
    // moreutils chronic(1): `chronic [-ev] [--] COMMAND...` (Perl `Getopt::Std`
    // supports `--help`/`--version` NonExec exit; no value-taking short flags).
    const CHRONIC_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(args, CHRONIC_LONG_OPTS, "", "", None, None, payloads);
}

pub(super) fn extract_unbuffer_payloads(args: &[String], payloads: &mut Vec<String>) {
    // expect unbuffer(1): `unbuffer [-p] [--] program [args...]`
    // (`-p` enables pipeline stdin mode; `spawn -noecho` honors leading `--`).
    let rest = if args.first().map(String::as_str) == Some("-p") {
        &args[1..]
    } else {
        args
    };
    let rest = if rest.first().map(String::as_str) == Some("--") {
        &rest[1..]
    } else {
        rest
    };
    push_quoted_payload(rest, payloads);
}

pub(super) fn extract_softlimit_payloads(args: &[String], payloads: &mut Vec<String>) {
    // daemontools / BusyBox softlimit(8):
    // `softlimit [-m|-d|-s|-l|-a|-o|-p|-f|-c|-r|-t n] [--] child [args...]`
    // plus BusyBox shared `chpst_main` value-taking flags `-u`, `-U`, `-e`, `-/`, `-n`.
    scan_posix_wrapper_payloads(args, &[], "mdslaopfcrtuUe/n", "", None, None, payloads);
}

pub(super) fn extract_setlock_payloads(args: &[String], payloads: &mut Vec<String>) {
    // daemontools / BusyBox setlock(8): `setlock [-nNxX] [--] fn child [args...]`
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
        i += 1;
    }
    if i + 1 < args.len() {
        push_quoted_payload(&args[i + 1..], payloads);
    }
}

pub(super) fn extract_daemontools_one_arg_payloads(args: &[String], payloads: &mut Vec<String>) {
    // daemontools / BusyBox `setuidgid account child`, `envuidgid account child`,
    // and `envdir dir child`. Stripping a single leading `--` is conservative for
    // `subgetopt`/POSIX callers (BusyBox treats `--` literally as the operand).
    let rest = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };
    if rest.len() >= 2 {
        push_quoted_payload(&rest[1..], payloads);
    }
}

pub(super) fn extract_pgrphack_payloads(args: &[String], payloads: &mut Vec<String>) {
    // daemontools pgrphack(8): `pgrphack [--] child [args...]`
    extract_eatmydata_payloads(args, payloads);
}

pub(super) fn extract_runcon_payloads(args: &[String], payloads: &mut Vec<String>) {
    // GNU coreutils runcon(1):
    // `runcon CONTEXT COMMAND [args]`
    // `runcon [-c] [-u USER] [-r ROLE] [-t TYPE] [-l RANGE] COMMAND [args]`
    // When none of `-c`/`-u`/`-r`/`-t`/`-l` (or long equivalents) are set, the
    // first positional argument is CONTEXT and COMMAND starts at the second.
    const RUNCON_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--compute", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--range", PosixWrapperLongOptKind::TakesValue),
        ("--role", PosixWrapperLongOptKind::TakesValue),
        ("--type", PosixWrapperLongOptKind::TakesValue),
        ("--user", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    let mut i = 0usize;
    let mut has_context_opt = false;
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
            let (opt, has_eq) = match arg.split_once('=') {
                Some((name, _)) => (name, true),
                None => (arg, false),
            };
            match match_long_opt(opt, RUNCON_LONG_OPTS) {
                Some(PosixWrapperLongOptKind::NonExec) if !has_eq => return,
                Some(PosixWrapperLongOptKind::TakesValue) => {
                    has_context_opt = true;
                    i += if has_eq { 1 } else { 2 };
                }
                Some(PosixWrapperLongOptKind::Other) => {
                    has_context_opt = true;
                    i += 1;
                }
                _ => i += 1,
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'c' {
                has_context_opt = true;
            } else if matches!(ch, 'u' | 'r' | 't' | 'l') {
                has_context_opt = true;
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if !has_context_opt {
        i = i.saturating_add(1);
    }
    if i < args.len() {
        push_quoted_payload(&args[i..], payloads);
    }
}

pub(super) fn extract_caffeinate_payloads(args: &[String], payloads: &mut Vec<String>) {
    // macOS caffeinate(8) (`getopt` `"mdhisut:w:"`):
    // `caffeinate [-mdhisu] [-t timeout] [-w pid] [utility [arguments...]]`
    scan_posix_wrapper_payloads(args, &[], "tw", "h", None, None, payloads);
}

pub(super) fn extract_dumb_init_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Yelp dumb-init(1): `dumb-init [-cvhV] [-r s:r] [--] command [args...]`
    const DUMB_INIT_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--rewrite", PosixWrapperLongOptKind::TakesValue),
        ("--single-child", PosixWrapperLongOptKind::Other),
        ("--verbose", PosixWrapperLongOptKind::Other),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(args, DUMB_INIT_LONG_OPTS, "r", "hV", None, None, payloads);
}

pub(super) fn extract_tini_payloads(args: &[String], payloads: &mut Vec<String>) {
    // krallin/tini (Docker `--init`): `tini [-sgvwlh] [-p SIGNAL] [-e EXIT_CODE] [--] PROGRAM [ARGS]`
    // Upstream `tini.c` only honors `--version` when `argc == 2`.
    if args.len() == 1 && args[0] == "--version" {
        return;
    }
    scan_posix_wrapper_payloads(args, &[], "pe", "hl", None, None, payloads);
}

pub(super) fn extract_ifne_payloads(args: &[String], payloads: &mut Vec<String>) {
    // moreutils ifne(1): `ifne [-n] command [args...]`
    scan_posix_wrapper_payloads(args, &[], "", "", None, None, payloads);
}

pub(super) fn extract_entr_payloads(args: &[String], payloads: &mut Vec<String>) {
    // entr(1): `entr [-acdhnprsxz] utility [argument /_ ...]`
    // All options are boolean; `-h` prints usage and exits; `-s` evaluates the
    // first positional operand via `$SHELL -c`.
    let mut i = 0usize;
    let mut shell_mode = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if !arg.starts_with("--") {
            if arg[1..].contains('h') {
                return;
            }
            if arg[1..].contains('s') {
                shell_mode = true;
            }
        }
        i += 1;
    }
    if i < args.len() {
        if shell_mode {
            payloads.push(args[i].clone());
        } else {
            push_quoted_payload(&args[i..], payloads);
        }
    }
}

pub(super) fn extract_sandbox_exec_payloads(args: &[String], payloads: &mut Vec<String>) {
    // macOS sandbox-exec(1):
    // `sandbox-exec [-f profile-file] [-n profile-name] [-p profile-string] [-D key=value ...] [-t trace-path] command [args...]`
    scan_posix_wrapper_payloads(args, &[], "fnpDt", "", None, None, payloads);
}

pub(super) fn extract_arch_payloads(args: &[String], payloads: &mut Vec<String>) {
    // macOS arch(1):
    // `arch [-32] [-64] [[-arch_name | -arch arch_name]...] [-c] [-d envname]... [-e envname=value]... [-h] prog [args ...]`
    // GNU coreutils arch(1): `arch [--help | --version]` (never executes).
    // Exact-token matching avoids treating `-x86_64h` as `-h`.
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
        if matches!(arg, "-h" | "--help" | "--version") {
            return;
        }
        if matches!(arg, "-arch" | "-d" | "-e") {
            i += 2;
        } else {
            i += 1;
        }
    }
    if i < args.len() {
        push_quoted_payload(&args[i..], payloads);
    }
}

pub(super) fn extract_flatpak_spawn_payloads(args: &[String], payloads: &mut Vec<String>) {
    // flatpak-spawn(1) uses GLib GOptionContext (`strict_posix = TRUE`):
    // supports `--`, `-h`/`-?`/`--help`/`--help-all` (NonExec), `-v`/`--verbose`
    // and boolean flags, plus 13 value-taking long options (`--opt=val` or `--opt val`).
    const FLATPAK_SPAWN_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--app-path", PosixWrapperLongOptKind::TakesValue),
        ("--clear-env", PosixWrapperLongOptKind::Other),
        ("--directory", PosixWrapperLongOptKind::TakesValue),
        ("--env", PosixWrapperLongOptKind::TakesValue),
        ("--env-fd", PosixWrapperLongOptKind::TakesValue),
        ("--expose-pids", PosixWrapperLongOptKind::Other),
        ("--forward-fd", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--help-all", PosixWrapperLongOptKind::NonExec),
        ("--host", PosixWrapperLongOptKind::Other),
        ("--latest-version", PosixWrapperLongOptKind::Other),
        ("--no-network", PosixWrapperLongOptKind::Other),
        ("--sandbox", PosixWrapperLongOptKind::Other),
        (
            "--sandbox-a11y-own-name",
            PosixWrapperLongOptKind::TakesValue,
        ),
        ("--sandbox-expose", PosixWrapperLongOptKind::TakesValue),
        ("--sandbox-expose-path", PosixWrapperLongOptKind::TakesValue),
        (
            "--sandbox-expose-path-ro",
            PosixWrapperLongOptKind::TakesValue,
        ),
        ("--sandbox-expose-ro", PosixWrapperLongOptKind::TakesValue),
        ("--sandbox-flag", PosixWrapperLongOptKind::TakesValue),
        ("--share-pids", PosixWrapperLongOptKind::Other),
        ("--unset-env", PosixWrapperLongOptKind::TakesValue),
        ("--usr-path", PosixWrapperLongOptKind::TakesValue),
        ("--verbose", PosixWrapperLongOptKind::Other),
        ("--watch-bus", PosixWrapperLongOptKind::Other),
    ];
    scan_posix_wrapper_payloads(
        args,
        FLATPAK_SPAWN_LONG_OPTS,
        "",
        "h?",
        None,
        None,
        payloads,
    );
}

pub(super) fn extract_valgrind_payloads(args: &[String], payloads: &mut Vec<String>) {
    // valgrind(1): all value-taking options require `--opt=val` (no space-separated
    // value flags); `-q`/`-v`/`-d`/`-s` are boolean; `-h`/`--help`/`--help-debug`/
    // `--help-dyn-options`/`--version` exit without executing the target program.
    const VALGRIND_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--help-debug", PosixWrapperLongOptKind::NonExec),
        ("--help-dyn-options", PosixWrapperLongOptKind::NonExec),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(args, VALGRIND_LONG_OPTS, "", "h", None, None, payloads);
}

pub(super) fn extract_firejail_payloads(args: &[String], payloads: &mut Vec<String>) {
    // firejail(1): `firejail [OPTIONS] [--] [program and arguments]`
    // All value-taking options use `--opt=val`. Treating omitted `--shell=` as
    // shell-executed is intentionally conservative/fail-closed for pre-0.9.72
    // environments (Firejail 0.9.72+ defaults to direct `execve`); last `--shell=`
    // flag wins; monitoring/file-transfer/debug flags exit without exec.
    let mut i = 0usize;
    let mut shell_none = false;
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
            "-?" | "--help"
                | "--version"
                | "--list"
                | "--tree"
                | "--top"
                | "--netstats"
                | "--debug-caps"
                | "--debug-errnos"
                | "--debug-syscalls"
                | "--debug-syscalls32"
                | "--debug-syscall-groups"
                | "--debug-protocols"
        ) || arg.starts_with("--debug-syscall-groups=")
            || arg.starts_with("--ls=")
            || arg.starts_with("--get=")
            || arg.starts_with("--put=")
            || arg.starts_with("--cat=")
            || arg.starts_with("--shutdown=")
            || arg.starts_with("--bandwidth=")
        {
            return;
        }
        if arg == "--shell=none" {
            shell_none = true;
        } else if arg.starts_with("--shell=") {
            shell_none = false;
        }
        i += 1;
    }
    if i < args.len() {
        if shell_none {
            push_quoted_payload(&args[i..], payloads);
        } else {
            payloads.push(args[i..].join(" "));
        }
    }
}
