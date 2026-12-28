//! Process-throttling, bandwidth-shaping, privilege-bind, and scheduling
//! exec-wrapper payload extractors (`cpulimit`, `trickle`, `authbind`, `run0`,
//! `choom`, `uclampset`, and future Guardrail #114+ wrappers) split out from
//! `confirm_gate_exec_wrappers_sys.rs` (frozen at 786/800 LOC) to keep every
//! Confirm Gate module well below 800 LOC.

use super::classifier::match_long_opt;
use super::exec_wrappers_ext::{scan_posix_wrapper_payloads, PosixWrapperLongOptKind};
use super::wrappers::quote_shell_argv;

pub(super) fn extract_proc_limit_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "cpulimit" => extract_cpulimit_payloads(args, payloads),
        "trickle" => extract_trickle_payloads(args, payloads),
        "authbind" => extract_authbind_payloads(args, payloads),
        "run0" => extract_run0_payloads(args, payloads),
        "choom" => extract_choom_payloads(args, payloads),
        "uclampset" => extract_uclampset_payloads(args, payloads),
        "schedtool" => extract_schedtool_payloads(args, payloads),
        "daemonize" => extract_daemonize_payloads(args, payloads),
        "abduco" => extract_abduco_payloads(args, payloads),
        "direnv" => extract_direnv_payloads(args, payloads),
        "lockf" => extract_lockf_payloads(args, payloads),
        "s6-applyuidgid" => extract_s6_applyuidgid_payloads(args, payloads),
        "s6-softlimit" => extract_s6_softlimit_payloads(args, payloads),
        "s6-setlock" => extract_s6_setlock_payloads(args, payloads),
        "s6-setuidgid" => extract_s6_setuidgid_payloads(args, payloads),
        "s6-envdir" => extract_s6_envdir_payloads(args, payloads),
        "s6-envuidgid" => extract_s6_envuidgid_payloads(args, payloads),
        "s6-fghack" => extract_s6_fghack_payloads(args, payloads),
        "s6-ipcclient" => extract_s6_ipcclient_payloads(args, payloads),
        "s6-sudod" => extract_s6_sudod_payloads(args, payloads),
        "s6-notifyoncheck" => extract_s6_notifyoncheck_payloads(args, payloads),
        "s6-ipcserverd" => extract_s6_ipcserverd_payloads(args, payloads),
        "s6-ipcserver-socketbinder" => extract_s6_ipcserver_socketbinder_payloads(args, payloads),
        "s6-ipcserver-access" => extract_s6_ipcserver_access_payloads(args, payloads),
        "s6-ipcserver" => extract_s6_ipcserver_payloads(args, payloads),
        "s6-svlisten1" => extract_s6_svlisten1_payloads(args, payloads),
        "s6-ftrig-listen1" => extract_s6_ftrig_listen1_payloads(args, payloads),
        "s6-tcpserver" => extract_s6_tcpserver_payloads(args, payloads),
        "s6-tcpclient" => extract_s6_tcpclient_payloads(args, payloads),
        "s6-tcpserver-socketbinder" => extract_s6_tcpserver_socketbinder_payloads(args, payloads),
        "s6-tcpserverd" => extract_s6_tcpserverd_payloads(args, payloads),
        "s6-tcpserver-access" => extract_s6_tcpserver_access_payloads(args, payloads),
        "s6-tlsclient" => extract_s6_tlsclient_payloads(args, payloads),
        _ => {}
    }
}

fn extract_cpulimit_payloads(args: &[String], payloads: &mut Vec<String>) {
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

fn extract_trickle_payloads(args: &[String], payloads: &mut Vec<String>) {
    // trickle(1): `trickle [-h] [-v] [-V] [-s] [-d rate] [-u rate] [-w len] [-t sec] [-l len] [-n path] [--] command ...`
    // POSIX getopt short options only; `-h` and `-V` exit without executing command.
    scan_posix_wrapper_payloads(args, &[], "duwtln", "hV", None, None, payloads);
}

fn extract_authbind_payloads(args: &[String], payloads: &mut Vec<String>) {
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

fn extract_run0_payloads(args: &[String], payloads: &mut Vec<String>) {
    // systemd run0(1) (v256–v263): `run0 [OPTIONS...] [COMMAND...]`
    // Implemented as a multi-call invocation of systemd-run(1); `-h`/`--help` and
    // `-V`/`--version` exit without executing COMMAND. `-i`/`--via-shell` invokes
    // COMMAND through the target user's login shell.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Run0LongOptKind {
        NonExec,
        TakesValue,
        ViaShell,
        Other,
    }

    const RUN0_LONG_OPTS: &[(&str, Run0LongOptKind)] = &[
        ("--area", Run0LongOptKind::TakesValue),
        ("--background", Run0LongOptKind::TakesValue),
        ("--chdir", Run0LongOptKind::TakesValue),
        ("--description", Run0LongOptKind::TakesValue),
        ("--empower", Run0LongOptKind::Other),
        ("--group", Run0LongOptKind::TakesValue),
        ("--help", Run0LongOptKind::NonExec),
        ("--lightweight", Run0LongOptKind::TakesValue),
        ("--machine", Run0LongOptKind::TakesValue),
        ("--nice", Run0LongOptKind::TakesValue),
        ("--no-ask-password", Run0LongOptKind::Other),
        ("--no-pager", Run0LongOptKind::Other),
        ("--non-interactive", Run0LongOptKind::Other),
        ("--pipe", Run0LongOptKind::Other),
        ("--property", Run0LongOptKind::TakesValue),
        ("--pty", Run0LongOptKind::Other),
        ("--pty-late", Run0LongOptKind::Other),
        ("--remove-timestamp", Run0LongOptKind::Other),
        ("--reset-timestamp", Run0LongOptKind::Other),
        ("--same-root-dir", Run0LongOptKind::Other),
        ("--setenv", Run0LongOptKind::TakesValue),
        ("--shell-prompt-prefix", Run0LongOptKind::TakesValue),
        ("--slice", Run0LongOptKind::TakesValue),
        ("--slice-inherit", Run0LongOptKind::Other),
        ("--unit", Run0LongOptKind::TakesValue),
        ("--user", Run0LongOptKind::TakesValue),
        ("--validate", Run0LongOptKind::Other),
        ("--version", Run0LongOptKind::NonExec),
        ("--via-shell", Run0LongOptKind::ViaShell),
    ];

    let mut i = 0usize;
    let mut via_shell = false;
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
            if let Some((opt, _)) = arg.split_once('=') {
                if match_long_opt(opt, RUN0_LONG_OPTS) == Some(Run0LongOptKind::NonExec) {
                    return;
                }
                i += 1;
                continue;
            }
            match match_long_opt(arg, RUN0_LONG_OPTS).unwrap_or(Run0LongOptKind::Other) {
                Run0LongOptKind::NonExec => return,
                Run0LongOptKind::TakesValue => i += 2,
                Run0LongOptKind::ViaShell => {
                    via_shell = true;
                    i += 1;
                }
                Run0LongOptKind::Other => i += 1,
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            match ch {
                'h' | 'V' => return,
                'i' => via_shell = true,
                'u' | 'g' | 'D' => {
                    takes_next = chars.peek().is_none();
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }

    if i < args.len() {
        if via_shell && i + 1 == args.len() {
            payloads.push(args[i].clone());
        } else {
            payloads.push(quote_shell_argv(&args[i..]));
        }
    }
}

fn extract_choom_payloads(args: &[String], payloads: &mut Vec<String>) {
    // util-linux choom(1): `choom [options] -n number [--] command [args...]`
    // `-p`/`--pid` targets an existing process without executing a command;
    // `-h`/`--help` and `-V`/`--version` exit without exec.
    const CHOOM_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--adjust", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--pid", PosixWrapperLongOptKind::NonExec),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(args, CHOOM_LONG_OPTS, "n", "phV", None, None, payloads);
}

fn extract_uclampset_payloads(args: &[String], payloads: &mut Vec<String>) {
    // util-linux uclampset(1): `uclampset [options] --pid <pid> | --system | <command> <arg>...`
    // `-p`/`--pid` and `-s`/`--system` modify existing tasks/system without exec;
    // `-h`/`--help` and `-V`/`--version` exit without exec.
    const UCLAMPSET_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--all-tasks", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--pid", PosixWrapperLongOptKind::NonExec),
        ("--reset-on-fork", PosixWrapperLongOptKind::Other),
        ("--system", PosixWrapperLongOptKind::NonExec),
        ("--verbose", PosixWrapperLongOptKind::Other),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(
        args,
        UCLAMPSET_LONG_OPTS,
        "mM",
        "pshV",
        None,
        None,
        payloads,
    );
}

fn extract_schedtool_payloads(args: &[String], payloads: &mut Vec<String>) {
    // schedtool(8): `schedtool [-0|-N] [-1|-F] [-2|-R] [-3|-B] [-4|-I] [-5|-D]
    // [-M policy] [-a affinity] [-p prio] [-n nice] [-e command [arg ...]] [-r] [-v] [-h] [PIDs]`
    // Only `-e` executes a command; without `-e` (or with `-h`), schedtool only inspects/modifies PIDs.
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            return;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                'h' => return,
                'e' => {
                    let rest = &arg[1 + idx + ch.len_utf8()..];
                    if !rest.is_empty() {
                        let mut argv = Vec::with_capacity(1 + args.len().saturating_sub(i + 1));
                        argv.push(rest.to_string());
                        argv.extend_from_slice(&args[i + 1..]);
                        payloads.push(quote_shell_argv(&argv));
                    } else if i + 1 < args.len() {
                        payloads.push(quote_shell_argv(&args[i + 1..]));
                    }
                    return;
                }
                'M' | 'a' | 'p' | 'n' => {
                    takes_next = chars.peek().is_none();
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
}

fn extract_daemonize_payloads(args: &[String], payloads: &mut Vec<String>) {
    // daemonize(1): `daemonize [-a] [-c dir] [-e stderr] [-o stdout] [-p pidfile]
    // [-l lockfile] [-u user] [-E name=value] [-v] path [arg ...]`
    scan_posix_wrapper_payloads(args, &[], "ceopluE", "h?", None, None, payloads);
}

fn extract_abduco_payloads(args: &[String], payloads: &mut Vec<String>) {
    // abduco(1): `abduco [-e detachkey] [-r] [-f] [-l] [-p] [-q] (-c|-n|-A|-a) name [command [args ...]]`
    // `-v` prints version and exits; `-a` attaches to an existing session without exec;
    // only `-c`, `-n`, and `-A` spawn `[command [args ...]]`. Session `name` is the first
    // positional argument after options (unless attached directly to `-c`/`-n`/`-A`).
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AbducoAction {
        None,
        Attach,
        Exec,
    }

    let mut i = 0usize;
    let mut action = AbducoAction::None;
    let mut attached_name = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                'v' => return,
                'a' => action = AbducoAction::Attach,
                'c' | 'n' | 'A' => {
                    action = AbducoAction::Exec;
                    let rest = &arg[1 + idx + ch.len_utf8()..];
                    let has_bundled_e = rest
                        .find('e')
                        .is_some_and(|pos| rest[..pos].chars().all(|c| "rflpqvacnA".contains(c)));
                    if !rest.is_empty()
                        && !has_bundled_e
                        && rest.chars().any(|c| !"rflpqvacnAe".contains(c))
                    {
                        attached_name = true;
                        break;
                    }
                }
                'e' => {
                    takes_next = chars.peek().is_none();
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if action != AbducoAction::Exec {
        return;
    }
    if !attached_name {
        if i >= args.len() {
            return;
        }
        i += 1;
        if args.get(i).map(String::as_str) == Some("--") {
            i += 1;
        }
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_direnv_payloads(args: &[String], payloads: &mut Vec<String>) {
    // direnv(1): `direnv exec DIR COMMAND [...ARGS]`
    // Only `exec` runs an argv command; `allow`, `deny`, `status`, `export`, `dump`,
    // `edit` (`$EDITOR`), `fetchurl`, `hook`, `prune`, `reload`, `stdlib`, `version`,
    // and `help` do not exec argv. Post-DIR `--` stripping is defensive fail-closed.
    if args.first().map(String::as_str) != Some("exec") {
        return;
    }
    let Some(dir) = args.get(1) else {
        return;
    };
    if matches!(dir.as_str(), "-h" | "--help") {
        return;
    }
    let mut i = 2usize;
    if args.get(i).map(String::as_str) == Some("--") {
        i += 1;
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_lockf_payloads(args: &[String], payloads: &mut Vec<String>) {
    // FreeBSD/macOS lockf(1): `lockf [-knpsTw] [-t seconds] file command [arguments ...]`
    // Only `-t` takes an option argument; first positional is `file`, rest is `command` (post-file `--` strip is defensive).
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
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 't' {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i >= args.len() {
        return;
    }
    i += 1;
    if args.get(i).map(String::as_str) == Some("--") {
        i += 1;
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_s6_applyuidgid_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-applyuidgid(8): `s6-applyuidgid [-z] [-u uid] [-g gid] [-G gidlist] [-U] prog...`
    scan_posix_wrapper_payloads(args, &[], "ugG", "", None, None, payloads);
}

fn extract_s6_softlimit_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-softlimit(8): `s6-softlimit [-H|-h] [-a|-c|-d|-f|-l|-m|-o|-P|-p|-r|-s|-t val] prog...`
    // Note: `-H` and `-h` set hard limits (NOT help/NonExec).
    scan_posix_wrapper_payloads(args, &[], "acdflmoPprst", "", None, None, payloads);
}

fn extract_s6_setlock_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-setlock(8): `s6-setlock [-n|-N] [-t timeout] [-d fd] [-r|-w] file prog...`
    // `-t` and `-d` take an option argument; first positional is `file`, rest is `prog...`.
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
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 't' | 'd') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_setuidgid_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-setuidgid(8): `s6-setuidgid account prog...`
    // Takes no options; `args[0]` is `account` (may be empty string `""`), `args[1..]` is `prog...`.
    if args.len() >= 2 {
        payloads.push(quote_shell_argv(&args[1..]));
    }
}

fn extract_s6_envdir_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-envdir(8): `s6-envdir [-I|-i] [-n] [-f] [-L] [-c nullis] dir prog...`
    // Only `-c` takes an option argument; first positional is `dir`, rest is `prog...`.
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
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'c' {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_envuidgid_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-envuidgid(8): `s6-envuidgid [-u|-g|-B] [-n] [-i|-D uid:gid:gidlist] account prog...`
    // Only `-D` takes an option argument; first positional is `account`, rest is `prog...`.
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
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'D' {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_fghack_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-fghack(8): `s6-fghack prog...`
    // Takes no options; `args[0..]` is `prog...`.
    if !args.is_empty() {
        payloads.push(quote_shell_argv(args));
    }
}

fn extract_s6_ipcclient_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcclient(8): `s6-ipcclient [-q|-Q|-v] [-p localpath] [-l localname] path prog...`
    // `-p` and `-l` take an option argument; first positional is `path`, rest is `prog...`.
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
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 'p' | 'l') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_sudod_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-sudod(8): `s6-sudod [-0] [-1] [-2] [-d] [-t timeout] [sargv...]`
    // Only `-t` takes an option argument; remaining tokens are `sargv...`.
    scan_posix_wrapper_payloads(args, &[], "t", "", None, None, payloads);
}

fn extract_s6_notifyoncheck_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-notifyoncheck(8):
    // `s6-notifyoncheck [-d] [-3 notiffd] [-s ms] [-T ms] [-t ms] [-w ms] [-n n] [-c checkprog] prog...`
    // `-c` passes an execlineb command string to run as the readiness probe; classify both `-c` and `prog...`.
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
            if matches!(ch, '3' | 's' | 'T' | 't' | 'w' | 'n') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_s6_ipcserverd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserverd(8): `s6-ipcserverd [-1] [-v verbosity] [-P|-p] [-c maxconn] [-C localmaxconn] prog...`
    // `-v`, `-c`, and `-C` take an option argument; remaining tokens are `prog...`.
    scan_posix_wrapper_payloads(args, &[], "vcC", "", None, None, payloads);
}

fn extract_s6_ipcserver_socketbinder_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserver-socketbinder(8):
    // `s6-ipcserver-socketbinder [-d|-D] [-b backlog] [-M|-m] [-a perms] [-B] path prog...`
    // `-b` and `-a` take an option argument; first positional is `path`, rest is `prog...`.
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
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if matches!(ch, 'b' | 'a') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_s6_ipcserver_access_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserver-access(8):
    // `s6-ipcserver-access [-v verbosity] [-E|-e] [-l localname] [-i rulesdir | -x rulesfile] prog...`
    // `-v`, `-l`, `-i`, and `-x` take an option argument; remaining tokens are `prog...`.
    scan_posix_wrapper_payloads(args, &[], "vlix", "", None, None, payloads);
}

fn scan_s6_positional_wrapper_payloads(
    args: &[String],
    arg_opts: &str,
    skip_positionals: usize,
    payloads: &mut Vec<String>,
) {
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
            i += 1;
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if arg_opts.contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i.saturating_add(skip_positionals) < args.len() {
        payloads.push(quote_shell_argv(&args[i + skip_positionals..]));
    }
}

fn extract_s6_ipcserver_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ipcserver(8):
    // `s6-ipcserver [-1] [-q|-Q|-v] [-d|-D] [-P|-p] [-a perms] [-c maxconn] [-C localmaxconn] [-b backlog] [-G gidlist] [-g gid] [-u uid] [-U] path prog...`
    scan_s6_positional_wrapper_payloads(args, "acCbGgu", 1, payloads);
}

fn extract_s6_svlisten1_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-svlisten1(8): `s6-svlisten1 [-U|-u|-D|-d|-r|-R] [-t timeout] servicedir prog...`
    scan_s6_positional_wrapper_payloads(args, "t", 1, payloads);
}

fn extract_s6_ftrig_listen1_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-ftrig-listen1(8): `s6-ftrig-listen1 [-t timeout] fifodir regexp prog...`
    scan_s6_positional_wrapper_payloads(args, "t", 2, payloads);
}

fn extract_s6_tcpserver_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserver(8):
    // `s6-tcpserver [-q|-Q|-v] [-1] [-c maxconn] [-C localmaxconn] [-b backlog] [-G gidlist] [-g gid] [-u uid] [-U] ip port prog...`
    scan_s6_positional_wrapper_payloads(args, "cCbGgu", 2, payloads);
}

fn extract_s6_tcpclient_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpclient(8):
    // `s6-tcpclient [-q|-Q|-v] [-4|-6] [-d|-D] [-r|-R] [-h|-H] [-n|-N] [-t timeout] [-i localip] [-p localport] [-l localname] [-T timeoutconn] host port prog...`
    scan_s6_positional_wrapper_payloads(args, "tiplT", 2, payloads);
}

fn extract_s6_tcpserver_socketbinder_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserver-socketbinder(8): `s6-tcpserver-socketbinder [-d|-D] [-b backlog] [-M|-m] [-B] ip port prog...`
    scan_s6_positional_wrapper_payloads(args, "b", 2, payloads);
}

fn extract_s6_tcpserverd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserverd(8): `s6-tcpserverd [-1] [-v verbosity] [-c maxconn] [-C localmaxconn] prog...`
    scan_s6_positional_wrapper_payloads(args, "vcC", 0, payloads);
}

fn extract_s6_tcpserver_access_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tcpserver-access(8):
    // `s6-tcpserver-access [-v verbosity] [-W|-w] [-D|-d] [-H] [-h] [-R|-r] [-P|-p] [-A|-a] [-l localname] [-B banner] [-t timeout] [-i rulesdir | -x rulesfile] prog...`
    scan_s6_positional_wrapper_payloads(args, "vlBtix", 0, payloads);
}

fn extract_s6_tlsclient_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet s6-tlsclient(8): `s6-tlsclient [options] [--] host port prog...`
    // Options taking an argument: s6-tcpclient (`-t`, `-i`, `-p`, `-l`, `-T`) + s6-tlsc (`-k`, `-K`).
    scan_s6_positional_wrapper_payloads(args, "tiplTkK", 2, payloads);
}
