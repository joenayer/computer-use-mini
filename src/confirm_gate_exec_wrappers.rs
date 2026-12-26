//! Process, privilege, namespace, and scheduling exec wrapper payload extractors
//! split from `confirm_gate_wrappers.rs` to keep every module compact and reviewable.

use super::classifier::{match_long_opt, short_flag_takes_next};
use super::wrappers::quote_shell_argv;

pub(super) fn exec_wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    if flag.contains('=') {
        return false;
    }
    const STDBUF_LONG_OPTS: &[(&str, bool)] = &[
        ("--error", true),
        ("--help", false),
        ("--input", true),
        ("--output", true),
        ("--version", false),
    ];
    const IONICE_LONG_OPTS: &[(&str, bool)] = &[
        ("--class", true),
        ("--classdata", true),
        ("--help", false),
        ("--ignore", false),
        ("--pgid", true),
        ("--pid", true),
        ("--uid", true),
        ("--version", false),
    ];
    const UNSHARE_LONG_OPTS: &[(&str, bool)] = &[
        ("--boottime", true),
        ("--cgroup", false),
        ("--clear-env", false),
        ("--fork", false),
        ("--forward-signals", false),
        ("--help", false),
        ("--ipc", false),
        ("--keep-caps", false),
        ("--kill-child", false),
        ("--load-interp", true),
        ("--map-auto", false),
        ("--map-current-user", false),
        ("--map-group", true),
        ("--map-groups", true),
        ("--map-root-user", false),
        ("--map-subids", false),
        ("--map-user", true),
        ("--map-users", true),
        ("--monotonic", true),
        ("--mount", false),
        ("--mount-binfmt", false),
        ("--mount-proc", false),
        ("--net", false),
        ("--owner", true),
        ("--pid", false),
        ("--propagation", true),
        ("--root", true),
        ("--setgid", true),
        ("--setgroups", true),
        ("--setuid", true),
        ("--time", false),
        ("--user", false),
        ("--uts", false),
        ("--version", false),
        ("--wd", true),
        ("--whitelist-env", true),
    ];
    // Per util-linux nsenter.c (`+ahVt:m::u::i::n::N:p::C::U::T::S:G:r::w::W::ecFZ`),
    // -S/--setuid, -G/--setgid, -N/--net-socket take required_argument while
    // -W/--wdns takes optional_argument (`W::`, so GNU getopt_long never consumes next argv).
    const NSENTER_LONG_OPTS: &[(&str, bool)] = &[
        ("--all", false),
        ("--cgroup", false),
        ("--env", false),
        ("--follow-context", false),
        ("--help", false),
        ("--ipc", false),
        ("--join-cgroup", false),
        ("--keep-caps", false),
        ("--mount", false),
        ("--net", false),
        ("--net-socket", true),
        ("--no-fork", false),
        ("--pid", false),
        ("--preserve-credentials", false),
        ("--root", false),
        ("--setgid", true),
        ("--setuid", true),
        ("--target", true),
        ("--time", false),
        ("--user", false),
        ("--user-parent", false),
        ("--uts", false),
        ("--version", false),
        ("--wd", false),
        ("--wdns", false),
    ];
    // GNU time (`+af:o:pqvV`): -f/--format and -o/--output take required_argument.
    const TIME_LONG_OPTS: &[(&str, bool)] = &[
        ("--append", false),
        ("--format", true),
        ("--help", false),
        ("--output", true),
        ("--portability", false),
        ("--quiet", false),
        ("--verbose", false),
        ("--version", false),
    ];
    // util-linux prlimit (`+c::d::e::f::i::l::m::n::q::r::s::t::u::v::x::y::p:o:vVh`):
    // -p/--pid and -o/--output take required_argument; all resource flags take optional_argument.
    const PRLIMIT_LONG_OPTS: &[(&str, bool)] = &[
        ("--as", false),
        ("--core", false),
        ("--cpu", false),
        ("--data", false),
        ("--fsize", false),
        ("--help", false),
        ("--locks", false),
        ("--memlock", false),
        ("--msgqueue", false),
        ("--nice", false),
        ("--nofile", false),
        ("--noheadings", false),
        ("--nproc", false),
        ("--output", true),
        ("--pid", true),
        ("--raw", false),
        ("--rss", false),
        ("--rtprio", false),
        ("--rttime", false),
        ("--sigpending", false),
        ("--stack", false),
        ("--verbose", false),
        ("--version", false),
    ];
    // util-linux setpriv (`+dhV`, v2.39-v2.41): zero short value flags.
    const SETPRIV_LONG_OPTS: &[(&str, bool)] = &[
        ("--ambient-caps", true),
        ("--apparmor-profile", true),
        ("--bounding-set", true),
        ("--clear-groups", false),
        ("--dump", false),
        ("--egid", true),
        ("--euid", true),
        ("--groups", true),
        ("--help", false),
        ("--inh-caps", true),
        ("--init-groups", false),
        ("--keep-groups", false),
        ("--landlock-access", true),
        ("--landlock-rule", true),
        ("--list-caps", false),
        ("--nnp", false),
        ("--no-new-privs", false),
        ("--pdeathsig", true),
        ("--ptracer", true),
        ("--regid", true),
        ("--reset-env", false),
        ("--reuid", true),
        ("--rgid", true),
        ("--ruid", true),
        ("--seccomp-filter", true),
        ("--securebits", true),
        ("--selinux-label", true),
        ("--version", false),
    ];
    match wrapper {
        "time" => {
            short_flag_takes_next(flag, "fo") || match_long_opt(flag, TIME_LONG_OPTS) == Some(true)
        }
        "prlimit" => {
            short_flag_takes_next(flag, "po")
                || match_long_opt(flag, PRLIMIT_LONG_OPTS) == Some(true)
        }
        "setpriv" => match_long_opt(flag, SETPRIV_LONG_OPTS) == Some(true),
        "stdbuf" => {
            matches!(flag, "-i" | "-o" | "-e")
                || match_long_opt(flag, STDBUF_LONG_OPTS) == Some(true)
        }
        "ionice" => {
            short_flag_takes_next(flag, "cnpPu")
                || match_long_opt(flag, IONICE_LONG_OPTS) == Some(true)
        }
        "unshare" => {
            short_flag_takes_next(flag, "RwSGl")
                || match_long_opt(flag, UNSHARE_LONG_OPTS) == Some(true)
        }
        "nsenter" => {
            short_flag_takes_next(flag, "tNSG")
                || match_long_opt(flag, NSENTER_LONG_OPTS) == Some(true)
        }
        _ => false,
    }
}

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
enum FlockLongOptKind {
    Command,
    Fd,
    TakesValue,
    Other,
}

fn flock_long_opt_kind(opt: &str) -> FlockLongOptKind {
    if opt.contains('=') {
        return FlockLongOptKind::Other;
    }
    const FLOCK_LONG_OPTS: &[(&str, FlockLongOptKind)] = &[
        ("--close", FlockLongOptKind::Other),
        ("--command", FlockLongOptKind::Command),
        ("--conflict-exit-code", FlockLongOptKind::TakesValue),
        ("--exclusive", FlockLongOptKind::Other),
        ("--fcntl", FlockLongOptKind::Other),
        ("--fd", FlockLongOptKind::Fd),
        ("--help", FlockLongOptKind::Other),
        ("--length", FlockLongOptKind::TakesValue),
        ("--nb", FlockLongOptKind::Other),
        ("--no-fork", FlockLongOptKind::Other),
        ("--nonblock", FlockLongOptKind::Other),
        ("--shared", FlockLongOptKind::Other),
        ("--start", FlockLongOptKind::TakesValue),
        ("--timeout", FlockLongOptKind::TakesValue),
        ("--unlock", FlockLongOptKind::Other),
        ("--verbose", FlockLongOptKind::Other),
        ("--version", FlockLongOptKind::Other),
        ("--wait", FlockLongOptKind::TakesValue),
    ];
    match_long_opt(opt, FLOCK_LONG_OPTS).unwrap_or(FlockLongOptKind::Other)
}

pub(super) fn extract_flock_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    let mut has_fd_opt = false;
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
                match flock_long_opt_kind(opt) {
                    FlockLongOptKind::Command if !val.is_empty() => {
                        payloads.push(val.to_string());
                    }
                    FlockLongOptKind::Fd => {
                        has_fd_opt = true;
                    }
                    _ => {}
                }
                i += 1;
                continue;
            }
            match flock_long_opt_kind(arg) {
                FlockLongOptKind::Command => {
                    if let Some(cmd_str) = args.get(i + 1) {
                        payloads.push(cmd_str.clone());
                    }
                    i += 2;
                }
                FlockLongOptKind::Fd => {
                    has_fd_opt = true;
                    i += 2;
                }
                FlockLongOptKind::TakesValue => {
                    i += 2;
                }
                FlockLongOptKind::Other => {
                    i += 1;
                }
            }
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-c") {
            if !rest.is_empty() {
                payloads.push(rest.to_string());
                i += 1;
            } else {
                if let Some(cmd_str) = args.get(i + 1) {
                    payloads.push(cmd_str.clone());
                }
                i += 2;
            }
            continue;
        }
        i += if short_flag_takes_next(arg, "wE") {
            2
        } else {
            1
        };
    }
    // Skip <file>|<directory>|<fd> positional operand unless --fd already specified it.
    if !has_fd_opt {
        if i >= args.len() {
            return;
        }
        i += 1;
    }
    if i >= args.len() {
        return;
    }
    let next = args[i].as_str();
    if let Some(rest) = next.strip_prefix("-c") {
        if !rest.is_empty() {
            payloads.push(rest.to_string());
        } else if let Some(cmd_str) = args.get(i + 1) {
            payloads.push(cmd_str.clone());
        }
    } else if let Some((opt, val)) = next.split_once('=') {
        if flock_long_opt_kind(opt) == FlockLongOptKind::Command {
            if !val.is_empty() {
                payloads.push(val.to_string());
            }
        } else {
            payloads.push(quote_shell_argv(&args[i..]));
        }
    } else if flock_long_opt_kind(next) == FlockLongOptKind::Command {
        if let Some(cmd_str) = args.get(i + 1) {
            payloads.push(cmd_str.clone());
        }
    } else {
        payloads.push(quote_shell_argv(&args[i..]));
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

pub(super) fn extract_chroot_payloads(args: &[String], payloads: &mut Vec<String>) {
    const CHROOT_LONG_OPTS: &[(&str, bool)] = &[
        ("--groups", true),
        ("--help", false),
        ("--skip-chdir", false),
        ("--userspec", true),
        ("--version", false),
    ];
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
            if !arg.contains('=') && match_long_opt(arg, CHROOT_LONG_OPTS) == Some(true) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    // Skip NEWROOT positional operand.
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TasksetLongOptKind {
    Pid,
    Other,
}

pub(super) fn extract_taskset_payloads(args: &[String], payloads: &mut Vec<String>) {
    const TASKSET_LONG_OPTS: &[(&str, TasksetLongOptKind)] = &[
        ("--all-tasks", TasksetLongOptKind::Other),
        ("--cpu-list", TasksetLongOptKind::Other),
        ("--help", TasksetLongOptKind::Other),
        ("--pid", TasksetLongOptKind::Pid),
        ("--version", TasksetLongOptKind::Other),
    ];
    let mut i = 0usize;
    let mut pid_mode = false;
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
            if !arg.contains('=')
                && match_long_opt(arg, TASKSET_LONG_OPTS) == Some(TasksetLongOptKind::Pid)
            {
                pid_mode = true;
            }
            i += 1;
            continue;
        }
        if arg[1..].contains('p') {
            pid_mode = true;
        }
        i += 1;
    }
    if pid_mode {
        return;
    }
    // Skip [mask | cpu-list] positional operand.
    if i + 1 < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChrtLongOptKind {
    Pid,
    TakesValue,
    Other,
}

pub(super) fn extract_chrt_payloads(args: &[String], payloads: &mut Vec<String>) {
    const CHRT_LONG_OPTS: &[(&str, ChrtLongOptKind)] = &[
        ("--all-tasks", ChrtLongOptKind::Other),
        ("--batch", ChrtLongOptKind::Other),
        ("--clamp-max", ChrtLongOptKind::TakesValue),
        ("--clamp-min", ChrtLongOptKind::TakesValue),
        ("--deadline", ChrtLongOptKind::Other),
        ("--deadline-overrun", ChrtLongOptKind::Other),
        ("--ext", ChrtLongOptKind::Other),
        ("--fifo", ChrtLongOptKind::Other),
        ("--help", ChrtLongOptKind::Other),
        ("--idle", ChrtLongOptKind::Other),
        ("--max", ChrtLongOptKind::Other),
        ("--other", ChrtLongOptKind::Other),
        ("--pid", ChrtLongOptKind::Pid),
        ("--reclaim-grub", ChrtLongOptKind::Other),
        ("--reset-on-fork", ChrtLongOptKind::Other),
        ("--rr", ChrtLongOptKind::Other),
        ("--sched-deadline", ChrtLongOptKind::TakesValue),
        ("--sched-period", ChrtLongOptKind::TakesValue),
        ("--sched-runtime", ChrtLongOptKind::TakesValue),
        ("--verbose", ChrtLongOptKind::Other),
        ("--version", ChrtLongOptKind::Other),
    ];
    let mut i = 0usize;
    let mut pid_mode = false;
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
            if arg.contains('=') {
                i += 1;
                continue;
            }
            match match_long_opt(arg, CHRT_LONG_OPTS) {
                Some(ChrtLongOptKind::Pid) => {
                    pid_mode = true;
                    i += 1;
                }
                Some(ChrtLongOptKind::TakesValue) => {
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'p' {
                pid_mode = true;
            } else if "TPDUX".contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if pid_mode || i >= args.len() {
        return;
    }
    // Since util-linux v2.42, priority is optional for -o/-b/-i/-d/-e; chrt.c only
    // consumes argv[optind] as priority when it is all ASCII digits (isdigit_string).
    if !args[i].is_empty() && args[i].bytes().all(|b| b.is_ascii_digit()) {
        i += 1;
    }
    if i < args.len() && args[i] == "--" {
        i += 1;
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn is_setarch_arch_name(tok: &str) -> bool {
    const ARCHS: &str = "\
        uname26 linux32 linux64 i386 i486 i586 i686 athlon x86_64 \
        aarch64 arm64 arm armv7l armv7b armv8l armv8b armh \
        ppc ppc32 ppc64 ppc64pseries ppc64iseries ppc64le \
        s390 s390x sparc sparc32 sparc32bash sparc64 \
        mips mips32 mips64 parisc parisc32 parisc64 \
        ia64 alpha m68k sh sh64 riscv32 riscv64 loongarch64 e2k";
    ARCHS.split_ascii_whitespace().any(|a| a == tok)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetarchLongOptKind {
    NonExec,
    TakesValue,
    Other,
}

fn scan_setarch_options(args: &[String], i: &mut usize, non_exec: &mut bool) -> bool {
    // util-linux setarch (`+hVv3BFILRSTXZp:` in v2.42+): -p/--pid takes required_argument;
    // -h/--help, -V/--version, --list, --show exit without executing a command.
    const SETARCH_LONG_OPTS: &[(&str, SetarchLongOptKind)] = &[
        ("--32bit", SetarchLongOptKind::Other),
        ("--3gb", SetarchLongOptKind::Other),
        ("--4gb", SetarchLongOptKind::Other),
        ("--addr-compat-layout", SetarchLongOptKind::Other),
        ("--addr-no-randomize", SetarchLongOptKind::Other),
        ("--fdpic-funcptrs", SetarchLongOptKind::Other),
        ("--help", SetarchLongOptKind::NonExec),
        ("--list", SetarchLongOptKind::NonExec),
        ("--mmap-page-zero", SetarchLongOptKind::Other),
        ("--pid", SetarchLongOptKind::TakesValue),
        ("--read-implies-exec", SetarchLongOptKind::Other),
        ("--short-inode", SetarchLongOptKind::Other),
        ("--show", SetarchLongOptKind::NonExec),
        ("--sticky-timeouts", SetarchLongOptKind::Other),
        ("--uname-2.6", SetarchLongOptKind::Other),
        ("--verbose", SetarchLongOptKind::Other),
        ("--version", SetarchLongOptKind::NonExec),
        ("--whole-seconds", SetarchLongOptKind::Other),
    ];
    while *i < args.len() {
        let arg = args[*i].as_str();
        if arg == "--" {
            *i += 1;
            return true;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            if let Some((opt, _)) = arg.split_once('=') {
                if match_long_opt(opt, SETARCH_LONG_OPTS) == Some(SetarchLongOptKind::NonExec) {
                    *non_exec = true;
                }
                *i += 1;
            } else {
                match match_long_opt(arg, SETARCH_LONG_OPTS) {
                    Some(SetarchLongOptKind::NonExec) => {
                        *non_exec = true;
                        *i += 1;
                    }
                    Some(SetarchLongOptKind::TakesValue) => {
                        *i += 2;
                    }
                    _ => {
                        *i += 1;
                    }
                }
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'h' || ch == 'V' {
                *non_exec = true;
            } else if ch == 'p' {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        *i += if takes_next { 2 } else { 1 };
    }
    false
}

pub(super) fn extract_setarch_payloads(
    args: &[String],
    accept_arch_pos: bool,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    let mut non_exec = false;
    let saw_double_dash = scan_setarch_options(args, &mut i, &mut non_exec);
    if non_exec || i >= args.len() {
        return;
    }
    if accept_arch_pos && !saw_double_dash && is_setarch_arch_name(args[i].as_str()) {
        i += 1;
        let _ = scan_setarch_options(args, &mut i, &mut non_exec);
    }
    if !non_exec && i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}
