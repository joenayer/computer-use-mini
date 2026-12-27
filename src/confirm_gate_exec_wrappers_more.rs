//! Additional POSIX/Linux exec-wrapper payload extractors (`watchexec`,
//! `proot`, and future Guardrail #109+ wrappers) split out from
//! `confirm_gate_exec_wrappers_extra.rs` (frozen at 697/800 LOC) to keep every
//! Confirm Gate module well below the 800-LOC modular ceiling.

use super::classifier::match_long_opt;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum NsjailLongOptKind {
    NonExec,
    ExecFile,
    TakesValue,
    Other,
}

pub(super) fn extract_nsjail_payloads(args: &[String], payloads: &mut Vec<String>) {
    // google/nsjail cmdline.cc: `getopt_long(argc, argv,
    // "x:H:D:C:c:p:i:u:g:l:L:t:M:NdvqQeh?E:R:B:T:m:s:P:I:U:G:", ...)`
    // `-x`/`--exec_file` overrides the executed binary while positional argv[0..]
    // provides argv[0..]; `-h`/`-?`/`--help` prints usage without exec.
    const NSJAIL_LONG_OPTS: &[(&str, NsjailLongOptKind)] = &[
        ("--bindhost", NsjailLongOptKind::TakesValue),
        ("--bindmount", NsjailLongOptKind::TakesValue),
        ("--bindmount_ro", NsjailLongOptKind::TakesValue),
        ("--cap", NsjailLongOptKind::TakesValue),
        ("--cgroup_cpu_mount", NsjailLongOptKind::TakesValue),
        ("--cgroup_cpu_ms_per_sec", NsjailLongOptKind::TakesValue),
        ("--cgroup_cpu_parent", NsjailLongOptKind::TakesValue),
        ("--cgroup_mem_max", NsjailLongOptKind::TakesValue),
        ("--cgroup_mem_memsw_max", NsjailLongOptKind::TakesValue),
        ("--cgroup_mem_mount", NsjailLongOptKind::TakesValue),
        ("--cgroup_mem_parent", NsjailLongOptKind::TakesValue),
        ("--cgroup_mem_swap_max", NsjailLongOptKind::TakesValue),
        ("--cgroup_net_cls_classid", NsjailLongOptKind::TakesValue),
        ("--cgroup_net_cls_mount", NsjailLongOptKind::TakesValue),
        ("--cgroup_net_cls_parent", NsjailLongOptKind::TakesValue),
        ("--cgroup_pids_max", NsjailLongOptKind::TakesValue),
        ("--cgroup_pids_mount", NsjailLongOptKind::TakesValue),
        ("--cgroup_pids_parent", NsjailLongOptKind::TakesValue),
        ("--cgroupv2_mount", NsjailLongOptKind::TakesValue),
        ("--chroot", NsjailLongOptKind::TakesValue),
        ("--config", NsjailLongOptKind::TakesValue),
        ("--cwd", NsjailLongOptKind::TakesValue),
        ("--daemon", NsjailLongOptKind::Other),
        ("--detect_cgroupv2", NsjailLongOptKind::Other),
        ("--disable_clone_newcgroup", NsjailLongOptKind::Other),
        ("--disable_clone_newipc", NsjailLongOptKind::Other),
        ("--disable_clone_newnet", NsjailLongOptKind::Other),
        ("--disable_clone_newns", NsjailLongOptKind::Other),
        ("--disable_clone_newpid", NsjailLongOptKind::Other),
        ("--disable_clone_newuser", NsjailLongOptKind::Other),
        ("--disable_clone_newuts", NsjailLongOptKind::Other),
        ("--disable_no_new_privs", NsjailLongOptKind::Other),
        ("--disable_proc", NsjailLongOptKind::Other),
        ("--disable_rlimits", NsjailLongOptKind::Other),
        ("--disable_tsc", NsjailLongOptKind::Other),
        ("--enable_clone_newtime", NsjailLongOptKind::Other),
        ("--env", NsjailLongOptKind::TakesValue),
        ("--exec_file", NsjailLongOptKind::ExecFile),
        ("--execute_fd", NsjailLongOptKind::Other),
        ("--experimental_mnt", NsjailLongOptKind::TakesValue),
        ("--forward_signals", NsjailLongOptKind::Other),
        ("--gid_mapping", NsjailLongOptKind::TakesValue),
        ("--group", NsjailLongOptKind::TakesValue),
        ("--help", NsjailLongOptKind::NonExec),
        ("--hostname", NsjailLongOptKind::TakesValue),
        ("--iface_no_lo", NsjailLongOptKind::Other),
        ("--iface_own", NsjailLongOptKind::TakesValue),
        ("--keep_caps", NsjailLongOptKind::Other),
        ("--keep_env", NsjailLongOptKind::Other),
        ("--log", NsjailLongOptKind::TakesValue),
        ("--log_fd", NsjailLongOptKind::TakesValue),
        ("--log_stderr_level", NsjailLongOptKind::TakesValue),
        ("--macvlan_iface", NsjailLongOptKind::TakesValue),
        ("--macvlan_vs_gw", NsjailLongOptKind::TakesValue),
        ("--macvlan_vs_ip", NsjailLongOptKind::TakesValue),
        ("--macvlan_vs_ma", NsjailLongOptKind::TakesValue),
        ("--macvlan_vs_mo", NsjailLongOptKind::TakesValue),
        ("--macvlan_vs_nm", NsjailLongOptKind::TakesValue),
        ("--max_conns", NsjailLongOptKind::TakesValue),
        ("--max_conns_per_ip", NsjailLongOptKind::TakesValue),
        ("--max_cpus", NsjailLongOptKind::TakesValue),
        ("--memory_deny_write_execute", NsjailLongOptKind::Other),
        ("--mode", NsjailLongOptKind::TakesValue),
        ("--mount", NsjailLongOptKind::TakesValue),
        ("--nice_level", NsjailLongOptKind::TakesValue),
        ("--no_pivotroot", NsjailLongOptKind::Other),
        ("--oom_score_adj", NsjailLongOptKind::TakesValue),
        ("--pass_fd", NsjailLongOptKind::TakesValue),
        ("--persona_addr_compat_layout", NsjailLongOptKind::Other),
        ("--persona_addr_limit_3gb", NsjailLongOptKind::Other),
        ("--persona_addr_no_randomize", NsjailLongOptKind::Other),
        ("--persona_mmap_page_zero", NsjailLongOptKind::Other),
        ("--persona_read_implies_exec", NsjailLongOptKind::Other),
        ("--port", NsjailLongOptKind::TakesValue),
        ("--proc_path", NsjailLongOptKind::TakesValue),
        ("--proc_rw", NsjailLongOptKind::Other),
        ("--quiet", NsjailLongOptKind::Other),
        ("--really_quiet", NsjailLongOptKind::Other),
        ("--rlimit_as", NsjailLongOptKind::TakesValue),
        ("--rlimit_core", NsjailLongOptKind::TakesValue),
        ("--rlimit_cpu", NsjailLongOptKind::TakesValue),
        ("--rlimit_fsize", NsjailLongOptKind::TakesValue),
        ("--rlimit_memlock", NsjailLongOptKind::TakesValue),
        ("--rlimit_msgqueue", NsjailLongOptKind::TakesValue),
        ("--rlimit_nofile", NsjailLongOptKind::TakesValue),
        ("--rlimit_nproc", NsjailLongOptKind::TakesValue),
        ("--rlimit_rtprio", NsjailLongOptKind::TakesValue),
        ("--rlimit_stack", NsjailLongOptKind::TakesValue),
        ("--rw", NsjailLongOptKind::Other),
        ("--seccomp_log", NsjailLongOptKind::Other),
        ("--seccomp_policy", NsjailLongOptKind::TakesValue),
        ("--seccomp_string", NsjailLongOptKind::TakesValue),
        ("--seccomp_unotify", NsjailLongOptKind::Other),
        ("--seccomp_unotify_report", NsjailLongOptKind::TakesValue),
        ("--silent", NsjailLongOptKind::Other),
        ("--skip_setsid", NsjailLongOptKind::Other),
        ("--stderr_to_null", NsjailLongOptKind::Other),
        ("--symlink", NsjailLongOptKind::TakesValue),
        ("--time_limit", NsjailLongOptKind::TakesValue),
        ("--tmpfsmount", NsjailLongOptKind::TakesValue),
        ("--uid_mapping", NsjailLongOptKind::TakesValue),
        ("--use_cgroupv2", NsjailLongOptKind::Other),
        ("--use_core_scheduling", NsjailLongOptKind::Other),
        ("--user", NsjailLongOptKind::TakesValue),
        ("--user_net", NsjailLongOptKind::Other),
        ("--verbose", NsjailLongOptKind::Other),
    ];

    let mut i = 0usize;
    let mut exec_file: Option<String> = None;
    'opts: while i < args.len() {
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
                match match_long_opt(opt, NSJAIL_LONG_OPTS) {
                    Some(NsjailLongOptKind::NonExec) => return,
                    Some(NsjailLongOptKind::ExecFile) => {
                        exec_file = if val.trim().is_empty() {
                            None
                        } else {
                            Some(val.to_string())
                        };
                    }
                    _ => {}
                }
                i += 1;
                continue;
            }
            match match_long_opt(arg, NSJAIL_LONG_OPTS) {
                Some(NsjailLongOptKind::NonExec) => return,
                Some(NsjailLongOptKind::ExecFile) => {
                    if let Some(val) = args.get(i + 1) {
                        if val == "--" {
                            exec_file = None;
                            i += 2;
                            break 'opts;
                        }
                        exec_file = if val.trim().is_empty() {
                            None
                        } else {
                            Some(val.clone())
                        };
                    }
                    i += 2;
                }
                Some(NsjailLongOptKind::TakesValue) => i += 2,
                _ => i += 1,
            }
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if matches!(ch, 'h' | '?') {
                return;
            }
            if ch == 'x' {
                let attached = &arg[1 + byte_idx + ch.len_utf8()..];
                if !attached.is_empty() {
                    exec_file = if attached.trim().is_empty() {
                        None
                    } else {
                        Some(attached.to_string())
                    };
                } else {
                    if let Some(val) = args.get(i + 1) {
                        if val == "--" {
                            exec_file = None;
                            i += 2;
                            break 'opts;
                        }
                        exec_file = if val.trim().is_empty() {
                            None
                        } else {
                            Some(val.clone())
                        };
                    }
                    takes_next = true;
                }
                break;
            }
            if "HDCcpiuglLtMERBTmsPIUG".contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if let Some(bin) = exec_file {
        let mut argv = Vec::with_capacity(1 + args.len().saturating_sub(i + 1));
        argv.push(bin);
        if i + 1 < args.len() {
            argv.extend_from_slice(&args[i + 1..]);
        }
        let payload = quote_shell_argv(&argv);
        if !payload.is_empty() {
            payloads.push(payload);
        }
    } else if i < args.len() {
        let payload = quote_shell_argv(&args[i..]);
        if !payload.is_empty() {
            payloads.push(payload);
        }
    }
}

pub(super) fn extract_perf_payloads(args: &[String], payloads: &mut Vec<String>) {
    // perf(1): `perf [GLOBAL_OPTS] SUBCOMMAND [SUBCOMMAND_OPTS] [--] [COMMAND...]`
    // Exec-capable subcommands: `stat`, `record`, `trace`, `ftrace`, plus
    // `mem|lock|c2c|sched|kmem|kvm|timechart ... record` (and `perf stat --pre/--post`).
    const PERF_VALUE_LONG_OPTS: &[&str] = &[
        "--branch-filter",
        "--buffer-size",
        "--call-graph",
        "--cgroup",
        "--clockid",
        "--control",
        "--count",
        "--cpu",
        "--delay",
        "--duration",
        "--event",
        "--expr",
        "--field-separator",
        "--filter",
        "--filter-pids",
        "--for-each-cgroup",
        "--freq",
        "--graph-depth",
        "--graph-funcs",
        "--input",
        "--interval-count",
        "--interval-print",
        "--log-fd",
        "--max-events",
        "--max-stack",
        "--max-summary",
        "--metrics",
        "--min-stack",
        "--mmap-pages",
        "--nograph-funcs",
        "--output",
        "--pid",
        "--proc-map-timeout",
        "--realtime",
        "--repeat",
        "--summary-mode",
        "--switch-off",
        "--switch-on",
        "--tid",
        "--timeout",
        "--tracer",
        "--uid",
        "--vmlinux",
    ];

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if matches!(
            arg,
            "-h" | "--help"
                | "-v"
                | "--version"
                | "-vv"
                | "--list-cmds"
                | "--list-opts"
                | "--html-path"
                | "--man-path"
                | "--info-path"
                | "--exec-path"
        ) {
            return;
        }
        if matches!(
            arg,
            "--buildid-dir" | "--debugfs-dir" | "--debug" | "--config"
        ) {
            i += 2;
        } else {
            i += 1;
        }
    }
    let Some(sub) = args.get(i).map(String::as_str) else {
        return;
    };
    i += 1;
    let mode = match sub {
        "stat" | "record" | "trace" | "ftrace" => sub,
        "mem" | "lock" | "c2c" | "sched" | "kmem" | "kvm" | "timechart" => {
            let mut found_record = false;
            while i < args.len() {
                let tok = args[i].as_str();
                if matches!(tok, "-h" | "--help") {
                    return;
                }
                if tok == "record" {
                    i += 1;
                    found_record = true;
                    break;
                }
                if sub == "kvm" && tok == "stat" {
                    i += 1;
                    continue;
                }
                if tok.starts_with('-') {
                    if matches!(tok, "-o" | "-i" | "-t" | "--output" | "--input") {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                break;
            }
            if !found_record {
                return;
            }
            "record"
        }
        _ => return,
    };

    let start_len = payloads.len();
    let mut short_val_chars = match mode {
        "stat" => "eptCGoIDrMx",
        "trace" => "eptuGCoDmFi",
        "ftrace" => "ptCGDTNm",
        _ => "eptuGCoFcmDrkj",
    };

    let mut saw_stat_record = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if mode == "stat" && !saw_stat_record && arg == "record" {
            saw_stat_record = true;
            short_val_chars = "eptuGCoFcmDrkj";
            i += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if matches!(arg, "-h" | "--help") {
            payloads.truncate(start_len);
            return;
        }
        if mode == "stat" {
            if let Some(cmd) = arg
                .strip_prefix("--pre=")
                .or_else(|| arg.strip_prefix("--post="))
            {
                if !cmd.trim().is_empty() {
                    payloads.push(cmd.to_string());
                }
                i += 1;
                continue;
            }
            if matches!(arg, "--pre" | "--post") {
                if let Some(cmd) = args.get(i + 1) {
                    if !cmd.trim().is_empty() {
                        payloads.push(cmd.clone());
                    }
                }
                i += 2;
                continue;
            }
        }
        if arg.starts_with("--") {
            if arg.contains('=') {
                i += 1;
            } else if PERF_VALUE_LONG_OPTS.contains(&arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'h' {
                payloads.truncate(start_len);
                return;
            }
            if short_val_chars.contains(ch) {
                takes_next = chars.peek().is_none();
                break;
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
