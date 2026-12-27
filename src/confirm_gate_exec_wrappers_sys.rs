//! System, network-namespace, and terminal-multiplexer exec-wrapper payload
//! extractors (`ip netns/vrf exec`, `tmux`, `cgexec`, and future Guardrail
//! #111+ wrappers) kept modularly below the 800-LOC Confirm Gate ceiling.

use super::classifier::match_long_opt;
use super::exec_wrappers_ext::{scan_posix_wrapper_payloads, PosixWrapperLongOptKind};
use super::wrappers::quote_shell_argv;

pub(super) fn extract_ip_payloads(args: &[String], payloads: &mut Vec<String>) {
    // iproute2 ip(8): `ip [OPTIONS] OBJECT { COMMAND | help }`
    // Executes commands via `ip [-a[ll]] netns exec [NAME] cmd ...` and
    // `ip vrf exec NAME cmd ...`. Options accept single or double `-` and
    // unambiguous prefixes (`-V`/`-Version`, `-help`, `-b`/`-batch` are NonExec;
    // `-h` is `-human-readable`, NOT help).
    let mut i = 0usize;
    let mut all_mode = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let opt = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or("");
        let (opt_name, has_eq) = opt.split_once('=').map_or((opt, false), |(k, _)| (k, true));
        if opt_name.is_empty() {
            i += 1;
            continue;
        }
        if "Version".starts_with(opt_name) || opt_name == "help" || "batch".starts_with(opt_name) {
            return;
        }
        if "all".starts_with(opt_name) {
            all_mode = true;
            i += 1;
            continue;
        }
        let takes_next = !has_eq
            && (opt_name == "f"
                || (opt_name.len() >= 2 && "family".starts_with(opt_name))
                || "loops".starts_with(opt_name)
                || (opt_name.len() >= 2 && "rcvbuf".starts_with(opt_name))
                || "netns".starts_with(opt_name));
        i += if takes_next { 2 } else { 1 };
    }

    let Some(obj) = args.get(i).map(String::as_str) else {
        return;
    };
    let is_netns = obj.len() >= 4 && "netns".starts_with(obj);
    let is_vrf = !obj.is_empty() && "vrf".starts_with(obj);
    if !is_netns && !is_vrf {
        return;
    }
    i += 1;

    let Some(sub) = args.get(i).map(String::as_str) else {
        return;
    };
    if sub.is_empty() || !"exec".starts_with(sub) {
        return;
    }
    i += 1;

    // `ip -a netns exec <cmd...>` omits the namespace name; otherwise skip NAME.
    if !(is_netns && all_mode) {
        if i >= args.len() {
            return;
        }
        i += 1;
    }
    if i < args.len() {
        let payload = quote_shell_argv(&args[i..]);
        if !payload.is_empty() {
            payloads.push(payload);
        }
    }
}

const MAX_TMUX_CMD_DEPTH: usize = 4;

fn split_tmux_command_string(cmd_str: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut cur_seg = Vec::new();
    let mut cur_tok = String::new();
    let mut in_tok = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in cmd_str.chars() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur_tok.push(ch);
            }
            continue;
        }
        if in_double {
            if escaped {
                cur_tok.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            } else {
                cur_tok.push(ch);
            }
            continue;
        }
        if escaped {
            in_tok = true;
            cur_tok.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                in_tok = true;
            }
            '\'' => {
                in_single = true;
                in_tok = true;
            }
            '"' => {
                in_double = true;
                in_tok = true;
            }
            ';' => {
                if in_tok {
                    cur_seg.push(std::mem::take(&mut cur_tok));
                    in_tok = false;
                }
                if !cur_seg.is_empty() {
                    segments.push(std::mem::take(&mut cur_seg));
                }
            }
            c if c.is_ascii_whitespace() => {
                if in_tok {
                    cur_seg.push(std::mem::take(&mut cur_tok));
                    in_tok = false;
                }
            }
            _ => {
                in_tok = true;
                cur_tok.push(ch);
            }
        }
    }
    if in_tok {
        cur_seg.push(cur_tok);
    }
    if !cur_seg.is_empty() {
        segments.push(cur_seg);
    }
    segments
}

fn dispatch_tmux_command_string(cmd_str: &str, depth: usize, payloads: &mut Vec<String>) {
    if depth >= MAX_TMUX_CMD_DEPTH {
        return;
    }
    for sub_seg in split_tmux_command_string(cmd_str) {
        if !sub_seg.is_empty() {
            push_tmux_subcommand_payload(&sub_seg, depth + 1, payloads);
        }
    }
}

fn push_tmux_subcommand_payload(segment: &[String], depth: usize, payloads: &mut Vec<String>) {
    let Some(sub) = segment.first().map(String::as_str) else {
        return;
    };
    let (val_chars, single_shell_arg, mode_flag): (&str, bool, Option<char>) = match sub {
        "new-session" | "new" => ("ceFfnsxyt", false, None),
        "new-window" | "neww" => ("ceFnt", false, None),
        "split-window" | "splitw" => ("ceFlpt", false, None),
        "respawn-pane" | "respawnp" | "respawn-window" | "respawnw" => ("cet", false, None),
        "display-popup" | "popup" => ("bcdehsStTwxy", false, None),
        "run-shell" | "run" => ("cdt", true, Some('C')),
        "if-shell" | "if" => ("t", true, Some('F')),
        "pipe-pane" | "pipep" => ("t", true, None),
        _ => return,
    };

    let mut i = 1usize;
    let mut mode_flag_set = false;
    while i < segment.len() {
        let arg = segment[i].as_str();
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
            if Some(ch) == mode_flag {
                mode_flag_set = true;
            }
            if val_chars.contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i >= segment.len() {
        return;
    }

    if matches!(sub, "run-shell" | "run") {
        let cmd = segment[i].as_str();
        if mode_flag_set {
            dispatch_tmux_command_string(cmd, depth, payloads);
        } else if !cmd.trim().is_empty() {
            payloads.push(cmd.to_string());
        }
        return;
    }
    if matches!(sub, "if-shell" | "if") {
        if !mode_flag_set {
            let cond = segment[i].as_str();
            if !cond.trim().is_empty() {
                payloads.push(cond.to_string());
            }
        }
        if let Some(then_cmd) = segment.get(i + 1) {
            dispatch_tmux_command_string(then_cmd, depth, payloads);
        }
        if let Some(else_cmd) = segment.get(i + 2) {
            dispatch_tmux_command_string(else_cmd, depth, payloads);
        }
        return;
    }

    if single_shell_arg || segment.len() - i == 1 {
        let cmd = segment[i].as_str();
        if !cmd.trim().is_empty() {
            payloads.push(cmd.to_string());
        }
    } else {
        let payload = quote_shell_argv(&segment[i..]);
        if !payload.is_empty() {
            payloads.push(payload);
        }
    }
}

pub(super) fn extract_tmux_payloads(args: &[String], payloads: &mut Vec<String>) {
    // tmux(1) (3.4): `getopt("2c:CDdf:lL:NqS:T:uUvV")`
    // `-V` prints version and exits immediately without running `-c` or
    // subcommands; `-c shell-command` executes via the default shell;
    // subcommands separated by `;` can spawn shell commands.
    let start_len = payloads.len();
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
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if ch == 'V' {
                payloads.truncate(start_len);
                return;
            }
            if ch == 'c' {
                let attached = &arg[1 + byte_idx + ch.len_utf8()..];
                if !attached.is_empty() {
                    if !attached.trim().is_empty() {
                        payloads.push(attached.to_string());
                    }
                } else {
                    if let Some(cmd) = args.get(i + 1) {
                        if !cmd.trim().is_empty() {
                            payloads.push(cmd.clone());
                        }
                    }
                    takes_next = true;
                }
                break;
            }
            if "fLST".contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }

    if i >= args.len() {
        return;
    }
    for segment in args[i..].split(|tok| tok == ";") {
        if !segment.is_empty() {
            push_tmux_subcommand_payload(segment, 0, payloads);
        }
    }
}

pub(super) fn extract_cgexec_payloads(args: &[String], payloads: &mut Vec<String>) {
    // libcgroup cgexec(1): `cgexec [-g controllers:path] [--sticky] [--cancel-sticky] [-h|--help] [--] command [args...]`
    const CGEXEC_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--cancel-sticky", PosixWrapperLongOptKind::Other),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--sticky", PosixWrapperLongOptKind::Other),
    ];
    scan_posix_wrapper_payloads(args, CGEXEC_LONG_OPTS, "g", "h", None, None, payloads);
}

pub(super) fn extract_sys_session_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "screen" => extract_screen_payloads(args, payloads),
        "gpg-agent" => extract_gpg_agent_payloads(args, payloads),
        "dbus-launch" => extract_dbus_launch_payloads(args, payloads),
        "systemd-cat" => extract_systemd_cat_payloads(args, payloads),
        "dtach" => extract_dtach_payloads(args, payloads),
        "rlwrap" => extract_rlwrap_payloads(args, payloads),
        _ => {}
    }
}

const MAX_SCREEN_EVAL_DEPTH: usize = 4;

fn push_screen_x_payload(cmd_args: &[String], depth: usize, payloads: &mut Vec<String>) {
    if depth >= MAX_SCREEN_EVAL_DEPTH || cmd_args.is_empty() {
        return;
    }
    match cmd_args[0].as_str() {
        "screen" => {
            let mut j = 1usize;
            while j < cmd_args.len() {
                let tok = cmd_args[j].as_str();
                if tok == "--" {
                    j += 1;
                    break;
                }
                if tok == "-t" || tok == "-h" || tok == "-Logfile" {
                    j += 2;
                    continue;
                }
                if tok.starts_with('-') && tok.len() > 1 {
                    j += 1;
                    continue;
                }
                if !tok.is_empty()
                    && tok.chars().all(|c| c.is_ascii_digit())
                    && j + 1 < cmd_args.len()
                {
                    j += 1;
                    continue;
                }
                break;
            }
            if j < cmd_args.len() {
                payloads.push(quote_shell_argv(&cmd_args[j..]));
            }
        }
        "exec" => {
            let mut j = 1usize;
            if let Some(fdpat) = cmd_args.get(j) {
                if !fdpat.is_empty()
                    && fdpat.chars().all(|c| matches!(c, '.' | '!' | ':' | '|'))
                    && j + 1 < cmd_args.len()
                {
                    j += 1;
                }
            }
            if j < cmd_args.len() {
                payloads.push(quote_shell_argv(&cmd_args[j..]));
            }
        }
        "at" => {
            if cmd_args.len() > 2 {
                push_screen_x_payload(&cmd_args[2..], depth + 1, payloads);
            }
        }
        "eval" => {
            for raw in &cmd_args[1..] {
                for parts in split_tmux_command_string(raw) {
                    if !parts.is_empty() {
                        push_screen_x_payload(&parts, depth + 1, payloads);
                    }
                }
            }
        }
        _ => {}
    }
}

pub(super) fn extract_screen_payloads(args: &[String], payloads: &mut Vec<String>) {
    // GNU screen(1): `screen [options] [cmd [args]]`
    // `-v`/`--version`/`-?`/`--help`/`-ls`/`-list`/`-wipe` are NonExec;
    // `-h <num>` is scrollback history (NOT help); `-r`/`-x` and `-d`/`-D`
    // without `-m` attach/detach an existing session rather than launching cmd;
    // `-X <cmd>` sends a screen command (`screen`, `exec`, `eval`).
    let mut i = 0usize;
    let mut saw_m = false;
    let mut saw_detach = false;
    let mut saw_attach_only = false;
    let mut saw_reattach_or_create = false;
    let mut saw_send_cmd = false;
    let mut saw_query = false;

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
            "-v" | "--version" | "-?" | "--help" | "-ls" | "-list" | "-wipe"
        ) {
            return;
        }
        if arg == "-Logfile" {
            i += 2;
            continue;
        }
        if matches!(arg, "-ln" | "-fn" | "-fa") {
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((_, ch)) = chars.next() {
            match ch {
                'v' | '?' => return,
                'm' => saw_m = true,
                'd' | 'D' => saw_detach = true,
                'r' | 'x' => saw_attach_only = true,
                'R' => saw_reattach_or_create = true,
                'X' => saw_send_cmd = true,
                'Q' => saw_query = true,
                'c' | 'e' | 'h' | 'p' | 'S' | 's' | 't' | 'T' => {
                    takes_next = chars.peek().is_none();
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }

    if i >= args.len() {
        return;
    }
    if saw_send_cmd {
        push_screen_x_payload(&args[i..], 0, payloads);
        return;
    }
    if saw_query {
        return;
    }
    if (saw_attach_only || (saw_detach && !saw_m)) && !saw_reattach_or_create {
        return;
    }
    payloads.push(quote_shell_argv(&args[i..]));
}

pub(super) fn extract_gpg_agent_payloads(args: &[String], payloads: &mut Vec<String>) {
    // GnuPG gpg-agent(1): `gpg-agent [options] --daemon [command [args]]`
    // Only executes `command [args]` when `--daemon` is specified and no
    // NonExec/server/supervised command flag is present.
    const GPG_AGENT_NON_EXEC_OPTS: &[&str] = &[
        "-h",
        "--help",
        "--version",
        "--warranty",
        "--dump-options",
        "--dump-option-table",
        "--gpgconf-list",
        "--gpgconf-test",
        "--use-standard-socket-p",
        "--server",
        "--supervised",
    ];
    const GPG_AGENT_VALUE_OPTS: &[&str] = &[
        "--display",
        "--ttyname",
        "--ttytype",
        "--lc-ctype",
        "--lc-messages",
        "--xauthority",
        "--homedir",
        "--options",
        "--inactivity-timeout",
        "--debug",
        "--debug-level",
        "--debug-wait",
        "--log-file",
        "--scdaemon-program",
        "--tpm2daemon-program",
        "--extra-socket",
        "--browser-socket",
        "--ssh-fingerprint-digest",
        "--listen-backlog",
        "--faked-system-time",
        "--default-cache-ttl",
        "--default-cache-ttl-ssh",
        "--max-cache-ttl",
        "--max-cache-ttl-ssh",
        "--sys-trustlist-name",
        "--s2k-count",
        "--s2k-calibration",
        "--min-passphrase-len",
        "--min-passphrase-nonalpha",
        "--check-passphrase-pattern",
        "--check-sym-passphrase-pattern",
        "--max-passphrase-days",
        "--pinentry-program",
        "--pinentry-touch-file",
        "--pinentry-invisible-char",
        "--pinentry-timeout",
    ];

    let mut i = 0usize;
    let mut saw_daemon = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if GPG_AGENT_NON_EXEC_OPTS.contains(&arg) {
            return;
        }
        if arg == "--daemon" {
            saw_daemon = true;
            i += 1;
            continue;
        }
        if GPG_AGENT_VALUE_OPTS.contains(&arg) {
            i += 2;
            continue;
        }
        if arg.starts_with("--") && arg.len() >= 4 && !arg.contains('=') {
            let non_exec_cnt = GPG_AGENT_NON_EXEC_OPTS
                .iter()
                .filter(|o| o.starts_with("--") && o.starts_with(arg))
                .count();
            let daemon_cnt = usize::from("--daemon".starts_with(arg));
            let value_cnt = GPG_AGENT_VALUE_OPTS
                .iter()
                .filter(|o| o.starts_with(arg))
                .count();
            if non_exec_cnt + daemon_cnt + value_cnt == 1 {
                if non_exec_cnt == 1 {
                    return;
                }
                if daemon_cnt == 1 {
                    saw_daemon = true;
                    i += 1;
                    continue;
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    if saw_daemon && i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

pub(super) fn extract_dbus_launch_payloads(args: &[String], payloads: &mut Vec<String>) {
    // dbus-launch(1): `dbus-launch [options] [--] [PROGRAM] [ARGS...]`
    const DBUS_LAUNCH_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--autolaunch", PosixWrapperLongOptKind::TakesValue),
        ("--config-file", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(args, DBUS_LAUNCH_LONG_OPTS, "", "h?", None, None, payloads);
}

pub(super) fn extract_systemd_cat_payloads(args: &[String], payloads: &mut Vec<String>) {
    // systemd-cat(1): `systemd-cat [OPTIONS...] [--] [COMMAND ...]`
    const SYSTEMD_CAT_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--identifier", PosixWrapperLongOptKind::TakesValue),
        ("--level-prefix", PosixWrapperLongOptKind::TakesValue),
        ("--namespace", PosixWrapperLongOptKind::TakesValue),
        ("--priority", PosixWrapperLongOptKind::TakesValue),
        ("--stderr-priority", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
    ];
    scan_posix_wrapper_payloads(args, SYSTEMD_CAT_LONG_OPTS, "tp", "h", None, None, payloads);
}

pub(super) fn extract_dtach_payloads(args: &[String], payloads: &mut Vec<String>) {
    // dtach(1): `dtach -A|-c|-n|-N <socket> [options] [--] <command> [args...]`
    // `-a <socket>` (attach) and `-p <socket>` (push) do NOT execute a command.
    let mut i = 0usize;
    let mut saw_exec_mode = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if matches!(arg, "-h" | "--help" | "-v" | "--version") {
            return;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((_, ch)) = chars.next() {
            match ch {
                'h' | 'v' => return,
                'a' | 'p' if !saw_exec_mode => return,
                'A' | 'c' | 'n' | 'N' => {
                    saw_exec_mode = true;
                    takes_next = chars.peek().is_none();
                    break;
                }
                'e' | 'r' => {
                    takes_next = chars.peek().is_none();
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }

    if saw_exec_mode && i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

pub(super) fn extract_rlwrap_payloads(args: &[String], payloads: &mut Vec<String>) {
    // rlwrap(1): `rlwrap [options] [--] command [args...]`
    // `-z`/`--filter` runs a filter command; `-a`/`-A`/`-m`/`-p` take optional
    // attached args only (terminate short-option cluster without consuming next).
    const RLWRAP_LONG_OPTS: &[(&str, PosixWrapperLongOptKind)] = &[
        ("--always-readline", PosixWrapperLongOptKind::Other),
        ("--ansi-colour-aware", PosixWrapperLongOptKind::Other),
        ("--break-chars", PosixWrapperLongOptKind::TakesValue),
        ("--command-name", PosixWrapperLongOptKind::TakesValue),
        ("--complete-filenames", PosixWrapperLongOptKind::Other),
        (
            "--extra-char-after-completion",
            PosixWrapperLongOptKind::TakesValue,
        ),
        ("--file", PosixWrapperLongOptKind::TakesValue),
        ("--filter", PosixWrapperLongOptKind::ExecValue),
        ("--forget-matching", PosixWrapperLongOptKind::TakesValue),
        ("--help", PosixWrapperLongOptKind::NonExec),
        ("--history-filename", PosixWrapperLongOptKind::TakesValue),
        ("--history-no-dupes", PosixWrapperLongOptKind::TakesValue),
        ("--histsize", PosixWrapperLongOptKind::TakesValue),
        ("--logfile", PosixWrapperLongOptKind::TakesValue),
        ("--multi-line", PosixWrapperLongOptKind::Other),
        ("--multi-line-ext", PosixWrapperLongOptKind::TakesValue),
        ("--no-warnings", PosixWrapperLongOptKind::Other),
        ("--one-shot", PosixWrapperLongOptKind::Other),
        ("--only-cook", PosixWrapperLongOptKind::TakesValue),
        ("--pass-through", PosixWrapperLongOptKind::Other),
        ("--polling", PosixWrapperLongOptKind::Other),
        ("--pre-given", PosixWrapperLongOptKind::TakesValue),
        ("--prompt-colour", PosixWrapperLongOptKind::Other),
        ("--quote-characters", PosixWrapperLongOptKind::TakesValue),
        ("--remember", PosixWrapperLongOptKind::Other),
        ("--set-term-name", PosixWrapperLongOptKind::TakesValue),
        ("--substitute-prompt", PosixWrapperLongOptKind::TakesValue),
        ("--version", PosixWrapperLongOptKind::NonExec),
        ("--wait-before-prompt", PosixWrapperLongOptKind::TakesValue),
    ];

    let start_len = payloads.len();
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
                match match_long_opt(opt, RLWRAP_LONG_OPTS) {
                    Some(PosixWrapperLongOptKind::NonExec) => {
                        payloads.truncate(start_len);
                        return;
                    }
                    Some(PosixWrapperLongOptKind::ExecValue) if !val.trim().is_empty() => {
                        payloads.push(val.to_string());
                    }
                    _ => {}
                }
                i += 1;
                continue;
            }
            match match_long_opt(arg, RLWRAP_LONG_OPTS) {
                Some(PosixWrapperLongOptKind::NonExec) => {
                    payloads.truncate(start_len);
                    return;
                }
                Some(PosixWrapperLongOptKind::ExecValue) => {
                    if let Some(val) = args.get(i + 1) {
                        if !val.trim().is_empty() {
                            payloads.push(val.clone());
                        }
                    }
                    i += 2;
                }
                Some(PosixWrapperLongOptKind::TakesValue) => i += 2,
                _ => i += 1,
            }
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            match ch {
                'h' | 'v' => {
                    payloads.truncate(start_len);
                    return;
                }
                'z' => {
                    let rest = &arg[1 + byte_idx + ch.len_utf8()..];
                    if !rest.is_empty() {
                        payloads.push(rest.to_string());
                    } else {
                        if let Some(val) = args.get(i + 1) {
                            if !val.trim().is_empty() {
                                payloads.push(val.clone());
                            }
                        }
                        takes_next = true;
                    }
                    break;
                }
                'a' | 'A' | 'm' | 'p' => break,
                _ if "bCDefgHlMOPqsStw".contains(ch) => {
                    takes_next = chars.peek().is_none();
                    break;
                }
                _ => {}
            }
        }
        i += if takes_next { 2 } else { 1 };
    }

    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}
