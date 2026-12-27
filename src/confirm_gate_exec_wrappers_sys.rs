//! System, network-namespace, and terminal-multiplexer exec-wrapper payload
//! extractors (`ip netns/vrf exec`, `tmux`, `cgexec`, and future Guardrail
//! #111+ wrappers) kept modularly below the 800-LOC Confirm Gate ceiling.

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
