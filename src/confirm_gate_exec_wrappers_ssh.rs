//! Remote SSH, bastion & parallel-SSH exec wrapper payload extractors (Guardrail #143):
//! `ssh`, `autossh`, `tailscale` (`ssh`), `gh` (`codespace`/`cs ssh`),
//! `tsh` (`ssh`), `pdsh`, `pssh`, `parallel-ssh`, `mosh`, `mosh-server`.

use super::exec_wrappers_vm::{
    find_subcommand_index, in_flag_list, push_argv_payload, step_flag_token,
};

const OPENSSH_VAL_SHORT: &[char] = &[
    'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'P', 'p', 'Q', 'R',
    'S', 'W', 'w',
];
const OPENSSH_NON_EXEC_SHORT: &[char] = &['V', 'G', 'Q', 'O', 'W', 'h'];

struct SshSpec<'a> {
    val_short: &'a [char],
    val_long: &'a str,
    non_exec_short: &'a [char],
    opt_short: Option<char>,
    skip_host: bool,
    flags_after_host: bool,
    no_remote_flag: bool,
}

const OPENSSH_SPEC: SshSpec<'static> = SshSpec {
    val_short: OPENSSH_VAL_SHORT,
    val_long: "",
    non_exec_short: OPENSSH_NON_EXEC_SHORT,
    opt_short: Some('o'),
    skip_host: true,
    flags_after_host: false,
    no_remote_flag: true,
};

pub(super) fn extract_ssh_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "ssh" => extract_openssh_style(args, &OPENSSH_SPEC, payloads),
        "autossh" => extract_autossh_payloads(args, payloads),
        "tailscale" => extract_tailscale_payloads(args, payloads),
        "gh" => extract_gh_payloads(args, payloads),
        "tsh" => extract_tsh_payloads(args, payloads),
        "pdsh" => extract_pdsh_payloads(args, payloads),
        "pssh" | "parallel-ssh" => extract_pssh_payloads(args, payloads),
        "mosh" => extract_mosh_payloads(args, payloads),
        "mosh-server" => extract_mosh_server_payloads(args, payloads),
        _ => super::exec_wrappers_infra::extract_infra_payloads(bin, args, payloads),
    }
}

fn push_remote_cmd(tail: &[String], payloads: &mut Vec<String>) {
    if tail.is_empty() {
        return;
    }
    if tail.len() == 1 {
        payloads.push(tail[0].clone());
        return;
    }
    payloads.push(tail.join(" "));
    push_argv_payload(tail, payloads);
}

fn strip_outer_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2 {
        let b = t.as_bytes();
        if (b[0] == b'"' && b[t.len() - 1] == b'"') || (b[0] == b'\'' && b[t.len() - 1] == b'\'') {
            return &t[1..t.len() - 1];
        }
    }
    t
}

/// Inspect OpenSSH `-o` / `--option` / `pssh -O` values for command-executing directives
/// (`ProxyCommand`, `LocalCommand`, `RemoteCommand`, `Match ... exec <cmd>`).
fn extract_ssh_option_cmd(opt: &str, payloads: &mut Vec<String>) {
    let trimmed = opt.trim();
    let Some(pos) = trimmed.find(|c: char| c == '=' || c.is_ascii_whitespace()) else {
        return;
    };
    let key = &trimmed[..pos];
    let val = trimmed[pos..].trim_start();
    let val = val.strip_prefix('=').map_or(val, str::trim_start);
    if key.eq_ignore_ascii_case("match") {
        let lower = val.to_ascii_lowercase();
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find("exec") {
            let idx = from.saturating_add(rel);
            let before_ok = idx == 0 || matches!(val.as_bytes()[idx - 1], b' ' | b'\t' | b',');
            let after = idx.saturating_add(4);
            let after_ok =
                after < val.len() && matches!(val.as_bytes()[after], b' ' | b'\t' | b'=');
            if before_ok && after_ok {
                let cmd = val[after..].trim_start();
                let cmd = strip_outer_quotes(cmd.strip_prefix('=').map_or(cmd, str::trim_start));
                if !cmd.is_empty() {
                    payloads.push(cmd.to_string());
                }
                return;
            }
            from = after;
        }
        return;
    }
    if key.eq_ignore_ascii_case("proxycommand")
        || key.eq_ignore_ascii_case("localcommand")
        || key.eq_ignore_ascii_case("remotecommand")
    {
        let unquoted = strip_outer_quotes(val);
        if !unquoted.is_empty() && !unquoted.eq_ignore_ascii_case("none") {
            payloads.push(unquoted.to_string());
        }
    }
}

fn step_long_option(
    arg: &str,
    args: &[String],
    i: usize,
    spec: &SshSpec<'_>,
    payloads: &mut Vec<String>,
) -> usize {
    if spec.opt_short.is_some() {
        if let Some(opt_val) = arg.strip_prefix("--option=") {
            extract_ssh_option_cmd(opt_val, payloads);
            return 1;
        }
        if arg == "--option" {
            if let Some(opt_val) = args.get(i.saturating_add(1)) {
                extract_ssh_option_cmd(opt_val, payloads);
            }
            return 2;
        }
    }
    if !arg.contains('=') && in_flag_list(arg, spec.val_long) {
        2
    } else {
        1
    }
}

fn extract_openssh_style(args: &[String], spec: &SshSpec<'_>, payloads: &mut Vec<String>) {
    let start_len = payloads.len();
    let (mut i, mut seen_host, mut saw_no_remote) = (0usize, false, false);
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            let start = i.saturating_add(if spec.skip_host && !seen_host { 2 } else { 1 });
            if !saw_no_remote && start < args.len() {
                push_remote_cmd(&args[start..], payloads);
            }
            return;
        }
        if seen_host && !spec.flags_after_host {
            if !saw_no_remote {
                push_remote_cmd(&args[i..], payloads);
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            if spec.skip_host && !seen_host {
                seen_host = true;
                i = i.saturating_add(1);
                continue;
            }
            if !saw_no_remote {
                push_remote_cmd(&args[i..], payloads);
            }
            return;
        }
        if arg.starts_with("--") {
            if spec.no_remote_flag && arg == "--no-remote-exec" {
                saw_no_remote = true;
                i = i.saturating_add(1);
                continue;
            }
            if matches!(arg, "--help" | "--version") {
                payloads.truncate(start_len);
                return;
            }
            i = i.saturating_add(step_long_option(arg, args, i, spec, payloads));
            continue;
        }
        let mut takes_next = false;
        if let Some(rest) = arg.strip_prefix('-') {
            for (idx, ch) in rest.char_indices() {
                if spec.no_remote_flag && ch == 'N' {
                    saw_no_remote = true;
                    continue;
                }
                if spec.non_exec_short.contains(&ch) {
                    payloads.truncate(start_len);
                    return;
                }
                if spec.opt_short == Some(ch) {
                    let attached = &rest[idx.saturating_add(ch.len_utf8())..];
                    if attached.is_empty() {
                        if let Some(opt_val) = args.get(i.saturating_add(1)) {
                            extract_ssh_option_cmd(opt_val, payloads);
                        }
                        takes_next = true;
                    } else {
                        extract_ssh_option_cmd(attached, payloads);
                    }
                    break;
                }
                if spec.val_short.contains(&ch) {
                    takes_next = idx.saturating_add(ch.len_utf8()) >= rest.len();
                    break;
                }
            }
        }
        i = i.saturating_add(if takes_next { 2 } else { 1 });
    }
}

/// `autossh [-V] [-M port[:echo_port]] [-f] [SSH_OPTIONS] destination [command ...]`
fn extract_autossh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const AUTOSSH_VAL_SHORT: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'M', 'm', 'O', 'o', 'P', 'p',
        'Q', 'R', 'S', 'W', 'w',
    ];
    let spec = SshSpec {
        val_short: AUTOSSH_VAL_SHORT,
        ..OPENSSH_SPEC
    };
    extract_openssh_style(args, &spec, payloads);
}

/// `tailscale [--socket <path>] ssh [SSH_OPTIONS] [user@]<host> [command ...]`
fn extract_tailscale_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--socket";
    let Some(sub_idx) = find_subcommand_index(args, GLOBAL_LONG, &[], (false, false)) else {
        return;
    };
    if args[sub_idx] == "ssh" {
        extract_openssh_style(&args[sub_idx + 1..], &OPENSSH_SPEC, payloads);
    }
}

/// `gh codespace|cs ssh [<flags>...] [-- <ssh-flags>...] [<command>]`
fn extract_gh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const PERSISTENT_LONG: &str = "--codespace --repo --repo-owner";
    const PERSISTENT_SHORT: &[char] = &['c', 'R'];
    const SSH_LONG: &str = "--codespace --debug-file --profile --repo --repo-owner --server-port";

    let Some(cs_idx) =
        find_subcommand_index(args, PERSISTENT_LONG, PERSISTENT_SHORT, (false, false))
    else {
        return;
    };
    if !matches!(args[cs_idx].as_str(), "codespace" | "cs") {
        return;
    }
    let after_cs = &args[cs_idx + 1..];
    let Some(ssh_idx) =
        find_subcommand_index(after_cs, PERSISTENT_LONG, PERSISTENT_SHORT, (false, false))
    else {
        return;
    };
    if after_cs[ssh_idx] != "ssh" {
        return;
    }
    let rest = &after_cs[ssh_idx + 1..];
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            let spec = SshSpec {
                skip_host: false,
                ..OPENSSH_SPEC
            };
            extract_openssh_style(&rest[i + 1..], &spec, payloads);
            return;
        }
        if matches!(arg, "--config" | "--config=true") {
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_remote_cmd(&rest[i..], payloads);
            return;
        }
        let Some(step) = step_flag_token(arg, SSH_LONG, PERSISTENT_SHORT, (false, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `tsh [GLOBAL] ssh [FLAGS] [user@]<host> [<command>...]`
fn extract_tsh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--add-keys-to-agent --auth --bind-addr --browser --cert-format --cluster --headless-authentication-id --identity --jumphost --kube-cluster --login --mfa-mode --mlock --option --piv-slot --port --proxy --relay --ttl --user";
    const GLOBAL_SHORT: &[char] = &['c', 'i', 'J', 'k', 'l', 'o', 'p'];
    const SSH_LONG: &str = "--add-keys-to-agent --auth --bind-addr --browser --cert-format --cluster --dynamic --headless-authentication-id --identity --invited --jumphost --kube-cluster --local --login --mfa-mode --mlock --option --participant-req --piv-slot --port --proxy --reason --relay --remote --request-id --request-reason --ttl --user";
    const SSH_SHORT: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'k', 'L', 'l', 'm', 'O', 'o', 'P', 'p',
        'Q', 'R', 'S', 'W', 'w',
    ];
    let Some(sub_idx) = find_subcommand_index(args, GLOBAL_LONG, GLOBAL_SHORT, (false, false))
    else {
        return;
    };
    if args[sub_idx] == "ssh" {
        let spec = SshSpec {
            val_short: SSH_SHORT,
            val_long: SSH_LONG,
            flags_after_host: true,
            ..OPENSSH_SPEC
        };
        extract_openssh_style(&args[sub_idx + 1..], &spec, payloads);
    }
}

/// `pdsh [-options] command ...`
fn extract_pdsh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &[
        'l', 't', 'u', 'f', 'w', 'x', 'R', 'M', 'g', 'X', 'F', 'P', 'j',
    ];
    const NON_EXEC_SHORT: &[char] = &['h', 'V', 'q', 'L'];
    let spec = SshSpec {
        val_short: VAL_SHORT,
        val_long: "",
        non_exec_short: NON_EXEC_SHORT,
        opt_short: None,
        skip_host: false,
        flags_after_host: false,
        no_remote_flag: false,
    };
    extract_openssh_style(args, &spec, payloads);
}

/// `pssh|parallel-ssh [OPTIONS] command ...` (`-h` is `--hosts <file>`, NOT help!)
fn extract_pssh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--errdir --extra-arg --extra-args --host --host-glob --hosts --option --options --outdir --par --timeout --user";
    const VAL_SHORT: &[char] = &['h', 'H', 'g', 'l', 'p', 'o', 'e', 't', 'O', 'x', 'X'];
    let spec = SshSpec {
        val_short: VAL_SHORT,
        val_long: VAL_LONG,
        non_exec_short: &[],
        opt_short: Some('O'),
        skip_host: false,
        flags_after_host: false,
        no_remote_flag: false,
    };
    extract_openssh_style(args, &spec, payloads);
}

/// `mosh [options] [--] [user@]host [command...]`
fn extract_mosh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str =
        "--bind-server --client --experimental-remote-ip --family --port --predict --server --ssh";
    const VAL_SHORT: &[char] = &['p'];
    let start_len = payloads.len();
    let (mut i, mut seen_host) = (0usize, false);
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            let start = i.saturating_add(if seen_host { 1 } else { 2 });
            if start < args.len() {
                push_argv_payload(&args[start..], payloads);
            }
            return;
        }
        if seen_host {
            push_argv_payload(&args[i..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            seen_host = true;
            i = i.saturating_add(1);
            continue;
        }
        if let Some(cmd) = arg
            .strip_prefix("--ssh=")
            .or_else(|| arg.strip_prefix("--client="))
            .or_else(|| arg.strip_prefix("--server="))
        {
            if !cmd.is_empty() {
                payloads.push(cmd.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if matches!(arg, "--ssh" | "--client" | "--server") {
            if let Some(cmd) = args.get(i.saturating_add(1)).filter(|s| !s.is_empty()) {
                payloads.push(cmd.clone());
            }
            i = i.saturating_add(2);
            continue;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, false)) else {
            payloads.truncate(start_len);
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `mosh-server [new] [-s] [-v] [-i IP] [-p PORT] [-c COLORS] [-l NAME=VAL] [-- command...]`
fn extract_mosh_server_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['i', 'p', 'c', 'l'];
    let rest = if args.first().map(String::as_str) == Some("new") {
        &args[1..]
    } else {
        args
    };
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            push_argv_payload(&rest[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_argv_payload(&rest[i..], payloads);
            return;
        }
        let Some(step) = step_flag_token(arg, "", VAL_SHORT, (false, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}
