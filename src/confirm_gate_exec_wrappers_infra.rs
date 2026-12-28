//! Infra, orchestration & config-management exec wrapper payload extractors (Guardrail #144):
//! `ansible`, `salt`, `salt-ssh`, `nomad`, `consul`, `envconsul`, `consul-template`,
//! `aws`, `az`, `fab`.

#[path = "confirm_gate_exec_wrappers_infra_cloud.rs"]
mod infra_cloud;

use super::exec_wrappers_vm::{in_flag_list, push_argv_payload, step_flag_token};

pub(super) fn extract_infra_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "ansible" => extract_ansible_payloads(args, payloads),
        "salt" => extract_salt_payloads(args, false, payloads),
        "salt-ssh" => extract_salt_payloads(args, true, payloads),
        "nomad" => extract_nomad_payloads(args, payloads),
        "consul" => extract_consul_payloads(args, payloads),
        "envconsul" => extract_envconsul_payloads(args, payloads),
        "consul-template" => extract_consul_template_payloads(args, payloads),
        "aws" => infra_cloud::extract_aws_payloads(args, payloads),
        "az" => infra_cloud::extract_az_payloads(args, payloads),
        "fab" => extract_fab_payloads(args, payloads),
        _ => super::exec_wrappers_runners::extract_runner_payloads(bin, args, payloads),
    }
}

pub(super) fn push_cmd_tail(tail: &[String], payloads: &mut Vec<String>) {
    if tail.len() == 1 {
        payloads.push(tail[0].clone());
    } else if tail.len() > 1 {
        payloads.push(tail.join(" "));
        push_argv_payload(tail, payloads);
    }
}

fn strip_outer_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\'')) || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn extract_leading_quoted_or_rest(s: &str) -> &str {
    let t = s.trim_start();
    let Some(q) = t.bytes().next().filter(|b| matches!(b, b'\'' | b'"')) else {
        return t;
    };
    let rest = &t[1..];
    rest.find(q as char).map_or(rest, |end| &rest[..end])
}

fn go_val<'a>(rest: &'a [String], i: usize, eq_val: Option<&'a str>) -> (Option<&'a str>, usize) {
    match eq_val {
        Some(v) => (Some(v), 1),
        None => (rest.get(i.saturating_add(1)).map(String::as_str), 2),
    }
}

#[derive(Default)]
struct GoScan<'a> {
    val_flags: &'a str,
    inline_cmd_flag: Option<&'a str>,
    target_flag: Option<&'a str>,
    skip_one_pos: bool,
    emit_tail: Option<bool>,
    v_is_version: bool,
    parse_template_hook: bool,
}

/// Shared Go-flag scanner (`-flag`/`--flag`, `=val` or space-separated) for `nomad`,
/// `consul`, `envconsul`, and `consul-template`.
fn scan_go_tail_payloads(rest: &[String], cfg: &GoScan<'_>, payloads: &mut Vec<String>) {
    let emit = |slice: &[String], argv_only: bool, out: &mut Vec<String>| {
        if argv_only {
            push_argv_payload(slice, out);
        } else {
            push_cmd_tail(slice, out);
        }
    };
    let start_len = payloads.len();
    let (mut i, mut skipped) = (0usize, !cfg.skip_one_pos);
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            if let Some(argv_only) = cfg.emit_tail {
                let start = i.saturating_add(if skipped { 1 } else { 2 });
                if start < rest.len() {
                    emit(&rest[start..], argv_only, payloads);
                }
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            if let Some(argv_only) = cfg.emit_tail {
                if !skipped {
                    skipped = true;
                    i = i.saturating_add(1);
                    continue;
                }
                emit(&rest[i..], argv_only, payloads);
                return;
            }
            i = i.saturating_add(1);
            continue;
        }
        let stripped = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or(arg);
        let (name, eq_val) = stripped
            .split_once('=')
            .map_or((stripped, None), |(k, v)| (k, Some(v)));
        if matches!(name, "h" | "help" | "version") || (cfg.v_is_version && name == "v") {
            payloads.truncate(start_len);
            return;
        }
        if cfg.target_flag == Some(name) {
            skipped = true;
            i = i.saturating_add(if eq_val.is_none() { 2 } else { 1 });
            continue;
        }
        if cfg.inline_cmd_flag == Some(name) {
            let (val, step) = go_val(rest, i, eq_val);
            if let Some(v) = val.filter(|s| !s.is_empty()) {
                payloads.push(v.to_string());
            }
            i = i.saturating_add(step);
            continue;
        }
        if cfg.parse_template_hook && name == "template" {
            let (val, step) = go_val(rest, i, eq_val);
            if let Some(cmd) = val
                .and_then(|s| s.splitn(3, ':').nth(2))
                .map(strip_outer_quotes)
                .filter(|s| !s.is_empty())
            {
                payloads.push(cmd.to_string());
            }
            i = i.saturating_add(step);
            continue;
        }
        i = i.saturating_add(if eq_val.is_none() && in_flag_list(name, cfg.val_flags) {
            2
        } else {
            1
        });
    }
}

/// `ansible <pattern> [opts] [-m command|shell|raw|script|...] -a '<cmd>'`
fn extract_ansible_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &[
        'a', 'B', 'c', 'e', 'f', 'i', 'l', 'm', 'M', 'P', 'T', 't', 'u',
    ];
    const VAL_LONG: &str = "--args --background --become-method --become-password-file --become-user --connection --connection-password-file --extra-vars --forks --inventory --limit --module-name --module-path --playbook-dir --poll --private-key --scp-extra-args --sftp-extra-args --ssh-common-args --ssh-extra-args --task-timeout --timeout --tree --user --vault-id --vault-password-file";

    let (mut module, mut mod_args, mut i) = ("command".to_string(), None::<String>, 0usize);
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--list-hosts" {
            return;
        }
        if let Some((k, v)) = arg
            .split_once('=')
            .filter(|(k, _)| matches!(*k, "--module-name" | "--args"))
        {
            if k == "--module-name" {
                module = v.to_string();
            } else {
                mod_args = Some(v.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if matches!(arg, "--module-name" | "--args") {
            if let Some(v) = args.get(i.saturating_add(1)) {
                if arg == "--module-name" {
                    module = v.clone();
                } else {
                    mod_args = Some(v.clone());
                }
            }
            i = i.saturating_add(2);
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            i = i.saturating_add(1);
            continue;
        }
        if !arg.starts_with("--") {
            let mut handled = false;
            for (idx, ch) in arg[1..].char_indices() {
                if ch == 'h' {
                    return;
                }
                if matches!(ch, 'm' | 'a') {
                    let tail = &arg[1 + idx + ch.len_utf8()..];
                    let (val, step) = if tail.is_empty() {
                        (args.get(i + 1).cloned(), 2)
                    } else {
                        (Some(tail.to_string()), 1)
                    };
                    if let Some(v) = val {
                        if ch == 'm' {
                            module = v;
                        } else {
                            mod_args = Some(v);
                        }
                    }
                    i = i.saturating_add(step);
                    handled = true;
                    break;
                }
                if VAL_SHORT.contains(&ch) {
                    break;
                }
            }
            if handled {
                continue;
            }
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }

    if !in_flag_list(
        &module,
        "command shell raw script expect win_command win_shell ansible.builtin.command ansible.builtin.shell ansible.builtin.raw ansible.builtin.script ansible.builtin.expect ansible.windows.win_command ansible.windows.win_shell",
    ) {
        return;
    }
    if let Some(raw_args) = mod_args.filter(|s| !s.is_empty()) {
        payloads.push(raw_args.clone());
        let mut stripped = raw_args.as_str().trim_start();
        while let Some((tok, rest)) = stripped.split_once(char::is_whitespace) {
            if tok.split_once('=').is_some_and(|(k, _)| {
                in_flag_list(k, "chdir creates removes executable stdin warn")
            }) {
                stripped = rest.trim_start();
                continue;
            }
            break;
        }
        let stripped = stripped
            .strip_prefix("cmd=")
            .or_else(|| stripped.strip_prefix("free_form="))
            .map(extract_leading_quoted_or_rest)
            .unwrap_or(stripped);
        if stripped != raw_args.as_str() && !stripped.is_empty() {
            payloads.push(stripped.to_string());
        }
    }
}

/// `salt|salt-ssh [opts] <target> <func> [args...]` (and `salt-ssh -r/--raw <target> <cmd>`)
fn extract_salt_payloads(args: &[String], is_ssh: bool, payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['a', 'b', 'c', 'l', 't', 'u', 'W'];
    const VAL_LONG: &str = "--auth --batch --batch-size --batch-wait --config --config-dir --eauth --jid --log-file --log-level --max-jobs --metadata --out --output --output-file --passwd --priv --return --roster --roster-file --ssh-user --state-output --timeout --user";

    let (mut positionals, mut raw_mode, mut i) = (Vec::<&String>::new(), false, 0usize);
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            positionals.extend(args[i + 1..].iter());
            break;
        }
        if matches!(arg, "--versions-report" | "-d" | "--doc") {
            return;
        }
        if is_ssh && arg == "--raw" {
            raw_mode = true;
            i = i.saturating_add(1);
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            positionals.push(&args[i]);
            i = i.saturating_add(1);
            continue;
        }
        if is_ssh && !arg.starts_with("--") {
            for ch in arg[1..].chars() {
                if ch == 'r' {
                    raw_mode = true;
                }
                if VAL_SHORT.contains(&ch) {
                    break;
                }
            }
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, true)) else {
            return;
        };
        i = i.saturating_add(step);
    }

    if is_ssh && raw_mode {
        if positionals.len() > 1 {
            let tail: Vec<String> = positionals[1..].iter().map(|s| (*s).clone()).collect();
            push_cmd_tail(&tail, payloads);
        }
        return;
    }
    let pos_idx = match positionals.get(1).map(|s| s.as_str()) {
        Some(
            "cmd.run" | "cmd.shell" | "cmd.run_all" | "cmd.run_stdout" | "cmd.run_stderr"
            | "cmd.retcode" | "cmd.run_bg" | "cmd.powershell" | "cmd.powershell_all",
        ) => 0usize,
        Some("cmd.run_chroot" | "cmd.exec_code" | "cmd.exec_code_all") => 1usize,
        _ => return,
    };
    let mut non_kwargs = Vec::new();
    for arg in &positionals[2..] {
        if let Some((k, v)) = arg.split_once('=').filter(|(k, _)| {
            !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            if matches!(k, "cmd" | "code") {
                let val = strip_outer_quotes(v);
                if !val.is_empty() {
                    payloads.push(val.to_string());
                }
            }
            continue;
        }
        non_kwargs.push(arg.as_str());
    }
    if let Some(cmd) = non_kwargs.get(pos_idx).filter(|s| !s.is_empty()) {
        payloads.push((*cmd).to_string());
    }
}

/// `nomad alloc exec [opts] <alloc> [--] <cmd...>` | `nomad exec [opts] [-job <id>|<target>] [--] <cmd...>`
fn extract_nomad_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_FLAGS: &str = "address ca-cert ca-path client-cert client-key e escape namespace region task tls-server-name token";
    let (rest, target_flag) = match (
        args.first().map(String::as_str),
        args.get(1).map(String::as_str),
    ) {
        (Some("exec"), _) => (&args[1..], Some("job")),
        (Some("alloc"), Some("exec")) => (&args[2..], None),
        _ => return,
    };
    let cfg = GoScan {
        val_flags: VAL_FLAGS,
        inline_cmd_flag: Some("command"),
        target_flag,
        skip_one_pos: true,
        emit_tail: Some(false),
        ..GoScan::default()
    };
    scan_go_tail_payloads(rest, &cfg, payloads);
}

/// `consul exec [opts] [--] <cmd...>` | `consul lock [opts] <prefix> [--] <cmd...>`
fn extract_consul_payloads(args: &[String], payloads: &mut Vec<String>) {
    const EXEC_VAL: &str = "ca-file ca-path client-cert client-key datacenter http-addr node node-meta prefix service tag tls-server-name token token-file wait wait-repl";
    const LOCK_VAL: &str = "ca-file ca-path child-update-timeout client-cert client-key datacenter http-addr lock-delay monitor-retry n name timeout tls-server-name token token-file try";
    let (val_flags, skip_one_pos) = match args.first().map(String::as_str) {
        Some("exec") => (EXEC_VAL, false),
        Some("lock") => (LOCK_VAL, true),
        _ => return,
    };
    let cfg = GoScan {
        val_flags,
        skip_one_pos,
        emit_tail: Some(false),
        ..GoScan::default()
    };
    scan_go_tail_payloads(&args[1..], &cfg, payloads);
}

/// `envconsul [opts] [--] <cmd...>`
fn extract_envconsul_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_FLAGS: &str = "config consul-addr consul-auth consul-retry-attempts consul-retry-backoff consul-retry-max-backoff consul-ssl-ca-cert consul-ssl-ca-path consul-ssl-cert consul-ssl-key consul-ssl-server-name consul-token consul-token-file exec-kill-signal exec-kill-timeout exec-reload-signal exec-splay kill-signal log-level max-stale prefix reload-signal secret splay vault-addr vault-agent-token-file vault-namespace vault-retry-attempts vault-retry-backoff vault-retry-max-backoff vault-ssl-ca-cert vault-ssl-ca-path vault-ssl-cert vault-ssl-key vault-ssl-server-name vault-token wait";
    let cfg = GoScan {
        val_flags: VAL_FLAGS,
        emit_tail: Some(true),
        v_is_version: true,
        ..GoScan::default()
    };
    scan_go_tail_payloads(args, &cfg, payloads);
}

/// `consul-template [opts] -exec '<cmd>'` | `consul-template -template src:dst:cmd`
fn extract_consul_template_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_FLAGS: &str = "config consul-addr consul-auth consul-token consul-token-file exec-kill-signal exec-kill-timeout exec-reload-signal exec-splay log-level pid-file vault-addr vault-namespace vault-token wait";
    let cfg = GoScan {
        val_flags: VAL_FLAGS,
        inline_cmd_flag: Some("exec"),
        v_is_version: true,
        parse_template_hook: true,
        ..GoScan::default()
    };
    scan_go_tail_payloads(args, &cfg, payloads);
}

/// `fab [opts] -- <cmd...>` (Fabric ad-hoc remote shell command)
fn extract_fab_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['c', 'e', 'f', 'H', 'i', 'r', 'S', 's', 'T', 't', 'u'];
    const VAL_LONG: &str = "--command-timeout --config --connect-timeout --hosts --identity --runtime-ssh-path --search-root --user";
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_cmd_tail(&args[i + 1..], payloads);
            return;
        }
        if matches!(arg, "-l" | "--list") {
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            i = i.saturating_add(1);
            continue;
        }
        if !arg.starts_with("--") {
            for ch in arg[1..].chars() {
                if ch == 'l' {
                    return;
                }
                if VAL_SHORT.contains(&ch) {
                    break;
                }
            }
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, true)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}
