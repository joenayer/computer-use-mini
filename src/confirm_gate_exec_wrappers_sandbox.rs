//! Sandbox, multiplexer, task-queue & moreutils exec wrapper payload extractors (Guardrail #146):
//! `systemd-nspawn`, `machinectl`, `jexec`, `flatpak`, `zellij`, `byobu`,
//! `byobu-tmux`, `byobu-screen`, `pueue`, `ts`, `tsp`, `nq`, `mispipe`, `pee`, `expect`.

use super::exec_wrappers_infra::push_cmd_tail;
use super::exec_wrappers_vm::{find_subcommand_index, step_flag_token};

pub(super) fn extract_sandbox_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "systemd-nspawn" => extract_tail_after_opts(
            args,
            "--bind --bind-ro --bind-user --capability --chdir --console --directory --drop-capability --hostname --image --inaccessible --kill-signal --link-journal --load-credential --machine --network-bridge --network-interface --network-ipvlan --network-macvlan --network-namespace-path --network-veth-extra --network-zone --notify-ready --overlay --overlay-ro --personality --pivot-root --port --private-users --property --register --resolv-conf --root-hash --root-hash-sig --rlimit --selinux-apifs-context --selinux-context --set-credential --setenv --settings --slice --system-call-filter --template --timezone --tmpfs --user --uuid --verity-data --volatile",
            &['D', 'E', 'i', 'L', 'M', 'p', 'S', 'u', 'Z'],
            (false, false),
            0,
            payloads,
        ),
        "machinectl" => extract_machinectl_shell_payloads(args, payloads),
        "jexec" => extract_tail_after_opts(args, "", &['d', 'u', 'U'], (false, false), 1, payloads),
        "flatpak" => extract_flatpak_run_payloads(args, payloads),
        "zellij" => extract_zellij_run_payloads(args, payloads),
        "byobu" | "byobu-tmux" | "byobu-screen" => {
            extract_byobu_payloads(args, bin == "byobu-screen", payloads)
        }
        "pueue" => extract_pueue_add_payloads(args, payloads),
        "ts" | "tsp" => extract_ts_payloads(args, payloads),
        "nq" => extract_tail_after_opts(args, "", &['f'], (false, false), 0, payloads),
        "mispipe" | "pee" => extract_multi_shell_arg_payloads(args, payloads),
        "expect" => extract_expect_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo::extract_gtfo_payloads(bin, args, payloads),
    }
}

/// Shared extractor for `[opts] [--] [<skip> positionals] <cmd...>` wrappers.
fn extract_tail_after_opts(
    args: &[String],
    val_long: &str,
    val_short: &[char],
    ver: (bool, bool),
    skip_positionals: usize,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            let start = i.saturating_add(1).saturating_add(skip_positionals);
            if start < args.len() {
                push_cmd_tail(&args[start..], payloads);
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            let mut start = i.saturating_add(skip_positionals);
            if skip_positionals > 0 && args.get(start).map(String::as_str) == Some("--") {
                start = start.saturating_add(1);
            }
            if start < args.len() {
                push_cmd_tail(&args[start..], payloads);
            }
            return;
        }
        let Some(step) = step_flag_token(arg, val_long, val_short, ver) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `machinectl [opts] shell [opts] <machine> [--] <cmd...>`
fn extract_machinectl_shell_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--host --machine --max-addresses --property --setenv --uid";
    const VAL_SHORT: &[char] = &['E', 'H', 'M', 'p'];
    let Some(sub_idx) = find_subcommand_index(args, VAL_LONG, VAL_SHORT, (false, false)) else {
        return;
    };
    if args[sub_idx] != "shell" {
        return;
    }
    extract_tail_after_opts(
        &args[sub_idx + 1..],
        VAL_LONG,
        VAL_SHORT,
        (false, false),
        1,
        payloads,
    );
}

/// `flatpak [opts] run [run-opts] --command=<cmd> <app-id> [args...]`
fn extract_flatpak_run_payloads(args: &[String], payloads: &mut Vec<String>) {
    const RUN_VAL_LONG: &str = "--add-policy --allow --arch --bind-mount --branch --command --commit --cwd --device --disallow --env --env-fd --filesystem --forward-fd --instance-id-fd --no-talk-name --nodevice --nofilesystem --nosocket --own-name --parent-pid --persist --remove-policy --ro-bind-mount --runtime --runtime-commit --runtime-version --seccomp-fd --share --socket --system-no-talk-name --system-own-name --system-talk-name --talk-name --unshare --unset-env";
    let Some(sub_idx) = find_subcommand_index(args, "--installation", &[], (false, false)) else {
        return;
    };
    if args[sub_idx] != "run" {
        return;
    }
    let rest = &args[sub_idx + 1..];
    let mut cmd: Option<String> = None;
    let mut app_seen = false;
    let mut extra_args: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if app_seen {
            extra_args.push(arg.to_string());
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--" {
            if i + 2 < rest.len() {
                extra_args.extend_from_slice(&rest[i + 2..]);
            }
            break;
        }
        if let Some(v) = arg.strip_prefix("--command=") {
            if !v.is_empty() {
                cmd = Some(v.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--command" {
            if let Some(v) = rest.get(i.saturating_add(1)).filter(|s| !s.is_empty()) {
                cmd = Some(v.clone());
            }
            i = i.saturating_add(2);
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            app_seen = true;
            i = i.saturating_add(1);
            continue;
        }
        let Some(step) = step_flag_token(arg, RUN_VAL_LONG, &[], (false, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }
    if let Some(c) = cmd {
        if extra_args.is_empty() {
            payloads.push(c);
        } else {
            let mut full = Vec::with_capacity(1 + extra_args.len());
            full.push(c);
            full.extend(extra_args);
            push_cmd_tail(&full, payloads);
        }
    }
}

/// `zellij [global-opts] run|r [run-opts] [--] <cmd...>`
fn extract_zellij_run_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_VAL_LONG: &str = "--config --config-dir --data-dir --layout --max-panes --session";
    const GLOBAL_VAL_SHORT: &[char] = &['c', 'l', 's'];
    const RUN_VAL_LONG: &str = "--cwd --direction --height --name --pinned --width";
    const RUN_VAL_SHORT: &[char] = &['d', 'n', 'x', 'y'];

    let Some(sub_idx) =
        find_subcommand_index(args, GLOBAL_VAL_LONG, GLOBAL_VAL_SHORT, (false, true))
    else {
        return;
    };
    if !matches!(args[sub_idx].as_str(), "run" | "r") {
        return;
    }
    extract_tail_after_opts(
        &args[sub_idx + 1..],
        RUN_VAL_LONG,
        RUN_VAL_SHORT,
        (false, true),
        0,
        payloads,
    );
}

/// `byobu|byobu-tmux|byobu-screen [opts] (new-session|new|new-window|neww|split-window|splitw|run-shell|run|if-shell|if|respawn-pane|respawnp|respawn-window|respawnw [opts] [--] <cmd...> | -- <cmd...>)`
fn extract_byobu_payloads(args: &[String], is_screen: bool, payloads: &mut Vec<String>) {
    const GLOBAL_VAL_SHORT: &[char] = &['c', 'f', 'L', 'S', 'T'];
    const SUB_VAL_SHORT: &[char] = &['c', 'e', 'F', 'l', 'n', 'p', 's', 't', 'x', 'y'];
    let global_ver = if is_screen {
        (true, true)
    } else {
        (false, true)
    };

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_cmd_tail(&args[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            if matches!(
                arg,
                "new-session"
                    | "new"
                    | "new-window"
                    | "neww"
                    | "split-window"
                    | "splitw"
                    | "run-shell"
                    | "run"
                    | "if-shell"
                    | "if"
                    | "respawn-pane"
                    | "respawnp"
                    | "respawn-window"
                    | "respawnw"
            ) {
                extract_tail_after_opts(
                    &args[i + 1..],
                    "",
                    SUB_VAL_SHORT,
                    (false, false),
                    0,
                    payloads,
                );
            }
            return;
        }
        let Some(step) = step_flag_token(arg, "", GLOBAL_VAL_SHORT, global_ver) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `pueue [global-opts] add [add-opts] [--] <cmd...>`
fn extract_pueue_add_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_VAL_LONG: &str = "--config --profile";
    const GLOBAL_VAL_SHORT: &[char] = &['c', 'p'];
    const ADD_VAL_LONG: &str = "--after --delay --group --label --priority --working-directory";
    const ADD_VAL_SHORT: &[char] = &['a', 'd', 'g', 'l', 'o', 'w'];

    let Some(sub_idx) =
        find_subcommand_index(args, GLOBAL_VAL_LONG, GLOBAL_VAL_SHORT, (false, true))
    else {
        return;
    };
    if args[sub_idx] != "add" {
        return;
    }
    extract_tail_after_opts(
        &args[sub_idx + 1..],
        ADD_VAL_LONG,
        ADD_VAL_SHORT,
        (false, true),
        0,
        payloads,
    );
}

/// `ts|tsp [opts] [--] <cmd...>` (Task Spooler)
fn extract_ts_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['D', 'L', 'N', 'O', 'W'];
    const QUERY_SHORT: &[char] = &[
        'h', 'V', 'K', 'C', 'l', 't', 'c', 'p', 'o', 's', 'r', 'w', 'u', 'i', 'U', 'S',
    ];

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_cmd_tail(&args[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_cmd_tail(&args[i..], payloads);
            return;
        }
        if !arg.starts_with("--") {
            for ch in arg[1..].chars() {
                if QUERY_SHORT.contains(&ch) {
                    return;
                }
                if VAL_SHORT.contains(&ch) {
                    break;
                }
            }
        }
        let Some(step) = step_flag_token(arg, "", VAL_SHORT, (false, true)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `mispipe '<cmd1>' '<cmd2>'` and `pee [opts] [--] '<cmd1>' ['<cmd2>' ...]`
fn extract_multi_shell_arg_payloads(args: &[String], payloads: &mut Vec<String>) {
    let start_len = payloads.len();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            payloads.extend(args[i + 1..].iter().filter(|s| !s.is_empty()).cloned());
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            payloads.push(arg.to_string());
            i = i.saturating_add(1);
            continue;
        }
        let Some(step) = step_flag_token(arg, "", &[], (false, false)) else {
            payloads.truncate(start_len);
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `expect [opts] -c '<tcl_cmd>' ...`
fn extract_expect_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['b', 'c', 'f'];
    let push_tcl = |raw: &str, out: &mut Vec<String>| {
        if raw.is_empty() {
            return;
        }
        out.push(raw.to_string());
        for stmt in raw.split([';', '\n']) {
            let trimmed = stmt.trim();
            for kw in ["spawn ", "exec ", "system "] {
                if let Some(inner) = trimmed.strip_prefix(kw) {
                    let inner = inner.trim();
                    if !inner.is_empty() {
                        out.push(inner.to_string());
                    }
                }
            }
        }
    };

    let start_len = payloads.len();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            i = i.saturating_add(1);
            continue;
        }
        if !arg.starts_with("--") {
            let mut handled = false;
            for (idx, ch) in arg[1..].char_indices() {
                if matches!(ch, 'h' | 'v') {
                    payloads.truncate(start_len);
                    return;
                }
                if ch == 'c' {
                    let tail = &arg[1 + idx + ch.len_utf8()..];
                    let (val, step) = if tail.is_empty() {
                        (args.get(i.saturating_add(1)).map(String::as_str), 2)
                    } else {
                        (Some(tail.strip_prefix('=').unwrap_or(tail)), 1)
                    };
                    if let Some(v) = val {
                        push_tcl(v, payloads);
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
        let Some(step) = step_flag_token(arg, "", VAL_SHORT, (true, false)) else {
            payloads.truncate(start_len);
            return;
        };
        i = i.saturating_add(step);
    }
}
