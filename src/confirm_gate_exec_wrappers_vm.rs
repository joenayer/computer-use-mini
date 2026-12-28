//! VM, WSL & dev-environment exec wrapper payload extractors (Guardrail #140):
//! `wsl`, `wsl.exe`, `multipass`, `limactl`, `lima`, `colima`,
//! `orb`, `orbctl`, `vagrant`, `devcontainer`, `finch`.

use super::wrappers::quote_shell_argv;

pub(super) fn extract_vm_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "wsl" | "wsl.exe" => extract_wsl_payloads(args, payloads),
        "multipass" => extract_multipass_payloads(args, payloads),
        "limactl" => extract_limactl_payloads(args, payloads),
        "lima" => extract_lima_payloads(args, payloads),
        "colima" => extract_colima_payloads(args, payloads),
        "orb" => extract_orb_payloads(args, payloads, false),
        "orbctl" => extract_orb_payloads(args, payloads, true),
        "vagrant" => extract_vagrant_payloads(args, payloads),
        "devcontainer" => extract_devcontainer_payloads(args, payloads),
        "finch" => super::exec_wrappers_container::extract_oci_payloads(args, payloads),
        _ => super::exec_wrappers_pkg::extract_pkg_payloads(bin, args, payloads),
    }
}

pub(super) fn in_flag_list(arg: &str, flags: &str) -> bool {
    flags.split(' ').any(|f| !f.is_empty() && f == arg)
}

pub(super) fn push_argv_payload(slice: &[String], payloads: &mut Vec<String>) {
    if !slice.is_empty() {
        payloads.push(quote_shell_argv(slice));
    }
}

pub(super) fn step_flag_token(
    arg: &str,
    val_long: &str,
    val_short: &[char],
    (lower_v, upper_v): (bool, bool),
) -> Option<usize> {
    if matches!(arg, "-h" | "--help" | "--version")
        || (lower_v && arg == "-v")
        || (upper_v && arg == "-V")
    {
        return None;
    }
    if arg.starts_with("--") {
        let next = !arg.contains('=') && in_flag_list(arg, val_long);
        return Some(if next { 2 } else { 1 });
    }
    let Some(rest) = arg.strip_prefix('-') else {
        return Some(1);
    };
    let mut chars = rest.chars().peekable();
    let mut takes_next = false;
    while let Some(ch) = chars.next() {
        if ch == 'h' || (lower_v && ch == 'v') || (upper_v && ch == 'V') {
            return None;
        }
        if val_short.contains(&ch) {
            takes_next = chars.peek().is_none();
            break;
        }
    }
    Some(if takes_next { 2 } else { 1 })
}

pub(super) fn find_subcommand_index(
    args: &[String],
    val_long: &str,
    val_short: &[char],
    ver: (bool, bool),
) -> Option<usize> {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return None;
        }
        if !arg.starts_with('-') || arg == "-" {
            return Some(i);
        }
        i += step_flag_token(arg, val_long, val_short, ver)?;
    }
    None
}

fn extract_after_one_target(
    args: &[String],
    val_long: &str,
    val_short: &[char],
    ver: (bool, bool),
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    let mut seen_target = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            let start = if seen_target { i + 1 } else { i + 2 };
            if start < args.len() {
                push_argv_payload(&args[start..], payloads);
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            if !seen_target {
                seen_target = true;
                i += 1;
                continue;
            }
            push_argv_payload(&args[i..], payloads);
            return;
        }
        let Some(step) = step_flag_token(arg, val_long, val_short, ver) else {
            return;
        };
        i += step;
    }
}

fn extract_direct_payloads(
    args: &[String],
    val_long: &str,
    val_short: &[char],
    ver: (bool, bool),
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_argv_payload(&args[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_argv_payload(&args[i..], payloads);
            return;
        }
        let Some(step) = step_flag_token(arg, val_long, val_short, ver) else {
            return;
        };
        i += step;
    }
}

fn extract_wsl_payloads(args: &[String], payloads: &mut Vec<String>) {
    const MGMT_FLAGS: &str = "--status --shutdown --list -l --online -o --install --unregister --export --import --import-in-place --mount --unmount --terminate -t --set-default -s --set-version --set-default-version --update --manage --debug-shell --event-viewer --uninstall";
    const VAL_LONG: &str = "--distribution --distribution-id --user --cd --shell-type";
    const VAL_SHORT: &[char] = &['d', 'u'];

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let base = arg.split('=').next().unwrap_or(arg);
        if in_flag_list(base, MGMT_FLAGS) {
            return;
        }
        if matches!(arg, "--" | "-e" | "--exec") {
            push_argv_payload(&args[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_argv_payload(&args[i..], payloads);
            return;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (true, false)) else {
            return;
        };
        i += step;
    }
}

fn extract_multipass_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (false, false)) else {
        return;
    };
    if args[sub_idx] != "exec" {
        return;
    }
    extract_after_one_target(
        &args[sub_idx + 1..],
        "--working-directory",
        &['d'],
        (false, false),
        payloads,
    );
}

const LIMA_VAL_LONG: &str = "--workdir --shell --allow-env --block-env --log-level --log-format";

fn extract_limactl_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "--log-level --log-format", &[], (true, false))
    else {
        return;
    };
    if args[sub_idx] != "shell" {
        return;
    }
    extract_after_one_target(
        &args[sub_idx + 1..],
        LIMA_VAL_LONG,
        &[],
        (true, false),
        payloads,
    );
}

fn extract_lima_payloads(args: &[String], payloads: &mut Vec<String>) {
    extract_direct_payloads(args, LIMA_VAL_LONG, &[], (true, false), payloads);
}

fn is_colima_profile_flag(arg: &str) -> bool {
    if arg == "--profile" || arg.starts_with("--profile=") {
        return true;
    }
    arg.strip_prefix('-')
        .filter(|r| !r.starts_with('-'))
        .is_some_and(|r| r.contains('p'))
}

fn extract_colima_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--profile";
    const VAL_SHORT: &[char] = &['p'];

    let mut i = 0usize;
    let mut has_profile = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if is_colima_profile_flag(arg) {
            has_profile = true;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, false)) else {
            return;
        };
        i += step;
    }
    let Some(sub) = args.get(i).map(String::as_str) else {
        return;
    };
    if !matches!(sub, "ssh" | "exec" | "x") {
        return;
    }
    let rest = &args[i + 1..];
    let mut j = 0usize;
    let mut first_pos: Option<usize> = None;
    while j < rest.len() {
        let arg = rest[j].as_str();
        if arg == "--" {
            push_argv_payload(&rest[j + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            if first_pos.is_none() {
                first_pos = Some(j);
            }
            j += 1;
            continue;
        }
        if first_pos.is_none() {
            if is_colima_profile_flag(arg) {
                has_profile = true;
            }
            let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, false)) else {
                return;
            };
            j += step;
        } else {
            j += 1;
        }
    }
    if let Some(pos) = first_pos {
        push_argv_payload(&rest[pos..], payloads);
        if !has_profile && rest[pos..].len() >= 2 {
            push_argv_payload(&rest[pos + 1..], payloads);
        }
    }
}

fn extract_orb_payloads(args: &[String], payloads: &mut Vec<String>, require_run: bool) {
    const VAL_LONG: &str = "--machine --user --workdir";
    const VAL_SHORT: &[char] = &['m', 'u', 'w'];
    const MGMT_SUBS: &str = "completion config create debug default delete docker help info k8s list logs migrate pull push restart shell start status stop top version";

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if !require_run {
                push_argv_payload(&args[i + 1..], payloads);
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            if arg == "run" {
                extract_direct_payloads(
                    &args[i + 1..],
                    VAL_LONG,
                    VAL_SHORT,
                    (false, false),
                    payloads,
                );
                return;
            }
            if require_run || in_flag_list(arg, MGMT_SUBS) {
                return;
            }
            push_argv_payload(&args[i..], payloads);
            return;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, false)) else {
            return;
        };
        i += step;
    }
}

fn extract_vagrant_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SSH_VAL_SHORT: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'p', 'Q', 'R',
        'S', 'W', 'w',
    ];
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (true, false)) else {
        return;
    };
    if args[sub_idx] != "ssh" {
        return;
    }
    let rest = &args[sub_idx + 1..];
    let mut i = 0usize;
    'vagrant: while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            let extra = &rest[i + 1..];
            let mut k = 0usize;
            while k < extra.len() {
                let tok = extra[k].as_str();
                if tok == "--" {
                    let tail = &extra[k + 1..];
                    if !tail.is_empty() {
                        payloads.push(tail.join(" "));
                    }
                    return;
                }
                if !tok.starts_with('-') || tok == "-" {
                    payloads.push(extra[k..].join(" "));
                    return;
                }
                let Some(step) = step_flag_token(tok, "", SSH_VAL_SHORT, (false, false)) else {
                    return;
                };
                k += step;
            }
            return;
        }
        if matches!(arg, "-h" | "--help" | "--version") {
            return;
        }
        if let Some(cmd) = arg.strip_prefix("--command=") {
            if !cmd.is_empty() {
                payloads.push(cmd.to_string());
            }
            i += 1;
            continue;
        }
        if arg == "--command" || arg == "-c" {
            if let Some(cmd) = rest.get(i + 1) {
                payloads.push(cmd.clone());
            }
            i += 2;
            continue;
        }
        if let Some(short_rest) = arg
            .strip_prefix('-')
            .filter(|r| !r.starts_with('-') && !r.is_empty())
        {
            for (idx, ch) in short_rest.char_indices() {
                if ch == 'h' {
                    return;
                }
                if ch == 'c' {
                    let after = &short_rest[idx + 1..];
                    if after.is_empty() {
                        if let Some(cmd) = rest.get(i + 1) {
                            payloads.push(cmd.clone());
                        }
                        i += 2;
                    } else {
                        payloads.push(after.to_string());
                        i += 1;
                    }
                    continue 'vagrant;
                }
            }
        }
        i += 1;
    }
}

fn extract_devcontainer_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--workspace-folder --config --override-config --id-label --remote-env --remote-env-file --docker-path --docker-compose-path --user-data-folder --log-level --log-format --terminal-columns --terminal-rows --default-user-env-probe --container-data-folder --container-system-data-folder --container-session-data-folder --remote-user --workdir --workspace-mount-consistency --dotfiles-repository --dotfiles-install-command --dotfiles-target-path --additional-features";
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (false, false)) else {
        return;
    };
    if args[sub_idx] != "exec" {
        return;
    }
    extract_direct_payloads(
        &args[sub_idx + 1..],
        VAL_LONG,
        &[],
        (false, false),
        payloads,
    );
}
