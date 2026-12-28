//! Container, Kubernetes & VM exec wrapper payload extractors (Guardrail #139):
//! `docker`, `podman`, `nerdctl`, `docker-compose`, `podman-compose`,
//! `kubectl`, `oc`, `incus`, `lxc`, `distrobox`, `distrobox-enter`, `toolbox`.

use super::wrappers::quote_shell_argv;

pub(super) fn extract_container_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "docker" | "podman" | "nerdctl" => extract_oci_payloads(args, payloads),
        "docker-compose" => extract_compose_payloads(args, payloads, true),
        "podman-compose" => extract_compose_payloads(args, payloads, false),
        "kubectl" | "oc" => extract_kubectl_payloads(args, payloads),
        "incus" | "lxc" => extract_incus_payloads(args, payloads),
        "distrobox" => extract_distrobox_payloads(args, payloads),
        "distrobox-enter" => extract_distrobox_enter_payloads(args, payloads),
        "toolbox" => extract_toolbox_payloads(args, payloads),
        _ => super::exec_wrappers_vm::extract_vm_payloads(bin, args, payloads),
    }
}

fn in_flag_list(arg: &str, flags: &str) -> bool {
    flags.split(' ').any(|f| !f.is_empty() && f == arg)
}

fn push_argv_payload(slice: &[String], payloads: &mut Vec<String>) {
    if !slice.is_empty() {
        payloads.push(quote_shell_argv(slice));
    }
}

fn step_flag_token(
    arg: &str,
    val_a: &str,
    val_b: &str,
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
        let next = !arg.contains('=') && (in_flag_list(arg, val_a) || in_flag_list(arg, val_b));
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

fn find_subcommand_index(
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
        i += step_flag_token(arg, val_long, "", val_short, ver)?;
    }
    None
}

fn short_bundle_contains(arg: &str, target: char, val_short: &[char]) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    for ch in rest.chars() {
        if ch == target {
            return true;
        }
        if val_short.contains(&ch) {
            return false;
        }
    }
    false
}

/// Skip options and 1 positional target (`CONTAINER` or `SERVICE`), unless
/// `allow_omit_target` is enabled and `--latest`/`-l` or `--cidfile` omits it,
/// then extract the remaining command argv.
fn extract_after_one_target(
    args: &[String],
    val_a: &str,
    val_b: &str,
    val_short: &[char],
    allow_omit_target: bool,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    let mut target_omitted = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            let offset = if target_omitted { 1 } else { 2 };
            if i + offset < args.len() {
                push_argv_payload(&args[i + offset..], payloads);
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            let offset = usize::from(!target_omitted);
            if i + offset < args.len() {
                push_argv_payload(&args[i + offset..], payloads);
            }
            return;
        }
        if allow_omit_target
            && (arg == "--latest"
                || arg == "-l"
                || arg == "--cidfile"
                || arg.starts_with("--cidfile=")
                || short_bundle_contains(arg, 'l', val_short))
        {
            target_omitted = true;
        }
        let Some(step) = step_flag_token(arg, val_a, val_b, val_short, (false, false)) else {
            return;
        };
        i += step;
    }
}

pub(super) fn extract_oci_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--config --context --host --log-level --tlscacert --tlscert \
        --tlskey --connection --identity --namespace --root --runroot --runtime \
        --storage-driver --storage-opt --tmpdir --url --address --cgroup-manager \
        --data-root --snapshotter --hosts-dir --events-backend --hooks-dir --module \
        --network-cmd-path --network-config-dir --runtime-flag --conmon --cni-path \
        --cni-netconfpath";
    const GLOBAL_SHORT: &[char] = &['c', 'H', 'l', 'n', 'a'];
    const EXEC_LONG: &str = "--detach-keys --env --env-file --user --workdir \
        --preserve-fds --preserve-fd --cidfile";
    // Omit `'l'` here so `podman exec -l` (`--latest`, boolean) does not consume argv[0].
    const EXEC_SHORT: &[char] = &['e', 'u', 'w', 'c', 'H', 'n', 'a'];

    let Some(sub_idx) = find_subcommand_index(args, GLOBAL_LONG, GLOBAL_SHORT, (true, false))
    else {
        return;
    };
    let rest = &args[sub_idx + 1..];
    match args[sub_idx].as_str() {
        "exec" => {
            extract_after_one_target(rest, EXEC_LONG, GLOBAL_LONG, EXEC_SHORT, true, payloads)
        }
        "container" => {
            let Some(nested_idx) =
                find_subcommand_index(rest, GLOBAL_LONG, GLOBAL_SHORT, (false, false))
            else {
                return;
            };
            if rest[nested_idx] == "exec" {
                extract_after_one_target(
                    &rest[nested_idx + 1..],
                    EXEC_LONG,
                    GLOBAL_LONG,
                    EXEC_SHORT,
                    true,
                    payloads,
                );
            }
        }
        "compose" => extract_compose_payloads(rest, payloads, false),
        _ => {}
    }
}

fn extract_compose_payloads(args: &[String], payloads: &mut Vec<String>, lower_v_is_version: bool) {
    const GLOBAL_LONG: &str = "--ansi --env-file --file --parallel --profile --progress \
        --project-directory --project-name --host --tlscacert --tlscert --tlskey --log-level";
    const GLOBAL_SHORT: &[char] = &['f', 'p', 'H'];
    const EXEC_LONG: &str = "--detach-keys --env --index --user --workdir";
    const EXEC_SHORT: &[char] = &['e', 'u', 'w', 'f', 'p', 'H'];

    let Some(sub_idx) =
        find_subcommand_index(args, GLOBAL_LONG, GLOBAL_SHORT, (lower_v_is_version, false))
    else {
        return;
    };
    let rest = &args[sub_idx + 1..];
    match args[sub_idx].as_str() {
        "exec" => {
            extract_after_one_target(rest, EXEC_LONG, GLOBAL_LONG, EXEC_SHORT, false, payloads)
        }
        "run" => extract_compose_run_payloads(rest, GLOBAL_LONG, payloads),
        _ => {}
    }
}

fn extract_compose_run_payloads(args: &[String], global_long: &str, payloads: &mut Vec<String>) {
    const RUN_LONG: &str = "--cap-add --cap-drop --env --env-from-file --label \
        --name --platform --publish --pull --user --volume --workdir";
    const RUN_SHORT: &[char] = &['e', 'f', 'H', 'l', 'p', 'u', 'v', 'w'];

    let mut entrypoint: Option<&str> = None;
    let mut i = 0usize;
    let mut cmd_start: Option<usize> = None;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if i + 1 < args.len() {
                cmd_start = Some((i + 2).min(args.len()));
            }
            break;
        }
        if arg == "--entrypoint" {
            entrypoint = args.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--entrypoint=") {
            entrypoint = Some(val);
            i += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            cmd_start = Some(i + 1);
            break;
        }
        let Some(step) = step_flag_token(arg, RUN_LONG, global_long, RUN_SHORT, (false, false))
        else {
            return;
        };
        i += step;
    }

    let Some(start) = cmd_start else {
        return;
    };
    let cmd_slice = &args[start..];
    if let Some(ep) = entrypoint.filter(|s| !s.trim().is_empty()) {
        let mut full = Vec::with_capacity(1 + cmd_slice.len());
        full.push(ep.to_string());
        full.extend_from_slice(cmd_slice);
        push_argv_payload(&full, payloads);
    } else {
        push_argv_payload(cmd_slice, payloads);
    }
}

/// Cobra-style `exec` parser (`kubectl`/`oc` and `incus`/`lxc`): flags may
/// appear before or after the first positional target (`POD` or `INSTANCE`),
/// with command starting after `--` or at the second positional.
fn extract_cobra_exec_payloads(
    args: &[String],
    val_long: &str,
    val_short: &[char],
    support_filename_flag: bool,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    let mut has_filename = false;
    let mut saw_target = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_argv_payload(&args[i + 1..], payloads);
            return;
        }
        if arg.starts_with('-') && arg != "-" {
            if support_filename_flag
                && (arg == "-f"
                    || arg == "--filename"
                    || arg.starts_with("--filename=")
                    || short_bundle_contains(arg, 'f', val_short))
            {
                has_filename = true;
            }
            let Some(step) = step_flag_token(arg, val_long, "", val_short, (false, false)) else {
                return;
            };
            i += step;
            continue;
        }
        if has_filename || saw_target {
            push_argv_payload(&args[i..], payloads);
            return;
        }
        saw_target = true;
        i += 1;
    }
}

fn extract_kubectl_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--container --filename --namespace --context --cluster --user \
        --kubeconfig --kuberc --proxy-url --server --token --username --password --as --as-group \
        --as-uid --as-user-extra --cache-dir --certificate-authority --client-certificate \
        --client-key --tls-server-name --request-timeout --pod-running-timeout --v --vmodule \
        --log-dir --log-file --log-backtrace-at --log-file-max-size --log-flush-frequency \
        --stderrthreshold --storage-driver-buffer-duration --storage-driver-db \
        --storage-driver-host --storage-driver-password --storage-driver-table \
        --storage-driver-user --azure-container-registry-config --loglevel --impersonate \
        --impersonate-group --impersonate-uid --profile --profile-output";
    const VAL_SHORT: &[char] = &['c', 'f', 'n', 's', 'v'];

    let Some(sub_idx) = find_subcommand_index(args, VAL_LONG, VAL_SHORT, (false, false)) else {
        return;
    };
    if args[sub_idx] == "exec" {
        extract_cobra_exec_payloads(&args[sub_idx + 1..], VAL_LONG, VAL_SHORT, true, payloads);
    }
}

fn extract_incus_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--project";
    const EXEC_LONG: &str = "--project --cwd --env --group --mode --user";

    let Some(sub_idx) = find_subcommand_index(args, GLOBAL_LONG, &[], (false, false)) else {
        return;
    };
    if args[sub_idx] == "exec" {
        extract_cobra_exec_payloads(&args[sub_idx + 1..], EXEC_LONG, &[], false, payloads);
    }
}

fn extract_distrobox_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (false, true)) else {
        return;
    };
    if args[sub_idx] == "enter" {
        extract_distrobox_enter_payloads(&args[sub_idx + 1..], payloads);
    }
}

fn extract_distrobox_enter_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--name --additional-flags";
    const VAL_SHORT: &[char] = &['n', 'a'];

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || arg == "-e" || short_bundle_contains(arg, 'e', VAL_SHORT) {
            push_argv_payload(&args[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            i += 1;
            continue;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, "", VAL_SHORT, (false, true)) else {
            return;
        };
        i += step;
    }
}

fn extract_toolbox_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--log-level --log-file";
    const RUN_LONG: &str = "--container --distro --release --preserve-fds";
    const RUN_SHORT: &[char] = &['c', 'd', 'r'];

    let Some(sub_idx) = find_subcommand_index(args, GLOBAL_LONG, &[], (false, false)) else {
        return;
    };
    if args[sub_idx] != "run" {
        return;
    }
    let rest = &args[sub_idx + 1..];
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
        let Some(step) = step_flag_token(arg, RUN_LONG, GLOBAL_LONG, RUN_SHORT, (false, false))
        else {
            return;
        };
        i += step;
    }
}
