//! Cloud/PaaS & HPC/cluster exec wrapper payload extractors (Guardrail #142):
//! `fly`, `flyctl`, `railway`, `heroku`, `gcloud`, `doctl`, `srun`, `salloc`,
//! `mpirun`, `mpiexec`, `orterun`.

use super::exec_wrappers_vm::{
    find_subcommand_index, in_flag_list, push_argv_payload, step_flag_token,
};

pub(super) fn extract_cloud_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "fly" | "flyctl" => extract_fly_payloads(args, payloads),
        "railway" => extract_railway_payloads(args, payloads),
        "heroku" => extract_heroku_payloads(args, payloads),
        "gcloud" => extract_gcloud_payloads(args, payloads),
        "doctl" => extract_doctl_payloads(args, payloads),
        "srun" | "salloc" => extract_slurm_payloads(args, payloads),
        "mpirun" | "mpiexec" | "orterun" => extract_mpi_payloads(args, payloads),
        _ => super::exec_wrappers_ssh::extract_ssh_payloads(bin, args, payloads),
    }
}

fn extract_after_flags(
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
        i = i.saturating_add(step);
    }
}

/// `fly|flyctl [GLOBAL] ssh console [FLAGS] -C|--command <cmd>`
fn extract_fly_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--access-token --app --config --org --region";
    const GLOBAL_SHORT: &[char] = &['t', 'a', 'c', 'o', 'r'];
    const CONSOLE_LONG: &str = "--access-token --address --app --command --config --container --group --machine --org --process-group --region --user";
    const OTHER_VAL_SHORT: &[char] = &['t', 'A', 'a', 'c', 'g', 'o', 'r', 'u'];

    let Some(ssh_idx) = find_subcommand_index(args, GLOBAL_LONG, GLOBAL_SHORT, (false, false))
    else {
        return;
    };
    if args[ssh_idx] != "ssh" {
        return;
    }
    let after_ssh = &args[ssh_idx + 1..];
    let Some(con_idx) = find_subcommand_index(after_ssh, GLOBAL_LONG, GLOBAL_SHORT, (false, false))
    else {
        return;
    };
    if after_ssh[con_idx] != "console" {
        return;
    }
    let rest = &after_ssh[con_idx + 1..];
    let mut cmds: Vec<String> = Vec::new();
    let mut i = 0usize;
    'fly: while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(arg, "-h" | "--help") {
            return;
        }
        if let Some(cmd) = arg.strip_prefix("--command=") {
            if !cmd.is_empty() {
                cmds.push(cmd.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--command" {
            if let Some(cmd) = rest.get(i + 1) {
                cmds.push(cmd.clone());
            }
            i = i.saturating_add(2);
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
                if ch == 'C' {
                    let after = &short_rest[idx + ch.len_utf8()..];
                    if after.is_empty() {
                        if let Some(cmd) = rest.get(i + 1) {
                            cmds.push(cmd.clone());
                        }
                        i = i.saturating_add(2);
                    } else {
                        cmds.push(after.to_string());
                        i = i.saturating_add(1);
                    }
                    continue 'fly;
                }
                if OTHER_VAL_SHORT.contains(&ch) {
                    let has_attached = idx + ch.len_utf8() < short_rest.len();
                    i = i.saturating_add(if has_attached { 1 } else { 2 });
                    continue 'fly;
                }
            }
            i = i.saturating_add(1);
            continue;
        }
        if arg.starts_with("--") && !arg.contains('=') && in_flag_list(arg, CONSOLE_LONG) {
            i = i.saturating_add(2);
            continue;
        }
        i = i.saturating_add(1);
    }
    payloads.extend(cmds);
}

/// `railway [GLOBAL] run [FLAGS] [--] <cmd> [args...]`
fn extract_railway_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--service --environment --project";
    const VAL_SHORT: &[char] = &['s', 'e', 'p'];
    let Some(sub_idx) = find_subcommand_index(args, VAL_LONG, VAL_SHORT, (false, true)) else {
        return;
    };
    if args[sub_idx] != "run" {
        return;
    }
    extract_after_flags(
        &args[sub_idx + 1..],
        VAL_LONG,
        VAL_SHORT,
        (false, true),
        payloads,
    );
}

/// `heroku run|run:detached [FLAGS] [--] <cmd> [args...]`
/// Heroku joins positional arguments into a single remote dyno shell command.
fn extract_heroku_payloads(args: &[String], payloads: &mut Vec<String>) {
    const RUN_LONG: &str = "--app --remote --size --type --env";
    const RUN_SHORT: &[char] = &['a', 'r', 's', 'e'];
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (true, false)) else {
        return;
    };
    if !matches!(args[sub_idx].as_str(), "run" | "run:detached") {
        return;
    }
    let rest = &args[sub_idx + 1..];
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            let tail = &rest[i + 1..];
            if tail.len() == 1 {
                payloads.push(tail[0].clone());
            } else {
                push_argv_payload(tail, payloads);
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            let tail = &rest[i..];
            if tail.len() == 1 {
                payloads.push(tail[0].clone());
            } else {
                push_argv_payload(tail, payloads);
            }
            return;
        }
        let Some(step) = step_flag_token(arg, RUN_LONG, RUN_SHORT, (true, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `gcloud [GLOBAL] [alpha|beta] compute ssh [FLAGS] <instance> [--command=<cmd> | -- <ssh_args>]`
fn extract_gcloud_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--access-token-file --account --billing-project --configuration --flags-file --flatten --format --impersonate-service-account --project --trace-token --verbosity";
    const SSH_VAL_LONG: &str = "--access-token-file --account --billing-project --configuration --container --flags-file --flatten --format --impersonate-service-account --network --project --region --ssh-flag --ssh-key-expiration --ssh-key-expire-after --ssh-key-file --strict-host-key-checking --trace-token --verbosity --zone";
    const OPENSSH_VAL_SHORT: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'p', 'Q', 'R',
        'S', 'W', 'w',
    ];

    let Some(mut idx) = find_subcommand_index(args, GLOBAL_LONG, &[], (true, false)) else {
        return;
    };
    let mut cur = args;
    if matches!(cur[idx].as_str(), "alpha" | "beta") {
        cur = &cur[idx + 1..];
        let Some(next) = find_subcommand_index(cur, GLOBAL_LONG, &[], (true, false)) else {
            return;
        };
        idx = next;
    }
    if cur[idx] != "compute" {
        return;
    }
    let after_compute = &cur[idx + 1..];
    let Some(ssh_idx) = find_subcommand_index(after_compute, GLOBAL_LONG, &[], (true, false))
    else {
        return;
    };
    if after_compute[ssh_idx] != "ssh" {
        return;
    }
    let rest = &after_compute[ssh_idx + 1..];
    let mut cmds: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            let extra = &rest[i + 1..];
            let mut k = 0usize;
            while k < extra.len() {
                let tok = extra[k].as_str();
                if tok == "--" {
                    let tail = &extra[k + 1..];
                    if !tail.is_empty() {
                        cmds.push(tail.join(" "));
                    }
                    break;
                }
                if !tok.starts_with('-') || tok == "-" {
                    cmds.push(extra[k..].join(" "));
                    break;
                }
                let Some(step) = step_flag_token(tok, "", OPENSSH_VAL_SHORT, (false, false)) else {
                    break;
                };
                k = k.saturating_add(step);
            }
            break;
        }
        if matches!(arg, "-h" | "--help") {
            return;
        }
        if let Some(cmd) = arg.strip_prefix("--command=") {
            if !cmd.is_empty() {
                cmds.push(cmd.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--command" {
            if let Some(cmd) = rest.get(i + 1) {
                cmds.push(cmd.clone());
            }
            i = i.saturating_add(2);
            continue;
        }
        if arg.starts_with("--") && !arg.contains('=') && in_flag_list(arg, SSH_VAL_LONG) {
            i = i.saturating_add(2);
            continue;
        }
        i = i.saturating_add(1);
    }
    payloads.extend(cmds);
}

/// `doctl [GLOBAL] compute ssh [FLAGS] <droplet> --ssh-command <cmd>`
fn extract_doctl_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--access-token --api-url --config --context --http-retry-max --http-retry-wait-max --http-retry-wait-min --output";
    const GLOBAL_SHORT: &[char] = &['t', 'u', 'c', 'o'];
    const SSH_VAL_LONG: &str = "--access-token --api-url --config --context --http-retry-max --http-retry-wait-max --http-retry-wait-min --output --ssh-command --ssh-key-path --ssh-port --ssh-retry-max --ssh-user";

    let Some(comp_idx) = find_subcommand_index(args, GLOBAL_LONG, GLOBAL_SHORT, (false, false))
    else {
        return;
    };
    if args[comp_idx] != "compute" {
        return;
    }
    let after_comp = &args[comp_idx + 1..];
    let Some(ssh_idx) =
        find_subcommand_index(after_comp, GLOBAL_LONG, GLOBAL_SHORT, (false, false))
    else {
        return;
    };
    if after_comp[ssh_idx] != "ssh" {
        return;
    }
    let rest = &after_comp[ssh_idx + 1..];
    let mut cmds: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(arg, "-h" | "--help") {
            return;
        }
        if let Some(cmd) = arg.strip_prefix("--ssh-command=") {
            if !cmd.is_empty() {
                cmds.push(cmd.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--ssh-command" {
            if let Some(cmd) = rest.get(i + 1) {
                cmds.push(cmd.clone());
            }
            i = i.saturating_add(2);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let Some(step) = step_flag_token(arg, SSH_VAL_LONG, GLOBAL_SHORT, (false, false))
            else {
                return;
            };
            i = i.saturating_add(step);
            continue;
        }
        i = i.saturating_add(1);
    }
    payloads.extend(cmds);
}

/// `srun|salloc [OPTIONS] [--] <cmd> [args...]`
fn extract_slurm_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_LONG: &str = "--account --acctg-freq --bb --bbf --begin --chdir --cluster-constraint --clusters --comment --constraint --core-spec --cores-per-socket --cpu-bind --cpu-freq --cpus-per-gpu --cpus-per-task --deadline --delay-boot --dependency --distribution --epilog --error --exclude --export --extra-node-info --gid --gpu-bind --gpu-freq --gpus --gpus-per-node --gpus-per-socket --gpus-per-task --gres --gres-flags --hint --input --job-name --jobid --kill-on-bad-exit --licenses --mail-type --mail-user --mcs-label --mem --mem-bind --mem-per-cpu --mem-per-gpu --mincpus --mpi --network --nice --nodefile --nodelist --nodes --ntasks --ntasks-per-core --ntasks-per-gpu --ntasks-per-node --ntasks-per-socket --open-mode --output --partition --power --priority --profile --prolog --propagate --qos --relative --reservation --signal --slurmd-debug --sockets-per-node --switches --task-epilog --task-prolog --thread-spec --threads-per-core --time --time-min --tmp --uid --wait --wckey";
    const VAL_SHORT: &[char] = &[
        'A', 'B', 'b', 'C', 'c', 'D', 'd', 'e', 'F', 'G', 'i', 'J', 'L', 'M', 'm', 'N', 'n', 'o',
        'p', 'q', 'r', 'S', 't', 'W', 'w', 'x',
    ];
    extract_after_flags(args, VAL_LONG, VAL_SHORT, (false, true), payloads);
}

/// `mpirun|mpiexec|orterun [OPTIONS] [--] <prog> [args...] [: [OPTIONS] <prog> [args...]]`
fn extract_mpi_payloads(args: &[String], payloads: &mut Vec<String>) {
    const ONE_VAL_NAMES: &str = "np n c N H x f host hostfile machinefile default-hostfile wdir wd path prefix pmix-prefix map-by rank-by bind-to output-filename stdin timeout app launch-agent tune tmpdir npernode ppn rf rankfile slot-list max-vm-size forward-signals";

    let mut seg_payloads: Vec<String> = Vec::new();
    for seg in args.split(|a| a == ":") {
        let mut i = 0usize;
        while i < seg.len() {
            let arg = seg[i].as_str();
            if arg == "--" {
                push_argv_payload(&seg[i + 1..], &mut seg_payloads);
                break;
            }
            if matches!(arg, "-h" | "--help" | "-V" | "--version") {
                return;
            }
            if !arg.starts_with('-') || arg == "-" {
                push_argv_payload(&seg[i..], &mut seg_payloads);
                break;
            }
            let stripped = arg.trim_start_matches('-');
            let name = stripped.split('=').next().unwrap_or("");
            if matches!(name, "mca" | "gmca" | "pmixmca" | "prtemca") {
                i = i.saturating_add(3);
                continue;
            }
            if name == "env" && !arg.contains('=') {
                let step = match seg.get(i + 1) {
                    Some(v) if !v.contains('=') => 3,
                    _ => 2,
                };
                i = i.saturating_add(step);
                continue;
            }
            if !arg.contains('=') && ONE_VAL_NAMES.split(' ').any(|n| n == name) {
                i = i.saturating_add(2);
                continue;
            }
            i = i.saturating_add(1);
        }
    }
    payloads.extend(seg_payloads);
}
