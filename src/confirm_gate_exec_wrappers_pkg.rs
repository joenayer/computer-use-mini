//! JS/TS package-runner & toolchain version-manager exec wrapper payload
//! extractors (Guardrail #141): `volta`, `fnm`, `nvm`, `pyenv`, `rbenv`,
//! `proto`, `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`.

use super::exec_wrappers_vm::{
    find_subcommand_index, in_flag_list, push_argv_payload, step_flag_token,
};

pub(super) fn extract_pkg_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "volta" => extract_volta_payloads(args, payloads),
        "fnm" => extract_fnm_payloads(args, payloads),
        "nvm" => extract_nvm_payloads(args, payloads),
        "pyenv" | "rbenv" => extract_shim_exec_payloads(args, payloads),
        "proto" => extract_proto_payloads(args, payloads),
        "npm" => extract_npm_payloads(args, payloads),
        "npx" => extract_npm_exec_body(args, &['C', 'w', 'L', 'p', 's'], payloads),
        "pnpm" => extract_pnpm_payloads(args, payloads),
        "pnpx" => extract_pnpm_sub_body(args, false, PNPM_DLX_LONG, &['C'], payloads),
        "yarn" => extract_yarn_payloads(args, payloads),
        "bun" => extract_bun_payloads(args, payloads),
        "bunx" => extract_bunx_body(args, payloads),
        _ => super::exec_wrappers_cloud::extract_cloud_payloads(bin, args, payloads),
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

fn short_bundle_has(arg: &str, needle: char, val_short: &[char]) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    if rest.starts_with('-') || rest.is_empty() {
        return false;
    }
    for ch in rest.chars() {
        if ch == needle {
            return true;
        }
        if val_short.contains(&ch) {
            return false;
        }
    }
    false
}

/// `volta [GLOBAL] run [OPTIONS] [--] <cmd> [args...]`
fn extract_volta_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (true, false)) else {
        return;
    };
    if args[sub_idx] != "run" {
        return;
    }
    const RUN_LONG: &str = "--node --npm --pnpm --yarn --env";
    extract_after_flags(&args[sub_idx + 1..], RUN_LONG, &[], (true, false), payloads);
}

/// `fnm [GLOBAL] exec [OPTIONS] [--] <cmd> [args...]`
fn extract_fnm_payloads(args: &[String], payloads: &mut Vec<String>) {
    const FNM_LONG: &str =
        "--using --node-dist-mirror --fnm-dir --log-level --arch --version-file-strategy";
    let Some(sub_idx) = find_subcommand_index(args, FNM_LONG, &[], (false, true)) else {
        return;
    };
    if args[sub_idx] != "exec" {
        return;
    }
    extract_after_flags(&args[sub_idx + 1..], FNM_LONG, &[], (false, true), payloads);
}

fn is_nvm_version_token(tok: &str) -> bool {
    if tok.starts_with("lts/")
        || matches!(
            tok,
            "node" | "stable" | "unstable" | "iojs" | "system" | "default"
        )
    {
        return true;
    }
    let bytes = tok.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_digit)
        || (bytes.first() == Some(&b'v') && bytes.get(1).is_some_and(u8::is_ascii_digit))
}

/// `nvm exec [--silent] [--lts[=<name>]] [<version>] [--] <cmd> [args...]`
fn extract_nvm_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (false, false)) else {
        return;
    };
    if args[sub_idx] != "exec" {
        return;
    }
    let rest = &args[sub_idx + 1..];
    let mut i = 0usize;
    let mut has_lts = false;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            push_argv_payload(&rest[i + 1..], payloads);
            return;
        }
        if matches!(arg, "-h" | "--help" | "--version") {
            return;
        }
        if arg == "--lts" || arg.starts_with("--lts=") {
            has_lts = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            i = i.saturating_add(1);
            continue;
        }
        let mut cmd_start = i;
        if !has_lts && cmd_start + 1 < rest.len() && is_nvm_version_token(&rest[cmd_start]) {
            cmd_start += 1;
            if rest.get(cmd_start).map(String::as_str) == Some("--") {
                cmd_start += 1;
            }
        }
        push_argv_payload(&rest[cmd_start..], payloads);
        return;
    }
}

/// `pyenv exec [--] <cmd> [args...]` / `rbenv exec [--] <cmd> [args...]`
fn extract_shim_exec_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (true, false)) else {
        return;
    };
    if args[sub_idx] != "exec" {
        return;
    }
    let rest = &args[sub_idx + 1..];
    if rest.is_empty() || matches!(rest[0].as_str(), "-h" | "--help") {
        return;
    }
    let slice = if rest[0] == "--" { &rest[1..] } else { rest };
    push_argv_payload(slice, payloads);
}

/// `proto [GLOBAL] exec [OPTIONS] [--] <cmd> [args...]`
/// `proto [GLOBAL] run [OPTIONS] <tool> [version] [-- <args...>]`
fn extract_proto_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--log --log-file --config-mode";
    let Some(sub_idx) = find_subcommand_index(args, GLOBAL_LONG, &[], (false, true)) else {
        return;
    };
    let rest = &args[sub_idx + 1..];
    match args[sub_idx].as_str() {
        "exec" => {
            const EXEC_LONG: &str = "--on-missing --log --log-file --config-mode";
            extract_after_flags(rest, EXEC_LONG, &[], (false, true), payloads);
        }
        "run" => {
            let mut i = 0usize;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--" {
                    return;
                }
                if !arg.starts_with('-') || arg == "-" {
                    let tool = &rest[i];
                    if let Some(dd_rel) = rest[i + 1..].iter().position(|t| t == "--") {
                        let tail = &rest[i + 1 + dd_rel + 1..];
                        let mut full = Vec::with_capacity(1 + tail.len());
                        full.push(tool.clone());
                        full.extend_from_slice(tail);
                        push_argv_payload(&full, payloads);
                    }
                    return;
                }
                let Some(step) = step_flag_token(arg, GLOBAL_LONG, &[], (false, true)) else {
                    return;
                };
                i = i.saturating_add(step);
            }
        }
        _ => {}
    }
}

/// `npm [GLOBAL] exec|x [OPTIONS] [--] <cmd> [args...]`
fn extract_npm_payloads(args: &[String], payloads: &mut Vec<String>) {
    const NPM_LONG: &str = "--package --workspace --prefix --registry --cache --userconfig \
        --globalconfig --script-shell --loglevel --location --scope --tag --before \
        --cpu --os --libc --otp --node-options --proxy --https-proxy --cafile \
        --init-module --editor --git --fetch-timeout";
    let Some(sub_idx) = find_subcommand_index(args, NPM_LONG, &['C', 'w', 'L'], (true, false))
    else {
        return;
    };
    if !matches!(args[sub_idx].as_str(), "exec" | "x") {
        return;
    }
    extract_npm_exec_body(&args[sub_idx + 1..], &['C', 'w', 'L'], payloads);
}

/// Shared body for `npm exec`/`npm x` (`val_short = &['C', 'w', 'L']`) and `npx`
/// (`val_short = &['C', 'w', 'L', 'p', 's']`). Handles `--call` / `-c` shell strings.
fn extract_npm_exec_body(args: &[String], val_short: &[char], payloads: &mut Vec<String>) {
    const EXEC_LONG: &str = "--package --workspace --prefix --registry --cache --userconfig \
        --globalconfig --script-shell --shell --loglevel --location --scope --tag --before \
        --cpu --os --libc --otp --node-options --proxy --https-proxy --cafile \
        --init-module --editor --git --fetch-timeout";
    let mut i = 0usize;
    'outer: while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_argv_payload(&args[i + 1..], payloads);
            return;
        }
        if matches!(arg, "-h" | "--help" | "-v" | "--version") {
            return;
        }
        if arg == "--call" {
            if let Some(cmd) = args.get(i + 1) {
                if !cmd.is_empty() {
                    payloads.push(cmd.clone());
                }
                i = i.saturating_add(2);
                continue;
            }
            return;
        }
        if let Some(cmd) = arg.strip_prefix("--call=") {
            if !cmd.is_empty() {
                payloads.push(cmd.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_argv_payload(&args[i..], payloads);
            return;
        }
        if arg.starts_with("--") {
            let next = !arg.contains('=') && in_flag_list(arg, EXEC_LONG);
            i = i.saturating_add(if next { 2 } else { 1 });
            continue;
        }
        if let Some(short_rest) = arg.strip_prefix('-') {
            let mut takes_next = false;
            for (idx, ch) in short_rest.char_indices() {
                if ch == 'h' || ch == 'v' {
                    return;
                }
                if ch == 'c' {
                    let attached = &short_rest[idx + 1..];
                    if !attached.is_empty() {
                        payloads.push(attached.to_string());
                        i = i.saturating_add(1);
                        continue 'outer;
                    }
                    if let Some(cmd) = args.get(i + 1) {
                        if !cmd.is_empty() {
                            payloads.push(cmd.clone());
                        }
                        i = i.saturating_add(2);
                        continue 'outer;
                    }
                    return;
                }
                if val_short.contains(&ch) {
                    takes_next = idx + ch.len_utf8() == short_rest.len();
                    break;
                }
            }
            i = i.saturating_add(if takes_next { 2 } else { 1 });
        }
    }
}

const PNPM_DLX_LONG: &str =
    "--package --allow-build --dir --prefix --config --reporter --loglevel --store-dir";

fn push_pnpm_payload(slice: &[String], shell_mode: bool, payloads: &mut Vec<String>) {
    if slice.is_empty() {
        return;
    }
    if shell_mode {
        payloads.push(slice.join(" "));
    } else {
        push_argv_payload(slice, payloads);
    }
}

/// `pnpm [GLOBAL] exec|dlx [OPTIONS] [--] <cmd> [args...]`
fn extract_pnpm_payloads(args: &[String], payloads: &mut Vec<String>) {
    const PNPM_LONG: &str = "--dir --prefix --filter --filter-prod --resume-from --package \
        --allow-build --config --reporter --loglevel --workspace-concurrency --test-pattern \
        --changed-files-ignore-pattern --store-dir --virtual-store-dir";
    const PNPM_SHORT: &[char] = &['C', 'F'];
    let mut i = 0usize;
    let mut shell_mode = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            match arg {
                "exec" => extract_pnpm_sub_body(
                    &args[i + 1..],
                    shell_mode,
                    PNPM_LONG,
                    PNPM_SHORT,
                    payloads,
                ),
                "dlx" => extract_pnpm_sub_body(
                    &args[i + 1..],
                    shell_mode,
                    PNPM_DLX_LONG,
                    &['C'],
                    payloads,
                ),
                _ => {}
            }
            return;
        }
        if arg == "--shell-mode" || short_bundle_has(arg, 'c', PNPM_SHORT) {
            shell_mode = true;
        }
        let Some(step) = step_flag_token(arg, PNPM_LONG, PNPM_SHORT, (true, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// Shared subcommand body for `pnpm exec`, `pnpm dlx`, and `pnpx`.
fn extract_pnpm_sub_body(
    args: &[String],
    mut shell_mode: bool,
    val_long: &str,
    val_short: &[char],
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_pnpm_payload(&args[i + 1..], shell_mode, payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_pnpm_payload(&args[i..], shell_mode, payloads);
            return;
        }
        if arg == "--shell-mode" || short_bundle_has(arg, 'c', val_short) {
            shell_mode = true;
        }
        let Some(step) = step_flag_token(arg, val_long, val_short, (true, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `yarn [GLOBAL] exec|dlx [OPTIONS] [--] <cmd> [args...]`
fn extract_yarn_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "--cwd", &[], (true, false)) else {
        return;
    };
    let rest = &args[sub_idx + 1..];
    match args[sub_idx].as_str() {
        "exec" => {
            if rest.is_empty() || matches!(rest[0].as_str(), "-h" | "--help") {
                return;
            }
            let slice = if rest[0] == "--" { &rest[1..] } else { rest };
            push_argv_payload(slice, payloads);
        }
        "dlx" => extract_after_flags(rest, "--package", &['p'], (true, false), payloads),
        _ => {}
    }
}

/// `bun [GLOBAL] x [OPTIONS] [--] <cmd> [args...]`
fn extract_bun_payloads(args: &[String], payloads: &mut Vec<String>) {
    const BUN_LONG: &str = "--cwd --config --env-file --preload --require --conditions \
        --tsconfig-override --define --loader --extension-order --main-fields --port \
        --console-depth --unhandled-rejections --install";
    let Some(sub_idx) = find_subcommand_index(args, BUN_LONG, &['c', 'r', 'd', 'p'], (true, false))
    else {
        return;
    };
    if args[sub_idx] != "x" {
        return;
    }
    extract_bunx_body(&args[sub_idx + 1..], payloads);
}

/// `bunx [OPTIONS] [--] <cmd> [args...]`
fn extract_bunx_body(args: &[String], payloads: &mut Vec<String>) {
    const BUNX_LONG: &str = "--package --cwd --config --env-file --minimum-release-age";
    extract_after_flags(args, BUNX_LONG, &['p', 'c'], (true, false), payloads);
}
