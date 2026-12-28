//! Secret-injection & credential-exec wrapper payload extractors (Guardrail #137):
//! `op` (`op run`), `doppler` (`doppler run`), `infisical` (`infisical run`),
//! `dotenvx` (`dotenvx run`), `aws-vault` (`aws-vault exec`), `chamber`
//! (`chamber exec`), and `sops` (`sops exec-env` / `sops exec-file`).
//!
//! Each extractor follows its verified upstream CLI specification:
//! - Argv-exec wrappers (`op run`, `doppler run --`, `infisical run --`,
//!   `dotenvx run`, `aws-vault exec`, `chamber exec`) quote extracted child
//!   argv via `quote_shell_argv`.
//! - Shell-string wrappers (`doppler run --command`, `infisical run -c/--command`,
//!   `sops exec-env` / `sops exec-file`) push the raw shell string verbatim so
//!   compound commands and pipelines are inspected by the full classifier.

use super::wrappers::quote_shell_argv;

pub(super) fn is_secrets_wrapper(bin: &str) -> bool {
    matches!(
        bin,
        "op" | "doppler" | "infisical" | "dotenvx" | "aws-vault" | "chamber" | "sops"
    )
}

pub(super) fn extract_secrets_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "op" => extract_op_payloads(args, payloads),
        "doppler" => extract_doppler_payloads(args, payloads),
        "infisical" => extract_infisical_payloads(args, payloads),
        "dotenvx" => extract_dotenvx_payloads(args, payloads),
        "aws-vault" => extract_aws_vault_payloads(args, payloads),
        "chamber" => extract_chamber_payloads(args, payloads),
        "sops" => extract_sops_payloads(args, payloads),
        _ => {}
    }
}

fn in_flag_list(arg: &str, flags: &str) -> bool {
    flags.split(' ').any(|f| !f.is_empty() && f == arg)
}

fn step_flag_token(
    arg: &str,
    value_long_a: &str,
    value_long_b: &str,
    value_short: &[char],
    v_is_version: bool,
) -> Option<usize> {
    if matches!(arg, "-h" | "--help" | "--version" | "-V") || (v_is_version && arg == "-v") {
        return None;
    }
    if arg.starts_with("--") {
        let takes_next = !arg.contains('=')
            && (in_flag_list(arg, value_long_a) || in_flag_list(arg, value_long_b));
        return Some(if takes_next { 2 } else { 1 });
    }
    let Some(rest) = arg.strip_prefix('-') else {
        return Some(1);
    };
    let mut chars = rest.chars().peekable();
    let mut takes_next = false;
    while let Some(ch) = chars.next() {
        if ch == 'h' || ch == 'V' || (v_is_version && ch == 'v') {
            return None;
        }
        if value_short.contains(&ch) {
            takes_next = chars.peek().is_none();
            break;
        }
    }
    Some(if takes_next { 2 } else { 1 })
}

fn short_bundle_has_flag(arg: &str, target: char, value_short: &[char]) -> bool {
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
        if value_short.contains(&ch) {
            return false;
        }
    }
    false
}

enum ShortCScan<'a> {
    NotMatched,
    ExitEarly,
    Command(Option<&'a str>, usize),
}

fn extract_short_c_command<'a>(
    arg: &'a str,
    next: Option<&'a str>,
    value_short: &[char],
    v_is_version: bool,
) -> ShortCScan<'a> {
    let Some(rest) = arg.strip_prefix('-') else {
        return ShortCScan::NotMatched;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return ShortCScan::NotMatched;
    }
    for (byte_idx, ch) in rest.char_indices() {
        if ch == 'h' || ch == 'V' || (v_is_version && ch == 'v') {
            return ShortCScan::ExitEarly;
        }
        if ch == 'c' {
            let after = &rest[byte_idx + ch.len_utf8()..];
            if after.is_empty() {
                return ShortCScan::Command(next, 2);
            }
            let val = after.strip_prefix('=').unwrap_or(after);
            return ShortCScan::Command(Some(val), 1);
        }
        if value_short.contains(&ch) {
            return ShortCScan::NotMatched;
        }
    }
    ShortCScan::NotMatched
}

/// Skip global flags before a CLI subcommand. Returns the subcommand index,
/// or `None` on `--help`/`--version`/`--`/end-of-args.
fn find_subcommand_index(
    args: &[String],
    value_long: &str,
    value_short: &[char],
    v_is_version: bool,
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
        i += step_flag_token(arg, value_long, "", value_short, v_is_version)?;
    }
    None
}

fn push_non_empty(s: &str, payloads: &mut Vec<String>) {
    if !s.trim().is_empty() {
        payloads.push(s.to_string());
    }
}

struct RunSubcmdSpec<'a> {
    global_val: &'a str,
    global_short: &'a [char],
    run_val: &'a str,
    run_short: &'a [char],
    two_char_val: &'a [&'a str],
    v_is_version: bool,
    allow_long_command: bool,
    allow_short_c_command: bool,
    non_exec_subcmd: Option<&'a str>,
}

fn extract_run_subcommand_payloads(
    args: &[String],
    spec: &RunSubcmdSpec<'_>,
    payloads: &mut Vec<String>,
) {
    let Some(sub_i) =
        find_subcommand_index(args, spec.global_val, spec.global_short, spec.v_is_version)
    else {
        return;
    };
    if args[sub_i] != "run" {
        return;
    }
    let mut shell_cmds: Vec<&str> = Vec::new();
    let mut argv_start: Option<usize> = None;
    let mut i = sub_i + 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if i + 1 < args.len() {
                argv_start = Some(i + 1);
            }
            break;
        }
        if spec.allow_long_command && arg == "--command" {
            if let Some(val) = args.get(i + 1).map(String::as_str) {
                shell_cmds.push(val);
            }
            i += 2;
            continue;
        }
        if spec.allow_long_command {
            if let Some(val) = arg.strip_prefix("--command=") {
                shell_cmds.push(val);
                i += 1;
                continue;
            }
        }
        if spec.allow_short_c_command {
            match extract_short_c_command(
                arg,
                args.get(i + 1).map(String::as_str),
                spec.run_short,
                spec.v_is_version,
            ) {
                ShortCScan::NotMatched => {}
                ShortCScan::ExitEarly => return,
                ShortCScan::Command(val, step) => {
                    if let Some(cmd) = val {
                        shell_cmds.push(cmd);
                    }
                    i += step;
                    continue;
                }
            }
        }
        if spec.two_char_val.contains(&arg) {
            i += 2;
            continue;
        }
        if spec
            .two_char_val
            .iter()
            .any(|p| arg.strip_prefix(p).is_some_and(|r| r.starts_with('=')))
        {
            i += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            if spec.non_exec_subcmd == Some(arg) {
                return;
            }
            argv_start = Some(i);
            break;
        }
        let Some(step) = step_flag_token(
            arg,
            spec.global_val,
            spec.run_val,
            spec.run_short,
            spec.v_is_version,
        ) else {
            return;
        };
        i += step;
    }
    for cmd in shell_cmds {
        push_non_empty(cmd, payloads);
    }
    if let Some(start) = argv_start {
        payloads.push(quote_shell_argv(&args[start..]));
    }
}

fn extract_op_payloads(args: &[String], payloads: &mut Vec<String>) {
    // 1Password CLI v2: `op [global-flags] run [flags] -- <command...>`
    const SPEC: RunSubcmdSpec<'static> = RunSubcmdSpec {
        global_val: "--account --config --encoding --format --session",
        global_short: &[],
        run_val: "--env-file --environment --environments",
        run_short: &[],
        two_char_val: &[],
        v_is_version: true,
        allow_long_command: false,
        allow_short_c_command: false,
        non_exec_subcmd: None,
    };
    extract_run_subcommand_payloads(args, &SPEC, payloads);
}

fn extract_doppler_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Doppler CLI: `doppler [global-flags] run [flags] [--command "<sh>"] [-- <cmd...>]`
    // `doppler run clean` is a non-exec subcommand for deleting fallback files.
    const SPEC: RunSubcmdSpec<'static> = RunSubcmdSpec {
        global_val: "--token --api-host --dashboard-host --timeout --attempts --dns-resolver-address --dns-resolver-proto --dns-resolver-timeout --scope --config-dir --configuration",
        global_short: &['t'],
        run_val: "--project --config --name-transformer --dynamic-ttl --fallback --passphrase --mount --format --mount-format --mount-template --mount-max-reads --only-secrets",
        run_short: &['p', 'c', 't'],
        two_char_val: &[],
        v_is_version: true,
        allow_long_command: true,
        allow_short_c_command: false,
        non_exec_subcmd: Some("clean"),
    };
    extract_run_subcommand_payloads(args, &SPEC, payloads);
}

fn extract_infisical_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Infisical CLI: `infisical [global-flags] run [flags] [-c|--command "<sh>"] [-- <cmd...>]`
    const SPEC: RunSubcmdSpec<'static> = RunSubcmdSpec {
        global_val: "--log-level --log-format --log-destination --domain --profile --org",
        global_short: &['l'],
        run_val: "--token --projectId --env --watch-interval --tags --path --project-config-dir",
        run_short: &['e', 't', 'l'],
        two_char_val: &[],
        v_is_version: true,
        allow_long_command: true,
        allow_short_c_command: true,
        non_exec_subcmd: None,
    };
    extract_run_subcommand_payloads(args, &SPEC, payloads);
}

fn extract_dotenvx_payloads(args: &[String], payloads: &mut Vec<String>) {
    // dotenvx CLI: `dotenvx [global-flags] run [flags] -- <cmd...>`
    const SPEC: RunSubcmdSpec<'static> = RunSubcmdSpec {
        global_val: "--log-level",
        global_short: &['l'],
        run_val: "--env --file --env-file --keys-file --env-keys-file --env-vault-file --convention --ignore",
        run_short: &['e', 'f', 'l'],
        two_char_val: &["-fk", "-fv"],
        v_is_version: false,
        allow_long_command: false,
        allow_short_c_command: false,
        non_exec_subcmd: None,
    };
    extract_run_subcommand_payloads(args, &SPEC, payloads);
}

fn extract_aws_vault_payloads(args: &[String], payloads: &mut Vec<String>) {
    // aws-vault CLI (kingpin): `aws-vault [global-flags] exec [flags] <profile> [flags] [--] [<cmd...>]`
    const GLOBAL_VAL: &str = "--backend --prompt --keychain --secret-service-collection --pass-dir --pass-cmd --pass-prefix --file-dir";
    const EXEC_VAL: &str = "--duration --region --mfa-token --assume-role-ttl";
    let Some(sub_i) = find_subcommand_index(args, GLOBAL_VAL, &[], false) else {
        return;
    };
    if args[sub_i] != "exec" {
        return;
    }
    let mut saw_profile = false;
    let mut i = sub_i + 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            let cmd_idx = if saw_profile { i + 1 } else { i + 2 };
            if cmd_idx < args.len() {
                payloads.push(quote_shell_argv(&args[cmd_idx..]));
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            if !saw_profile {
                saw_profile = true;
                i += 1;
                continue;
            }
            payloads.push(quote_shell_argv(&args[i..]));
            return;
        }
        // `--json` / `-j` prints credential JSON instead of executing a command.
        if arg == "--json" || short_bundle_has_flag(arg, 'j', &['d', 't']) {
            return;
        }
        let Some(step) = step_flag_token(arg, GLOBAL_VAL, EXEC_VAL, &['d', 't'], false) else {
            return;
        };
        i += step;
    }
}

fn extract_chamber_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Segment chamber CLI: `chamber [global-flags] exec [flags] <service...> -- <cmd...>`
    // Note: in `segmentio/chamber`, `-v` is `--verbose` (NOT `--version`).
    const GLOBAL_VAL: &str =
        "--retries --min-throttle-delay --retry-mode --backend --backend-s3-bucket --kms-key-alias";
    const EXEC_VAL: &str = "--strict-value";
    let Some(sub_i) = find_subcommand_index(args, GLOBAL_VAL, &['r', 'b'], false) else {
        return;
    };
    if args[sub_i] != "exec" {
        return;
    }
    let mut service_count = 0usize;
    let mut i = sub_i + 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if service_count > 0 && i + 1 < args.len() {
                payloads.push(quote_shell_argv(&args[i + 1..]));
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            service_count += 1;
            i += 1;
            continue;
        }
        let Some(step) = step_flag_token(arg, GLOBAL_VAL, EXEC_VAL, &['r', 'b'], false) else {
            return;
        };
        i += step;
    }
}

fn extract_sops_payloads(args: &[String], payloads: &mut Vec<String>) {
    // CNCF/getsops `sops`: `sops [global-flags] (exec-env|exec-file) [flags] <file> <shell-cmd>`
    // Executes `<shell-cmd>` via `/bin/sh -c <shell-cmd>`.
    const GLOBAL_VAL: &str = "--kms --aws-profile --gcp-kms --azure-kv --hc-vault-transit --pgp --age --keyservice --config --input-type --output-type --decryption-order --output --output-mode --filename-override --encrypted-suffix --unencrypted-suffix --encrypted-regex --unencrypted-regex --encrypted-comment-regex --unencrypted-comment-regex --shamir-secret-sharing-threshold";
    const EXEC_VAL: &str =
        "--user --input-type --output-type --filename --decryption-order --keyservice";
    let Some(sub_i) = find_subcommand_index(args, GLOBAL_VAL, &['k', 'p', 'a'], true) else {
        return;
    };
    if !matches!(args[sub_i].as_str(), "exec-env" | "exec-file") {
        return;
    }
    let mut i = sub_i + 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let Some(step) = step_flag_token(arg, EXEC_VAL, "", &[], true) else {
            return;
        };
        i += step;
    }
    // Upstream sops requires exact 2 positional args: `[file to decrypt] [command to run]`.
    if i + 2 == args.len() {
        push_non_empty(&args[i + 1], payloads);
    }
}
