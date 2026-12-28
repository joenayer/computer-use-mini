//! Cloud CLI exec wrapper payload extractors (`aws`, `az`) for Guardrail #144.

use super::super::exec_wrappers_vm::find_subcommand_index;
use super::{extract_leading_quoted_or_rest, push_cmd_tail, strip_outer_quotes};

/// Shared flag-value extractor for `aws` and `az` exec subcommands.
fn extract_flag_values(
    rest: &[String],
    flag_name: &str,
    short_alias: Option<&str>,
    multi: bool,
    non_exec_help_word: bool,
    payloads: &mut Vec<String>,
) {
    let start_len = payloads.len();
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if matches!(arg, "-h" | "--help" | "--version") || (non_exec_help_word && arg == "help") {
            payloads.truncate(start_len);
            return;
        }
        if let Some(v) = arg
            .strip_prefix(flag_name)
            .and_then(|s| s.strip_prefix('='))
        {
            if !v.is_empty() {
                payloads.push(v.to_string());
            }
        } else if let Some(v) = short_alias
            .filter(|&s| !arg.starts_with("--") && arg != s)
            .and_then(|s| arg.strip_prefix(s))
        {
            let val = v.strip_prefix('=').unwrap_or(v);
            if !val.is_empty() {
                payloads.push(val.to_string());
            }
        } else if arg == flag_name || short_alias == Some(arg) {
            i = i.saturating_add(1);
            if multi {
                let start = i;
                while i < rest.len() && !rest[i].starts_with('-') {
                    if !rest[i].is_empty() {
                        payloads.push(rest[i].clone());
                    }
                    i = i.saturating_add(1);
                }
                if i.saturating_sub(start) > 1 {
                    push_cmd_tail(&rest[start..i], payloads);
                }
                continue;
            }
            if let Some(v) = rest.get(i).filter(|s| !s.is_empty()) {
                payloads.push(v.clone());
            }
        }
        i = i.saturating_add(1);
    }
}

fn extract_ssm_commands_from_params(raw: &str, payloads: &mut Vec<String>) {
    let Some(pos) = raw.find("commands") else {
        return;
    };
    let rest = raw[pos + 8..]
        .trim_start()
        .trim_start_matches('"')
        .trim_start();
    let Some(after) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) else {
        return;
    };
    let val = after.trim_start();
    if let Some(inner) = val.strip_prefix('[') {
        let end = inner.find(']').unwrap_or(inner.len());
        for item in inner[..end].split(',') {
            let cmd = strip_outer_quotes(item);
            if !cmd.is_empty() {
                payloads.push(cmd.to_string());
            }
        }
    } else {
        let cmd = extract_leading_quoted_or_rest(val);
        if !cmd.is_empty() {
            payloads.push(cmd.to_string());
        }
    }
}

/// `aws [global-opts] ecs execute-command --command '<cmd>'` | `aws ssm send-command --parameters ...`
pub(super) fn extract_aws_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--ca-bundle --cli-binary-format --cli-connect-timeout --cli-input-json --cli-input-yaml --cli-pager --cli-read-timeout --color --endpoint-url --output --profile --query --region";
    let Some(s) = find_subcommand_index(args, GLOBAL_LONG, &[], (false, false)) else {
        return;
    };
    let after = &args[s + 1..];
    let Some(o) = find_subcommand_index(after, GLOBAL_LONG, &[], (false, false)) else {
        return;
    };
    let rest = &after[o + 1..];
    match (args[s].as_str(), after[o].as_str()) {
        ("ecs", "execute-command") => {
            extract_flag_values(rest, "--command", None, false, true, payloads);
        }
        ("ssm", "send-command") => {
            let mut raw = Vec::new();
            extract_flag_values(rest, "--parameters", None, false, true, &mut raw);
            for p in raw {
                extract_ssm_commands_from_params(&p, payloads);
                payloads.push(p);
            }
        }
        _ => {}
    }
}

/// `az [global-opts] container exec --exec-command`, `az aks command invoke -c/--command`, `az vm run-command invoke --scripts`
pub(super) fn extract_az_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_LONG: &str = "--output --query --subscription";
    let Some(i0) = find_subcommand_index(args, GLOBAL_LONG, &['o'], (false, false)) else {
        return;
    };
    let a1 = &args[i0 + 1..];
    let Some(i1) = find_subcommand_index(a1, GLOBAL_LONG, &['o'], (false, false)) else {
        return;
    };
    if args[i0] == "container" && a1[i1] == "exec" {
        extract_flag_values(
            &a1[i1 + 1..],
            "--exec-command",
            None,
            false,
            false,
            payloads,
        );
        return;
    }
    let a2 = &a1[i1 + 1..];
    let Some(i2) = find_subcommand_index(a2, GLOBAL_LONG, &['o'], (false, false)) else {
        return;
    };
    match (args[i0].as_str(), a1[i1].as_str(), a2[i2].as_str()) {
        ("aks", "command", "invoke") => {
            extract_flag_values(
                &a2[i2 + 1..],
                "--command",
                Some("-c"),
                false,
                false,
                payloads,
            );
        }
        ("vm", "run-command", "invoke") => {
            extract_flag_values(&a2[i2 + 1..], "--scripts", None, true, false, payloads);
        }
        _ => {}
    }
}
