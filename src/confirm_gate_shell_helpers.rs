//! Extracted shell & `xargs` payload helpers for `confirm_gate_wrappers.rs`.
//!
//! Keeps `confirm_gate_wrappers.rs` well below its 720-LOC ceiling while
//! preserving identical fail-closed extraction semantics for `pwsh`/`powershell`,
//! `cmd`, and `xargs`.

use super::wrappers::{quote_shell_argv, xargs_long_opt_takes_value};

pub(super) fn extract_pwsh_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VALUE_FLAGS: &[&str] = &[
        "executionpolicy",
        "ep",
        "windowstyle",
        "w",
        "inputformat",
        "if",
        "outputformat",
        "of",
        "version",
        "v",
        "workingdirectory",
        "wd",
        "configurationname",
        "config",
        "settingsfile",
    ];
    let mut i = 0usize;
    while i < args.len() {
        let lc = args[i].to_ascii_lowercase();
        let is_flag = lc.starts_with('-') || lc.starts_with('/');
        let flag = lc.trim_start_matches(['-', '/']);
        if is_flag && VALUE_FLAGS.contains(&flag) {
            i += 2;
            continue;
        }
        if is_flag && matches!(flag, "f" | "file") {
            break;
        }
        if is_flag
            && (flag == "c" || flag == "cmd" || (flag.len() >= 2 && "command".starts_with(flag)))
        {
            let rest = &args[i + 1..];
            if !rest.is_empty() {
                payloads.push(rest.join(" "));
            }
            break;
        }
        i += 1;
    }
}

pub(super) fn extract_cmd_payloads(args: &[String], payloads: &mut Vec<String>) {
    for (i, arg) in args.iter().enumerate() {
        let lc = arg.to_ascii_lowercase();
        if matches!(lc.as_str(), "/c" | "/k" | "-c" | "-k") {
            let rest = &args[i + 1..];
            if !rest.is_empty() {
                payloads.push(rest.join(" "));
            }
            break;
        }
        if (lc.starts_with("/c") || lc.starts_with("/k")) && arg.len() > 2 {
            let mut parts = vec![arg[2..].to_string()];
            parts.extend(args[i + 1..].iter().cloned());
            payloads.push(parts.join(" "));
            break;
        }
    }
}

pub(super) fn extract_xargs_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if xargs_long_opt_takes_value(arg) {
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let mut chars = arg[1..].chars().peekable();
            let mut takes_next = false;
            while let Some(ch) = chars.next() {
                if "ILnPsEdaJRS".contains(ch) {
                    takes_next = chars.peek().is_none();
                    break;
                }
                if "eil".contains(ch) {
                    break;
                }
            }
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        break;
    }
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}
