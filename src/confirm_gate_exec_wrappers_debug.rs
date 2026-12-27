//! Debugger exec-wrapper payload extractors (`gdb`, `lldb`, and future
//! debugger wrappers) split out from `confirm_gate_exec_wrappers_more.rs`
//! (Guardrail #110) to keep every Confirm Gate module well below the 800-LOC
//! modular ceiling.

use super::classifier::match_long_opt;
use super::wrappers::quote_shell_argv;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GdbOptKind {
    NonExec,
    Args,
    Eval,
    Exec,
    TakesValue,
    Other,
}

fn gdb_match_opt(opt: &str) -> Option<GdbOptKind> {
    // GNU gdb uses `getopt_long_only`: both `-opt` and `--opt` accept exact
    // names and unambiguous prefixes.
    const GDB_LONG_OPTS: &[(&str, GdbOptKind)] = &[
        ("--annotate", GdbOptKind::TakesValue),
        ("--args", GdbOptKind::Args),
        ("--batch", GdbOptKind::Other),
        ("--batch-silent", GdbOptKind::Other),
        ("--baud", GdbOptKind::TakesValue),
        ("--cd", GdbOptKind::TakesValue),
        ("--command", GdbOptKind::TakesValue),
        ("--configuration", GdbOptKind::NonExec),
        ("--core", GdbOptKind::TakesValue),
        ("--data-directory", GdbOptKind::TakesValue),
        ("--dbx", GdbOptKind::Other),
        ("--directory", GdbOptKind::TakesValue),
        ("--epoch", GdbOptKind::Other),
        ("--eval-command", GdbOptKind::Eval),
        ("--ex", GdbOptKind::Eval),
        ("--exec", GdbOptKind::Exec),
        ("--fullname", GdbOptKind::Other),
        ("--help", GdbOptKind::NonExec),
        ("--iex", GdbOptKind::Eval),
        ("--init-command", GdbOptKind::TakesValue),
        ("--init-eval-command", GdbOptKind::Eval),
        ("--interpreter", GdbOptKind::TakesValue),
        ("--ix", GdbOptKind::TakesValue),
        ("--nh", GdbOptKind::Other),
        ("--no-escape-args", GdbOptKind::Args),
        ("--nw", GdbOptKind::Other),
        ("--nx", GdbOptKind::Other),
        ("--pid", GdbOptKind::TakesValue),
        ("--quiet", GdbOptKind::Other),
        ("--readnever", GdbOptKind::Other),
        ("--readnow", GdbOptKind::Other),
        ("--return-child-result", GdbOptKind::Other),
        ("--se", GdbOptKind::Exec),
        ("--silent", GdbOptKind::Other),
        ("--statistics", GdbOptKind::Other),
        ("--symbols", GdbOptKind::TakesValue),
        ("--tty", GdbOptKind::TakesValue),
        ("--tui", GdbOptKind::Other),
        ("--version", GdbOptKind::NonExec),
        ("--windows", GdbOptKind::Other),
        ("--write", GdbOptKind::Other),
        ("--xdb", GdbOptKind::Other),
    ];
    match opt {
        "-h" => return Some(GdbOptKind::NonExec),
        "-v" => return Some(GdbOptKind::NonExec),
        "-e" => return Some(GdbOptKind::Exec),
        "-s" | "-c" | "-p" | "-d" | "-x" | "-i" | "-t" | "-b" | "-l" | "-D" => {
            return Some(GdbOptKind::TakesValue);
        }
        "-q" | "-n" | "-f" | "-w" => return Some(GdbOptKind::Other),
        _ => {}
    }
    if opt.starts_with("--") {
        match_long_opt(opt, GDB_LONG_OPTS)
    } else if let Some(rest) = opt.strip_prefix('-') {
        let norm = format!("--{rest}");
        match_long_opt(&norm, GDB_LONG_OPTS)
    } else {
        None
    }
}

fn extract_first_quoted_str(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            let mut out = String::new();
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                if escaped {
                    out.push(b as char);
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    return Some(out);
                } else {
                    out.push(b as char);
                }
                i += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

fn push_python_inline_exec_payloads(
    code: &str,
    payloads: &mut Vec<String>,
    run_args: &mut Vec<String>,
) {
    payloads.push(quote_shell_argv(&[
        "python3".to_string(),
        "-c".to_string(),
        code.to_string(),
    ]));
    for sink in [
        "os.system(",
        "os.popen(",
        "subprocess.run(",
        "subprocess.call(",
        "subprocess.Popen(",
        "subprocess.check_output(",
        "subprocess.check_call(",
    ] {
        if let Some(pos) = code.find(sink) {
            if let Some(cmd) = extract_first_quoted_str(&code[pos + sink.len()..]) {
                let cmd = cmd.trim();
                if !cmd.is_empty() {
                    payloads.push(cmd.to_string());
                }
            }
        }
    }
    if let Some(pos) = code.find("gdb.execute(") {
        if let Some(inner) = extract_first_quoted_str(&code[pos + "gdb.execute(".len()..]) {
            push_gdb_eval_payload(&inner, payloads, run_args);
        }
    }
}

fn push_gdb_eval_payload(cmd_str: &str, payloads: &mut Vec<String>, run_args: &mut Vec<String>) {
    let trimmed = cmd_str.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(rest) = trimmed.strip_prefix('!') {
        let shell_cmd = rest.trim();
        if !shell_cmd.is_empty() {
            payloads.push(shell_cmd.to_string());
        }
        return;
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let head = parts.next().unwrap_or("");
    let rest = parts.next().map(str::trim).unwrap_or("");
    if matches!(head, "sh" | "she" | "shel" | "shell") {
        if !rest.is_empty() {
            payloads.push(rest.to_string());
        }
    } else if head == "pipe" || head == "|" {
        if let Some((_, shell_cmd)) = rest.split_once('|') {
            let shell_cmd = shell_cmd.trim();
            if !shell_cmd.is_empty() {
                payloads.push(shell_cmd.to_string());
            }
        }
    } else if matches!(head, "py" | "pyt" | "pyth" | "pytho" | "python") {
        if !rest.is_empty() {
            push_python_inline_exec_payloads(rest, payloads, run_args);
        }
    } else if matches!(head, "r" | "ru" | "run" | "start" | "starti") {
        run_args.push(rest.to_string());
    }
}

pub(super) fn extract_gdb_payloads(args: &[String], payloads: &mut Vec<String>) {
    // gdb(1) (`getopt_long_only`): both `-opt` and `--opt` (including
    // unambiguous prefixes) are accepted. Extracts `--args`/`--no-escape-args`
    // inferior command lines, `-ex`/`-iex` shell/pipe/!/python escapes, and
    // `[executable] + run <args>` invocations. NonExec flags clear earlier
    // queued payloads since gdb exits before executing `-ex`/`-iex`.
    let start_len = payloads.len();
    let mut i = 0usize;
    let mut exec_bin: Option<String> = None;
    let mut run_args: Vec<String> = Vec::new();
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if exec_bin.is_none() {
                if let Some(bin) = args.get(i + 1) {
                    exec_bin = Some(bin.clone());
                }
            }
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            if exec_bin.is_none() {
                exec_bin = Some(arg.to_string());
            }
            i += 1;
            continue;
        }
        if let Some((opt, val)) = arg.split_once('=') {
            match gdb_match_opt(opt) {
                Some(GdbOptKind::NonExec) => {
                    payloads.truncate(start_len);
                    return;
                }
                Some(GdbOptKind::Eval) => {
                    push_gdb_eval_payload(val, payloads, &mut run_args);
                }
                Some(GdbOptKind::Exec) => {
                    exec_bin = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        match gdb_match_opt(arg) {
            Some(GdbOptKind::NonExec) => {
                payloads.truncate(start_len);
                return;
            }
            Some(GdbOptKind::Args) => {
                if i + 1 < args.len() {
                    let payload = quote_shell_argv(&args[i + 1..]);
                    if !payload.is_empty() {
                        payloads.push(payload);
                    }
                }
                return;
            }
            Some(GdbOptKind::Eval) => {
                if let Some(val) = args.get(i + 1) {
                    push_gdb_eval_payload(val, payloads, &mut run_args);
                }
                i += 2;
                continue;
            }
            Some(GdbOptKind::Exec) => {
                if let Some(val) = args.get(i + 1) {
                    exec_bin = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.clone())
                    };
                }
                i += 2;
                continue;
            }
            Some(GdbOptKind::TakesValue) => {
                i += 2;
                continue;
            }
            Some(GdbOptKind::Other) => {
                i += 1;
                continue;
            }
            None => {}
        }
        // Fail-closed attached short forms (`-e/bin/rm`, `-ex!rm ...`, `-iex!rm ...`).
        if let Some(attached) = arg.strip_prefix("-iex").filter(|s| !s.is_empty()) {
            push_gdb_eval_payload(attached, payloads, &mut run_args);
        } else if let Some(attached) = arg
            .strip_prefix("-ex")
            .filter(|s| !s.is_empty() && !s.starts_with("ec"))
        {
            push_gdb_eval_payload(attached, payloads, &mut run_args);
        } else if let Some(attached) = arg
            .strip_prefix("-e")
            .filter(|s| s.starts_with('/') || s.starts_with('.'))
        {
            exec_bin = Some(attached.to_string());
        }
        i += 1;
    }
    if let Some(bin) = exec_bin {
        let quoted_bin = quote_shell_argv(&[bin]);
        for ra in run_args {
            if ra.is_empty() {
                payloads.push(quoted_bin.clone());
            } else {
                payloads.push(format!("{quoted_bin} {ra}"));
            }
        }
    }
}

fn push_lldb_one_line_payload(
    cmd_str: &str,
    payloads: &mut Vec<String>,
    run_args: &mut Vec<String>,
) {
    let trimmed = cmd_str.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let head = parts.next().unwrap_or("");
    let rest = parts.next().map(str::trim).unwrap_or("");
    if head == "shell" {
        if !rest.is_empty() {
            payloads.push(rest.to_string());
        }
    } else if head.starts_with("pla") && "platform".starts_with(head) {
        let mut sub_parts = rest.splitn(2, char::is_whitespace);
        let sub = sub_parts.next().unwrap_or("");
        let sub_rest = sub_parts.next().map(str::trim).unwrap_or("");
        if sub.starts_with("sh") && "shell".starts_with(sub) && !sub_rest.is_empty() {
            payloads.push(sub_rest.to_string());
        }
    } else if head == "script" {
        if !rest.is_empty() {
            push_python_inline_exec_payloads(rest, payloads, run_args);
        }
    } else if matches!(head, "r" | "run") {
        run_args.push(rest.to_string());
    } else if head.starts_with("pr") && "process".starts_with(head) {
        let mut sub_parts = rest.splitn(2, char::is_whitespace);
        let sub = sub_parts.next().unwrap_or("");
        let sub_rest = sub_parts.next().map(str::trim).unwrap_or("");
        if sub.starts_with('l') && "launch".starts_with(sub) {
            let launch_args = if let Some((_, after_dd)) = sub_rest.split_once("--") {
                after_dd.trim()
            } else {
                sub_rest
            };
            run_args.push(launch_args.to_string());
        }
    }
}

pub(super) fn extract_lldb_payloads(args: &[String], payloads: &mut Vec<String>) {
    // lldb(1): `lldb [options] [--] [executable [args...]]`
    // Extracts `--` target + inferior args, `-f`/`--file` + `-- <args...>`,
    // `-o`/`-O`/`-k` (including attached and bundled short flags) `platform shell`/
    // `shell`/`script` escapes, and `run`/`process launch`. NonExec flags clear
    // earlier queued payloads since lldb exits on help/version/python-path.
    const LLDB_VALUE_LONG_OPTS: &[&str] = &[
        "--arch",
        "--attach-name",
        "--attach-pid",
        "--capture-path",
        "--core",
        "--repl-language",
        "--replay",
        "--script-language",
        "--source",
        "--source-before-file",
        "--source-on-crash",
    ];
    let start_len = payloads.len();
    let mut i = 0usize;
    let mut exec_bin: Option<String> = None;
    let mut run_args: Vec<String> = Vec::new();
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "--help" | "--version" | "--python-path") {
            payloads.truncate(start_len);
            return;
        }
        if arg == "--" {
            let rest = &args[i + 1..];
            if let Some(bin) = &exec_bin {
                let mut argv = Vec::with_capacity(1 + rest.len());
                argv.push(bin.clone());
                argv.extend_from_slice(rest);
                let payload = quote_shell_argv(&argv);
                if !payload.is_empty() {
                    payloads.push(payload);
                }
            } else if !rest.is_empty() {
                exec_bin = Some(rest[0].clone());
                let payload = quote_shell_argv(rest);
                if !payload.is_empty() {
                    payloads.push(payload);
                }
            }
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            if exec_bin.is_none() {
                exec_bin = Some(arg.to_string());
            }
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            if let Some((opt, val)) = arg.split_once('=') {
                if matches!(
                    opt,
                    "--one-line" | "--one-line-before-file" | "--one-line-on-crash"
                ) {
                    push_lldb_one_line_payload(val, payloads, &mut run_args);
                } else if opt == "--file" {
                    exec_bin = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
                i += 1;
                continue;
            }
            if matches!(
                arg,
                "--one-line" | "--one-line-before-file" | "--one-line-on-crash"
            ) {
                if let Some(val) = args.get(i + 1) {
                    push_lldb_one_line_payload(val, payloads, &mut run_args);
                }
                i += 2;
                continue;
            }
            if arg == "--file" {
                if let Some(val) = args.get(i + 1) {
                    exec_bin = if val.trim().is_empty() {
                        None
                    } else {
                        Some(val.clone())
                    };
                }
                i += 2;
                continue;
            }
            i += if LLDB_VALUE_LONG_OPTS.contains(&arg) {
                2
            } else {
                1
            };
            continue;
        }
        // Short option or short-option bundle (`-o'...'`, `-bo '...'`, `-f/bin/rm`, `-bh`).
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if matches!(ch, 'h' | 'v' | 'P') {
                payloads.truncate(start_len);
                return;
            }
            if matches!(ch, 'o' | 'O' | 'k') {
                let attached = &arg[1 + byte_idx + ch.len_utf8()..];
                if !attached.is_empty() {
                    push_lldb_one_line_payload(attached, payloads, &mut run_args);
                } else {
                    if let Some(val) = args.get(i + 1) {
                        push_lldb_one_line_payload(val, payloads, &mut run_args);
                    }
                    takes_next = true;
                }
                break;
            }
            if ch == 'f' {
                let attached = &arg[1 + byte_idx + ch.len_utf8()..];
                if !attached.is_empty() {
                    exec_bin = if attached.trim().is_empty() {
                        None
                    } else {
                        Some(attached.to_string())
                    };
                } else {
                    if let Some(val) = args.get(i + 1) {
                        exec_bin = if val.trim().is_empty() {
                            None
                        } else {
                            Some(val.clone())
                        };
                    }
                    takes_next = true;
                }
                break;
            }
            if "acnpsSKlr".contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if let Some(bin) = exec_bin {
        let quoted_bin = quote_shell_argv(&[bin]);
        for ra in run_args {
            if ra.is_empty() {
                payloads.push(quoted_bin.clone());
            } else {
                payloads.push(format!("{quoted_bin} {ra}"));
            }
        }
    }
}
