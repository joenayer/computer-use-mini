//! Wrapped-command payload extraction and `find`/`xargs` argument scanners for
//! the Local Unbypassable Confirm Gate.
//!
//! Extracted from `confirm_gate_classifier.rs` to keep every Confirm Gate
//! module well below the 1,000-LOC maintainability ceiling while preserving
//! fail-closed recursive classification on shell wrappers (`sh`/`bash`/`zsh`/
//! `fish`/`eval`/`pwsh`/`cmd`), `xargs`, and `find`.

fn quote_shell_argv(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|t| format!("'{}'", t.replace('\'', "'\"'\"'")))
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn extract_wrapped_shell_payloads(cmd: &str, args: &[String]) -> Vec<String> {
    let mut payloads = Vec::new();
    match cmd {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish" => {
            let is_fish = cmd == "fish";
            let mut saw_c = false;
            let mut i = 0usize;
            while i < args.len() {
                let arg = args[i].as_str();
                if arg == "--" {
                    if saw_c {
                        if let Some(next) = args.get(i + 1) {
                            payloads.push(next.clone());
                        }
                    }
                    break;
                }
                if is_fish && matches!(arg, "-C" | "--init-command" | "-c" | "--command") {
                    if let Some(next) = args.get(i + 1) {
                        payloads.push(next.clone());
                    }
                    i += 2;
                    continue;
                }
                if is_fish {
                    if let Some(inline) = arg
                        .strip_prefix("--init-command=")
                        .or_else(|| arg.strip_prefix("-C").filter(|s| !s.is_empty()))
                        .or_else(|| arg.strip_prefix("-c").filter(|s| !s.is_empty()))
                    {
                        payloads.push(inline.to_string());
                        i += 1;
                        continue;
                    }
                }
                if let Some(inline) = arg.strip_prefix("--command=") {
                    payloads.push(inline.to_string());
                    i += 1;
                    continue;
                }
                if matches!(arg, "--rcfile" | "--init-file") {
                    i += 2;
                    continue;
                }
                if arg == "--command" {
                    saw_c = true;
                    i += 1;
                    continue;
                }
                if arg.starts_with("--") {
                    i += 1;
                    continue;
                }
                if (arg.starts_with('-') || arg.starts_with('+')) && arg.len() > 1 {
                    let is_minus = arg.starts_with('-');
                    let mut chars = arg[1..].chars().peekable();
                    let mut takes_next = false;
                    while let Some(ch) = chars.next() {
                        if is_minus && ch == 'c' {
                            saw_c = true;
                        } else if ch == 'o' || ch == 'O' {
                            if chars.peek().is_none() {
                                takes_next = true;
                            }
                            break;
                        }
                    }
                    i += if takes_next { 2 } else { 1 };
                    continue;
                }
                // First positional operand: inline command if -c was seen, else script path.
                if saw_c {
                    payloads.push(arg.to_string());
                }
                break;
            }
        }
        "eval" => {
            let rest = if args.first().map(String::as_str) == Some("--") {
                &args[1..]
            } else {
                args
            };
            if !rest.is_empty() {
                payloads.push(rest.join(" "));
            }
        }
        "pwsh" | "powershell" => {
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
                    && (flag == "c"
                        || flag == "cmd"
                        || (flag.len() >= 2 && "command".starts_with(flag)))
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
        "cmd" => {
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
        "xargs" => {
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
        "env" => {
            extract_env_split_string_payloads(args, &mut payloads);
        }
        "su" => {
            extract_flag_c_wrapper_payloads(
                args,
                &["--command", "--session-command"],
                &[
                    "-s",
                    "--shell",
                    "-g",
                    "--group",
                    "-G",
                    "--supp-group",
                    "-w",
                    "--whitelist-environment",
                ],
                "sgGw",
                "",
                &mut payloads,
            );
        }
        "script" => {
            extract_flag_c_wrapper_payloads(
                args,
                &["--command"],
                &[
                    "-I",
                    "--log-in",
                    "-O",
                    "--log-out",
                    "-B",
                    "--log-io",
                    "-T",
                    "--log-timing",
                    "-m",
                    "--logging-format",
                    "-o",
                    "--output-limit",
                    "-E",
                    "--echo",
                ],
                "IOBTmoE",
                "t",
                &mut payloads,
            );
        }
        "watch" => {
            extract_watch_payloads(args, &mut payloads);
        }
        "flock" => {
            extract_flock_payloads(args, &mut payloads);
        }
        "runuser" => {
            extract_runuser_payloads(args, &mut payloads);
        }
        "find" => {
            let mut i = find_skip_leading_options(args);
            while i < args.len() {
                let tok = args[i].as_str();
                if matches!(tok, "-exec" | "-execdir" | "-ok" | "-okdir") {
                    let start = i + 1;
                    let j = find_exec_clause_end(args, tok, start);
                    if j > start {
                        payloads.push(quote_shell_argv(&args[start..j]));
                    }
                    i = if j < args.len() { j + 1 } else { j };
                    continue;
                }
                i += 1 + find_primary_arity(tok);
            }
        }
        _ => {}
    }
    payloads
}

pub(super) fn env_has_split_string(args: &[String]) -> bool {
    find_env_split_string(args).is_some()
}

fn find_env_split_string(args: &[String]) -> Option<(&str, &[String])> {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if let Some(inline) = arg.strip_prefix("--split-string=") {
            return Some((inline, &args[i + 1..]));
        }
        if arg == "--split-string" {
            let next = args.get(i + 1).map(String::as_str).unwrap_or("");
            let trailing = if i + 2 < args.len() {
                &args[i + 2..]
            } else {
                &[]
            };
            return Some((next, trailing));
        }
        if matches!(arg, "-u" | "--unset" | "-C" | "--chdir") {
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if ch == 'S' {
                let rest_in_tok = &arg[1 + byte_idx + ch.len_utf8()..];
                if !rest_in_tok.is_empty() {
                    return Some((rest_in_tok, &args[i + 1..]));
                }
                let next = args.get(i + 1).map(String::as_str).unwrap_or("");
                let trailing = if i + 2 < args.len() {
                    &args[i + 2..]
                } else {
                    &[]
                };
                return Some((next, trailing));
            }
            if matches!(ch, 'u' | 'C') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    None
}

fn extract_env_split_string_payloads(args: &[String], payloads: &mut Vec<String>) {
    if let Some((split_str, trailing)) = find_env_split_string(args) {
        push_split_payload(split_str, trailing, payloads);
    }
}

fn decode_env_split_string(split_str: &str) -> String {
    let mut out = String::with_capacity(split_str.len());
    let mut chars = split_str.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(ch) = chars.next() {
        if !in_double && ch == '\'' {
            in_single = !in_single;
            out.push(ch);
        } else if !in_single && ch == '"' {
            in_double = !in_double;
            out.push(ch);
        } else if !in_single && ch == '\\' {
            match chars.next() {
                Some('_') => out.push(' '),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn push_split_payload(split_str: &str, trailing: &[String], payloads: &mut Vec<String>) {
    let decoded = decode_env_split_string(split_str);
    let trimmed = decoded.trim();
    if trimmed.is_empty() && trailing.is_empty() {
        return;
    }
    if trailing.is_empty() {
        payloads.push(format!("env {decoded}"));
    } else if trimmed.is_empty() {
        payloads.push(format!("env {}", quote_shell_argv(trailing)));
    } else {
        payloads.push(format!("env {decoded} {}", quote_shell_argv(trailing)));
    }
}

fn extract_flag_c_wrapper_payloads(
    args: &[String],
    cmd_long_flags: &[&str],
    value_flags: &[&str],
    short_value_chars: &str,
    optional_short_value_chars: &str,
    payloads: &mut Vec<String>,
) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some(inline) = cmd_long_flags
            .iter()
            .find_map(|f| arg.strip_prefix(f).and_then(|rest| rest.strip_prefix('=')))
        {
            if !inline.is_empty() {
                payloads.push(inline.to_string());
            }
            i += 1;
            continue;
        }
        if cmd_long_flags.contains(&arg) || arg == "-c" {
            if let Some(next) = args.get(i + 1) {
                payloads.push(next.clone());
            }
            i += 2;
            continue;
        }
        if value_flags.contains(&arg) {
            i += 2;
            continue;
        }
        if arg.starts_with("--") || !arg.starts_with('-') || arg.len() == 1 {
            i += 1;
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if ch == 'c' {
                let rest = &arg[1 + byte_idx + ch.len_utf8()..];
                if !rest.is_empty() {
                    payloads.push(rest.to_string());
                } else {
                    if let Some(next) = args.get(i + 1) {
                        payloads.push(next.clone());
                    }
                    takes_next = true;
                }
                break;
            }
            if optional_short_value_chars.contains(ch) {
                break;
            }
            if short_value_chars.contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WatchLongOptKind {
    Exec,
    TakesValue,
    Other,
}

fn watch_long_opt_kind(arg: &str) -> WatchLongOptKind {
    if arg.contains('=') {
        return WatchLongOptKind::Other;
    }
    const WATCH_LONG_OPTS: &[(&str, WatchLongOptKind)] = &[
        ("--beep", WatchLongOptKind::Other),
        ("--chgexit", WatchLongOptKind::Other),
        ("--color", WatchLongOptKind::Other),
        ("--differences", WatchLongOptKind::Other),
        ("--equexit", WatchLongOptKind::TakesValue),
        ("--errexit", WatchLongOptKind::Other),
        ("--exec", WatchLongOptKind::Exec),
        ("--follow", WatchLongOptKind::Other),
        ("--help", WatchLongOptKind::Other),
        ("--interval", WatchLongOptKind::TakesValue),
        ("--no-color", WatchLongOptKind::Other),
        ("--no-rerun", WatchLongOptKind::Other),
        ("--no-title", WatchLongOptKind::Other),
        ("--no-wrap", WatchLongOptKind::Other),
        ("--precise", WatchLongOptKind::Other),
        ("--shotsdir", WatchLongOptKind::TakesValue),
        ("--version", WatchLongOptKind::Other),
    ];
    super::classifier::match_long_opt(arg, WATCH_LONG_OPTS).unwrap_or(WatchLongOptKind::Other)
}

fn extract_watch_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    let mut exec_mode = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            match watch_long_opt_kind(arg) {
                WatchLongOptKind::Exec => {
                    exec_mode = true;
                    i += 1;
                }
                WatchLongOptKind::TakesValue => {
                    i += 2;
                }
                WatchLongOptKind::Other => {
                    i += 1;
                }
            }
            continue;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut takes_next = false;
        while let Some(ch) = chars.next() {
            if ch == 'x' {
                exec_mode = true;
            } else if ch == 'd' {
                break;
            } else if matches!(ch, 'n' | 'q' | 's') {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if i < args.len() {
        if exec_mode {
            payloads.push(quote_shell_argv(&args[i..]));
        } else {
            payloads.push(args[i..].join(" "));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlockLongOptKind {
    Command,
    TakesValue,
    Other,
}

fn flock_long_opt_kind(opt: &str) -> FlockLongOptKind {
    const FLOCK_LONG_OPTS: &[(&str, FlockLongOptKind)] = &[
        ("--close", FlockLongOptKind::Other),
        ("--command", FlockLongOptKind::Command),
        ("--conflict-exit-code", FlockLongOptKind::TakesValue),
        ("--exclusive", FlockLongOptKind::Other),
        ("--help", FlockLongOptKind::Other),
        ("--nb", FlockLongOptKind::Other),
        ("--no-fork", FlockLongOptKind::Other),
        ("--nonblock", FlockLongOptKind::Other),
        ("--shared", FlockLongOptKind::Other),
        ("--timeout", FlockLongOptKind::TakesValue),
        ("--unlock", FlockLongOptKind::Other),
        ("--verbose", FlockLongOptKind::Other),
        ("--version", FlockLongOptKind::Other),
        ("--wait", FlockLongOptKind::TakesValue),
    ];
    super::classifier::match_long_opt(opt, FLOCK_LONG_OPTS).unwrap_or(FlockLongOptKind::Other)
}

fn extract_flock_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            if let Some((opt, val)) = arg.split_once('=') {
                if flock_long_opt_kind(opt) == FlockLongOptKind::Command && !val.is_empty() {
                    payloads.push(val.to_string());
                }
                i += 1;
                continue;
            }
            match flock_long_opt_kind(arg) {
                FlockLongOptKind::Command => {
                    if let Some(cmd_str) = args.get(i + 1) {
                        payloads.push(cmd_str.clone());
                    }
                    i += 2;
                }
                FlockLongOptKind::TakesValue => {
                    i += 2;
                }
                FlockLongOptKind::Other => {
                    i += 1;
                }
            }
            continue;
        }
        if let Some(rest) = arg.strip_prefix("-c") {
            if !rest.is_empty() {
                payloads.push(rest.to_string());
                i += 1;
            } else {
                if let Some(cmd_str) = args.get(i + 1) {
                    payloads.push(cmd_str.clone());
                }
                i += 2;
            }
            continue;
        }
        i += if super::classifier::short_flag_takes_next(arg, "wE") {
            2
        } else {
            1
        };
    }
    // Skip <file>|<directory>|<fd> positional operand.
    if i >= args.len() {
        return;
    }
    i += 1;
    if i >= args.len() {
        return;
    }
    let next = args[i].as_str();
    if let Some(rest) = next.strip_prefix("-c") {
        if !rest.is_empty() {
            payloads.push(rest.to_string());
        } else if let Some(cmd_str) = args.get(i + 1) {
            payloads.push(cmd_str.clone());
        }
    } else if let Some((opt, val)) = next.split_once('=') {
        if flock_long_opt_kind(opt) == FlockLongOptKind::Command {
            if !val.is_empty() {
                payloads.push(val.to_string());
            }
        } else {
            payloads.push(quote_shell_argv(&args[i..]));
        }
    } else if flock_long_opt_kind(next) == FlockLongOptKind::Command {
        if let Some(cmd_str) = args.get(i + 1) {
            payloads.push(cmd_str.clone());
        }
    } else {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunuserLongOptKind {
    Command,
    User,
    TakesValue,
    Other,
}

fn runuser_long_opt_kind(opt: &str) -> RunuserLongOptKind {
    const RUNUSER_LONG_OPTS: &[(&str, RunuserLongOptKind)] = &[
        ("--command", RunuserLongOptKind::Command),
        ("--fast", RunuserLongOptKind::Other),
        ("--group", RunuserLongOptKind::TakesValue),
        ("--help", RunuserLongOptKind::Other),
        ("--login", RunuserLongOptKind::Other),
        ("--preserve-environment", RunuserLongOptKind::Other),
        ("--pty", RunuserLongOptKind::Other),
        ("--session-command", RunuserLongOptKind::Command),
        ("--shell", RunuserLongOptKind::TakesValue),
        ("--supp-group", RunuserLongOptKind::TakesValue),
        ("--user", RunuserLongOptKind::User),
        ("--version", RunuserLongOptKind::Other),
        ("--whitelist-environment", RunuserLongOptKind::TakesValue),
    ];
    super::classifier::match_long_opt(opt, RUNUSER_LONG_OPTS).unwrap_or(RunuserLongOptKind::Other)
}

fn extract_runuser_payloads(args: &[String], payloads: &mut Vec<String>) {
    let mut i = 0usize;
    let mut has_user = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if has_user && i + 1 < args.len() {
                payloads.push(quote_shell_argv(&args[i + 1..]));
            }
            break;
        }
        if arg.starts_with("--") {
            if let Some((opt, val)) = arg.split_once('=') {
                match runuser_long_opt_kind(opt) {
                    RunuserLongOptKind::Command => {
                        if !val.is_empty() {
                            payloads.push(val.to_string());
                        }
                    }
                    RunuserLongOptKind::User => has_user = true,
                    RunuserLongOptKind::TakesValue | RunuserLongOptKind::Other => {}
                }
                i += 1;
                continue;
            }
            match runuser_long_opt_kind(arg) {
                RunuserLongOptKind::Command => {
                    if let Some(next) = args.get(i + 1) {
                        payloads.push(next.clone());
                    }
                    i += 2;
                }
                RunuserLongOptKind::User => {
                    has_user = true;
                    i += 2;
                }
                RunuserLongOptKind::TakesValue => {
                    i += 2;
                }
                RunuserLongOptKind::Other => {
                    i += 1;
                }
            }
            continue;
        }
        if !arg.starts_with('-') || arg.len() == 1 {
            if has_user {
                payloads.push(quote_shell_argv(&args[i..]));
                break;
            }
            i += 1;
            continue;
        }
        let mut chars = arg[1..].char_indices().peekable();
        let mut takes_next = false;
        while let Some((byte_idx, ch)) = chars.next() {
            if ch == 'c' {
                let rest = &arg[1 + byte_idx + ch.len_utf8()..];
                if !rest.is_empty() {
                    payloads.push(rest.to_string());
                } else {
                    if let Some(next) = args.get(i + 1) {
                        payloads.push(next.clone());
                    }
                    takes_next = true;
                }
                break;
            }
            if ch == 'u' {
                has_user = true;
                takes_next = chars.peek().is_none();
                break;
            }
            if "sgGw".contains(ch) {
                takes_next = chars.peek().is_none();
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
}

fn xargs_long_opt_takes_value(arg: &str) -> bool {
    if !arg.starts_with("--") || arg.len() <= 2 || arg.contains('=') {
        return false;
    }
    const XARGS_LONG_OPTS: &[(&str, bool)] = &[
        ("--arg-file", true),
        ("--delimiter", true),
        ("--eof", false),
        ("--exit", false),
        ("--help", false),
        ("--interactive", false),
        ("--max-args", true),
        ("--max-chars", true),
        ("--max-lines", false),
        ("--max-procs", true),
        ("--no-run-if-empty", false),
        ("--null", false),
        ("--open-tty", false),
        ("--process-slot-var", true),
        ("--replace", false),
        ("--show-limits", false),
        ("--verbose", false),
        ("--version", false),
    ];
    let mut matched_takes_value: Option<bool> = None;
    let mut match_count = 0usize;
    for &(name, takes_value) in XARGS_LONG_OPTS {
        if name == arg {
            return takes_value;
        }
        if name.starts_with(arg) {
            matched_takes_value = Some(takes_value);
            match_count += 1;
        }
    }
    match_count == 1 && matched_takes_value == Some(true)
}

/// Skip `find` leading options (`-H`, `-L`, `-P`, `-O<n>`, `-D <opts>`,
/// BSD `-f <path>`, and `--`). In GNU `find`, `--` terminates only leading
/// options; subsequent `-`-prefixed tokens (such as `-delete` or `-exec`)
/// remain active expression primaries, while `-D` and `-f` are no longer
/// accepted as value-taking options after `--` or any starting path.
fn find_skip_leading_options(args: &[String]) -> usize {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            return i + 1;
        }
        if matches!(tok, "-H" | "-L" | "-P" | "-O0" | "-O1" | "-O2" | "-O3") {
            i += 1;
            continue;
        }
        if matches!(tok, "-D" | "-f") {
            i = (i + 2).min(args.len());
            continue;
        }
        break;
    }
    i
}

/// Validate GNU `find`'s `-newerXY` primary suffix: `X` in `[aBcm]`, `Y` in
/// `[aBcmt]`. Invalid suffixes return `false` so they fail closed (arity 0)
/// instead of swallowing a following `-delete` or `-exec` primary.
fn is_valid_newer_xy(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix("-newer") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() == 2
        && matches!(bytes[0], b'a' | b'B' | b'c' | b'm')
        && matches!(bytes[1], b'a' | b'B' | b'c' | b'm' | b't')
}

fn find_primary_arity(tok: &str) -> usize {
    if tok == "-fprintf" {
        return 2;
    }
    const ONE_ARG_PRIMARIES: &[&str] = &[
        "-name",
        "-iname",
        "-path",
        "-ipath",
        "-wholename",
        "-iwholename",
        "-lname",
        "-ilname",
        "-regex",
        "-iregex",
        "-regextype",
        "-type",
        "-xtype",
        "-user",
        "-group",
        "-uid",
        "-gid",
        "-perm",
        "-size",
        "-links",
        "-inum",
        "-samefile",
        "-fstype",
        "-context",
        "-maxdepth",
        "-mindepth",
        "-mtime",
        "-atime",
        "-ctime",
        "-mmin",
        "-amin",
        "-cmin",
        "-used",
        "-newer",
        "-anewer",
        "-cnewer",
        "-printf",
        "-fprint",
        "-fprint0",
        "-fls",
        "-files0-from",
    ];
    if ONE_ARG_PRIMARIES.contains(&tok) || is_valid_newer_xy(tok) {
        return 1;
    }
    0
}

fn find_exec_clause_end(args: &[String], primary: &str, start: usize) -> usize {
    let allows_plus = matches!(primary, "-exec" | "-execdir");
    let mut j = start;
    while j < args.len() {
        let tok = args[j].as_str();
        if tok == ";" || (allows_plus && tok == "+" && j > start && args[j - 1] == "{}") {
            break;
        }
        j += 1;
    }
    j
}

pub(super) fn find_has_delete_primary(args: &[String]) -> bool {
    let mut i = find_skip_leading_options(args);
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "-delete" {
            return true;
        }
        if matches!(tok, "-exec" | "-execdir" | "-ok" | "-okdir") {
            let j = find_exec_clause_end(args, tok, i + 1);
            i = if j < args.len() { j + 1 } else { j };
            continue;
        }
        i += 1 + find_primary_arity(tok);
    }
    false
}
