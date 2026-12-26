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
        if matches!(tok, "-H" | "-L" | "-P") || tok.starts_with("-O") {
            i += 1;
            continue;
        }
        if matches!(tok, "-D" | "-f") {
            i += 2;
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
