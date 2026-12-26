//! High-risk shell and desktop action classifier for the Local Unbypassable Confirm Gate.
//!
//! Extracted from `confirm_gate.rs` to keep both modules well below the 1,000-LOC
//! maintainability ceiling while enforcing fail-closed classification on deeply
//! nested shell substitutions, destructive git ref operations, and admin API access.

use super::HighRiskAction;
use crate::guard;
use serde_json::Value;

const MAX_SUMMARY_PREVIEW_CHARS: usize = 160;

/// Maximum recursive command-substitution depth (`$(...)` / `` `...` ``) allowed
/// before the classifier fails closed with `"excessive_shell_nesting"`.
const MAX_SHELL_SUBSTITUTION_DEPTH: usize = 4;

/// Unescape one layer of POSIX backtick escapes (`\\` -> `\`, `` \` `` -> `` ` ``,
/// `\$` -> `$`) so nested backtick substitutions like `` `echo \`rm -rf /\`` ``
/// are recursively parsed and subject to `MAX_SHELL_SUBSTITUTION_DEPTH`.
fn unescape_backtick_inner(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&next) = chars.peek() {
                if matches!(next, '\\' | '`' | '$') {
                    out.push(next);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

fn percent_decode_ascii_lower(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                let b = ((hi << 4) | lo) as u8;
                out.push(b.to_ascii_lowercase());
                i += 3;
                continue;
            }
        }
        out.push(bytes[i].to_ascii_lowercase());
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Check whether a lowercased CLI argument references `/api/admin` either
/// directly, after percent-decoding (e.g. `/api/%61dmin`), or after resolving
/// `.` / `..` dot segments (e.g. `/api/./admin`, `/api/x/../admin`).
fn contains_admin_api_path(lc_arg: &str) -> bool {
    if lc_arg.contains("/api/admin") {
        return true;
    }
    let decoded = percent_decode_ascii_lower(&percent_decode_ascii_lower(lc_arg));
    if decoded.contains("/api/admin") {
        return true;
    }
    for token in decoded.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '?' | '#' | '(' | ')' | ';' | ',')
    }) {
        if !token.contains('/') {
            continue;
        }
        let mut stack: Vec<&str> = Vec::new();
        for seg in token.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                other => stack.push(other),
            }
        }
        let normalized = format!("/{}", stack.join("/"));
        if normalized.contains("/api/admin") {
            return true;
        }
    }
    false
}

pub(super) fn preview_text(s: &str) -> String {
    let clean: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() <= MAX_SUMMARY_PREVIEW_CHARS {
        return clean;
    }
    let mut out: String = clean.chars().take(MAX_SUMMARY_PREVIEW_CHARS).collect();
    out.push('…');
    out
}

/// Split a shell command into quote-aware segments delimited by `;`, `&&`, `||`,
/// `|`, `&`, `\n`, `(`, `)`, preserving inert quoted strings while also
/// extracting and recursively splitting unescaped `$(...)` and `` `...` ``
/// command substitutions inside double quotes or unquoted text.
///
/// Fails closed with `Err("excessive_shell_nesting")` if command substitution
/// nesting exceeds `MAX_SHELL_SUBSTITUTION_DEPTH`.
fn split_shell_segments_depth(cmd: &str, depth: usize) -> Result<Vec<Vec<String>>, &'static str> {
    if depth > MAX_SHELL_SUBSTITUTION_DEPTH {
        return Err("excessive_shell_nesting");
    }
    let normalized = cmd.replace("\\\r\n", "").replace("\\\n", "");
    let chars: Vec<char> = normalized.chars().collect();
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_seg: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            current_tok.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        // Extract unescaped command substitutions $(...) and `...` even inside double quotes
        if !in_single && ch == '$' && chars.get(i + 1) == Some(&'(') {
            let start = i + 2;
            let mut paren_depth = 1usize;
            let mut j = start;
            let mut sub_esc = false;
            let mut sub_sq = false;
            let mut sub_dq = false;
            while j < chars.len() && paren_depth > 0 {
                let c = chars[j];
                if sub_esc {
                    sub_esc = false;
                } else if c == '\\' && !sub_sq {
                    sub_esc = true;
                } else if c == '\'' && !sub_dq {
                    sub_sq = !sub_sq;
                } else if c == '"' && !sub_sq {
                    sub_dq = !sub_dq;
                } else if !sub_sq && !sub_dq {
                    if c == '(' {
                        paren_depth += 1;
                    } else if c == ')' {
                        paren_depth -= 1;
                    }
                }
                j += 1;
            }
            let end = if paren_depth == 0 { j - 1 } else { j };
            let inner: String = chars[start..end].iter().collect();
            segments.extend(split_shell_segments_depth(&inner, depth + 1)?);
            i = j;
            continue;
        }
        if !in_single && ch == '`' {
            let start = i + 1;
            let mut j = start;
            let mut sub_esc = false;
            while j < chars.len() {
                let c = chars[j];
                if sub_esc {
                    sub_esc = false;
                } else if c == '\\' {
                    sub_esc = true;
                } else if c == '`' {
                    break;
                }
                j += 1;
            }
            let raw_inner: String = chars[start..j].iter().collect();
            let inner = unescape_backtick_inner(&raw_inner);
            segments.extend(split_shell_segments_depth(&inner, depth + 1)?);
            i = (j + 1).min(chars.len());
            continue;
        }
        if !in_single && !in_double {
            if matches!(ch, ';' | '|' | '&' | '\n' | '\r' | '(' | ')') {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                if !current_seg.is_empty() {
                    segments.push(std::mem::take(&mut current_seg));
                }
                i += 1;
                continue;
            }
            if ch.is_whitespace() {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                i += 1;
                continue;
            }
        }
        current_tok.push(ch);
        i += 1;
    }
    if !current_tok.is_empty() {
        current_seg.push(current_tok);
    }
    if !current_seg.is_empty() {
        segments.push(current_seg);
    }
    Ok(segments)
}

fn base_command_name(tok: &str) -> String {
    let lower = tok.to_ascii_lowercase();
    let after_slash = lower.rsplit('/').next().unwrap_or(&lower);
    let after_bslash = after_slash.rsplit('\\').next().unwrap_or(after_slash);
    after_bslash
        .strip_suffix(".exe")
        .unwrap_or(after_bslash)
        .to_string()
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    match wrapper {
        "sudo" | "doas" => matches!(
            flag,
            "-u" | "-g" | "-C" | "-D" | "-p" | "-h" | "-r" | "-t" | "-T" | "-U"
        ),
        "nice" => matches!(flag, "-n" | "--adjustment"),
        "env" => matches!(
            flag,
            "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
        ),
        "exec" => flag == "-a",
        "timeout" => matches!(flag, "-k" | "--kill-after" | "-s" | "--signal"),
        _ => false,
    }
}

fn unwrap_command_segment(seg: &[String]) -> Option<(String, &[String])> {
    let mut idx = 0usize;
    while idx < seg.len() {
        let raw = &seg[idx];
        if is_env_assignment(raw) {
            idx += 1;
            continue;
        }
        let base = base_command_name(raw);
        match base.as_str() {
            "env" | "command" | "nohup" | "exec" | "sudo" | "doas" | "nice" | "time" => {
                idx += 1;
                while idx < seg.len() && seg[idx].starts_with('-') {
                    let flag = seg[idx].as_str();
                    idx += 1;
                    if flag == "--" {
                        break;
                    }
                    if wrapper_flag_takes_value(&base, flag) && idx < seg.len() {
                        idx += 1;
                    }
                }
            }
            "timeout" => {
                idx += 1;
                while idx < seg.len() && seg[idx].starts_with('-') {
                    let flag = seg[idx].as_str();
                    idx += 1;
                    if flag == "--" {
                        break;
                    }
                    if wrapper_flag_takes_value("timeout", flag) && idx < seg.len() {
                        idx += 1;
                    }
                }
                if idx < seg.len() {
                    idx += 1; // skip duration arg
                }
            }
            _ => return Some((base, &seg[idx + 1..])),
        }
    }
    None
}

fn is_high_risk_shell_segment(cmd: &str, args: &[String]) -> Option<&'static str> {
    let lc_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();

    // Local admin API access from HTTP/network/interpreter tools
    let is_http_or_script = matches!(
        cmd,
        "curl"
            | "wget"
            | "http"
            | "httpie"
            | "iwr"
            | "invoke-webrequest"
            | "invoke-restmethod"
            | "irm"
            | "nc"
            | "ncat"
            | "socat"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "pwsh"
            | "powershell"
            | "node"
            | "deno"
            | "bun"
            | "perl"
            | "ruby"
    ) || cmd.starts_with("python");
    if is_http_or_script && lc_args.iter().any(|a| contains_admin_api_path(a)) {
        return Some("admin_api_access");
    }

    if cmd == "rm" {
        for a in &lc_args {
            if a == "--" {
                break;
            }
            if a == "--recursive"
                || a == "--force"
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && (a.contains('r') || a.contains('f')))
            {
                return Some("recursive_delete");
            }
        }
    }
    if matches!(cmd, "remove-item" | "ri" | "del" | "rmdir" | "rd")
        && lc_args.iter().any(|a| {
            a == "-recurse"
                || a == "-rec"
                || a == "-force"
                || a == "-fo"
                || (a.starts_with('/')
                    && a.split('/').skip(1).any(|sw| matches!(sw, "s" | "q" | "f")))
        })
    {
        return Some("recursive_delete");
    }
    if cmd == "find" && find_has_delete_primary(args) {
        return Some("recursive_delete");
    }
    if matches!(cmd, "chmod" | "chown") {
        for a in &lc_args {
            if a == "--" {
                break;
            }
            if a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('r'))
            {
                return Some("recursive_permission_change");
            }
        }
    }
    if cmd == "git" {
        let mut gi = 0usize;
        while gi < lc_args.len() {
            let a = lc_args[gi].as_str();
            if matches!(a, "-c" | "--git-dir" | "--work-tree" | "--namespace") {
                gi += 2;
                continue;
            }
            if a.starts_with('-') {
                gi += 1;
                continue;
            }
            break;
        }
        if let Some(sub) = lc_args.get(gi).map(String::as_str) {
            let sub_args = &lc_args[gi + 1..];
            let raw_sub_args = &args[gi + 1..];
            if sub == "push" {
                if sub_args.iter().any(|a| {
                    a == "--force"
                        || a == "-f"
                        || a == "--force-with-lease"
                        || a.starts_with("--force-with-lease=")
                        || (a.starts_with('+') && a.len() > 1)
                }) {
                    return Some("git_force_push");
                }
                let mut past_dd = false;
                for a in sub_args {
                    if !past_dd && a == "--" {
                        past_dd = true;
                        continue;
                    }
                    if !past_dd
                        && (a == "--delete"
                            || (a.starts_with('-') && !a.starts_with("--") && a.contains('d')))
                    {
                        return Some("git_destructive_ref");
                    }
                    if a.starts_with(':') && a.len() > 1 {
                        return Some("git_destructive_ref");
                    }
                }
            }
            if sub == "branch" {
                let mut has_delete = false;
                let mut has_force = false;
                for raw in raw_sub_args {
                    if raw == "--" {
                        break;
                    }
                    let lc = raw.to_ascii_lowercase();
                    if lc == "--delete" {
                        has_delete = true;
                    } else if lc == "--force" {
                        has_force = true;
                    } else if raw.starts_with('-') && !raw.starts_with("--") {
                        // `-D` is case-sensitive `--delete --force` in git branch
                        if raw.contains('D') {
                            return Some("git_destructive_ref");
                        }
                        if raw.contains('d') {
                            has_delete = true;
                        }
                        if raw.contains('f') {
                            has_force = true;
                        }
                    }
                    if has_delete && has_force {
                        return Some("git_destructive_ref");
                    }
                }
            }
            if sub == "reset" && sub_args.iter().any(|a| a == "--hard") {
                return Some("git_reset_hard");
            }
            if sub == "clean"
                && sub_args.iter().any(|a| {
                    a.starts_with('-') && !a.starts_with("--") && a.contains('f') || a == "--force"
                })
            {
                return Some("git_clean_force");
            }
        }
    }
    if matches!(
        cmd,
        "pkill"
            | "killall"
            | "taskkill"
            | "stop-process"
            | "shutdown"
            | "reboot"
            | "poweroff"
            | "mkfs"
            | "wipefs"
            | "shred"
            | "fdisk"
            | "parted"
            | "format-volume"
            | "clear-disk"
    ) || cmd.starts_with("mkfs.")
    {
        return Some("destructive_system_command");
    }
    if cmd == "kill" {
        let mut ki = 0usize;
        while ki < lc_args.len() {
            let a = lc_args[ki].as_str();
            if a == "-9" || a == "-kill" || a == "-sigkill" {
                return Some("force_kill");
            }
            if let Some(sig) = a
                .strip_prefix("--signal=")
                .or_else(|| a.strip_prefix("-signal="))
                .or_else(|| a.strip_prefix("-s").filter(|s| !s.is_empty()))
            {
                if matches!(sig, "9" | "kill" | "sigkill") {
                    return Some("force_kill");
                }
            }
            if matches!(a, "-s" | "-signal" | "--signal") {
                if let Some(sig) = lc_args.get(ki + 1).map(String::as_str) {
                    if matches!(sig, "9" | "kill" | "sigkill") {
                        return Some("force_kill");
                    }
                }
            }
            ki += 1;
        }
    }
    if cmd == "dd" && lc_args.iter().any(|a| a.starts_with("of=")) {
        return Some("raw_disk_write");
    }
    if cmd == "reg" && lc_args.first().map(String::as_str) == Some("delete") {
        return Some("registry_delete");
    }
    None
}

fn quote_shell_argv(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|t| format!("'{}'", t.replace('\'', "'\"'\"'")))
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_wrapped_shell_payloads(cmd: &str, args: &[String]) -> Vec<String> {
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
            let mut i = 0usize;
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
        "-D",
        "-f",
    ];
    if ONE_ARG_PRIMARIES.contains(&tok) || (tok.starts_with("-newer") && tok.len() == 8) {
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

fn find_has_delete_primary(args: &[String]) -> bool {
    let mut i = 0usize;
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

fn is_high_risk_shell_command(cmd: &str) -> Option<&'static str> {
    is_high_risk_shell_command_depth(cmd, 0)
}

fn is_high_risk_shell_command_depth(cmd: &str, depth: usize) -> Option<&'static str> {
    if depth > MAX_SHELL_SUBSTITUTION_DEPTH {
        return Some("excessive_shell_nesting");
    }
    if guard::check_command_guard(cmd, false).is_some() {
        return Some("protected_command");
    }
    let segments = match split_shell_segments_depth(cmd, depth) {
        Ok(s) => s,
        Err(reason) => return Some(reason),
    };
    for seg in segments {
        if let Some((base, args)) = unwrap_command_segment(&seg) {
            if let Some(cat) = is_high_risk_shell_segment(&base, args) {
                return Some(cat);
            }
            for wrapped in extract_wrapped_shell_payloads(&base, args) {
                if let Some(cat) = is_high_risk_shell_command_depth(&wrapped, depth + 1) {
                    return Some(cat);
                }
            }
        }
    }
    None
}

/// Classify whether a `Scoped`-agent tool call is a high-risk destructive shell
/// or desktop action that must pass through the Local Unbypassable Confirm Gate.
pub fn classify_scoped_high_risk(tool: &str, args: &Value) -> Option<HighRiskAction> {
    let tool_norm = tool.trim().to_ascii_lowercase();
    match tool_norm.as_str() {
        "shell_exec" | "pty_start" | "pty_io" => {
            let cmd = args
                .get("command")
                .or_else(|| args.get("input"))
                .and_then(Value::as_str)?;
            let category = is_high_risk_shell_command(cmd)?;
            Some(HighRiskAction {
                tool: tool.to_string(),
                category,
                summary: format!(
                    "Confirm destructive {tool} ({category}): {}",
                    preview_text(cmd)
                ),
            })
        }
        "pty_manage" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if action == "kill" {
                let target = args
                    .get("pid")
                    .and_then(Value::as_u64)
                    .map(|p| format!("pid={p}"))
                    .or_else(|| {
                        args.get("session_id")
                            .and_then(Value::as_str)
                            .map(|s| format!("session={s}"))
                    })
                    .unwrap_or_else(|| "target".to_string());
                return Some(HighRiskAction {
                    tool: tool.to_string(),
                    category: "process_kill",
                    summary: format!("Confirm destructive pty_manage kill ({target})"),
                });
            }
            None
        }
        "desktop_advanced" => {
            let op = args
                .get("op")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if op == "run_script" {
                let script = args
                    .get("params")
                    .and_then(|p| {
                        p.get("script")
                            .or_else(|| p.get("code"))
                            .or_else(|| p.get("command"))
                    })
                    .or_else(|| {
                        args.get("script")
                            .or_else(|| args.get("code"))
                            .or_else(|| args.get("command"))
                    })
                    .and_then(Value::as_str)
                    .unwrap_or("<script>");
                return Some(HighRiskAction {
                    tool: tool.to_string(),
                    category: "desktop_script",
                    summary: format!(
                        "Confirm destructive desktop_advanced(run_script): {}",
                        preview_text(script)
                    ),
                });
            }
            None
        }
        "desktop_act" => {
            if let Some(combo) = super::desktop::is_destructive_desktop_action(args) {
                return Some(HighRiskAction {
                    tool: tool.to_string(),
                    category: "destructive_desktop_action",
                    summary: format!("Confirm destructive desktop_act: {combo}"),
                });
            }
            if let Some(steps) = args.get("steps").and_then(Value::as_array) {
                for step in steps {
                    if let Some(combo) = super::desktop::is_destructive_desktop_action(step) {
                        return Some(HighRiskAction {
                            tool: tool.to_string(),
                            category: "destructive_desktop_action",
                            summary: format!("Confirm destructive desktop_act step: {combo}"),
                        });
                    }
                }
            }
            None
        }
        _ => None,
    }
}
