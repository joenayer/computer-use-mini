//! DB, network, snap & tracing CLI exec wrapper payload extractors (Guardrail #147):
//! `sqlite3`, `psql`, `mysql`/`mariadb`, `nc`/`ncat`/`netcat`, `socat`,
//! `snap`, `bpftrace`, `dtrace`.

use super::exec_wrappers_gtfo::{push_nonempty, take_long_opt, take_short_opt};
use super::exec_wrappers_vm::{find_subcommand_index, step_flag_token};

pub(super) fn extract_gtfo_ext_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "sqlite3" => extract_sqlite3_payloads(args, payloads),
        "psql" => extract_psql_payloads(args, payloads),
        "mysql" | "mariadb" => extract_mysql_payloads(args, payloads),
        "nc" | "ncat" | "netcat" => extract_netcat_payloads(args, payloads),
        "socat" => extract_socat_payloads(args, payloads),
        "snap" => extract_snap_payloads(args, payloads),
        "bpftrace" => extract_bpftrace_payloads(args, payloads),
        "dtrace" => extract_dtrace_payloads(args, payloads),
        _ => super::exec_wrappers_gtfo_unix::extract_gtfo_unix_payloads(bin, args, payloads),
    }
}

fn unquote_shell_arg(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix('\'')
        .and_then(|u| u.strip_suffix('\''))
        .or_else(|| t.strip_prefix('"').and_then(|u| u.strip_suffix('"')))
        .unwrap_or(t)
}

fn push_sqlite_dot_shell(script: &str, payloads: &mut Vec<String>) {
    for line in script.lines() {
        let t = line.trim();
        let Some(ws_idx) = t.find(|c: char| c.is_ascii_whitespace()) else {
            continue;
        };
        let cmd = t[..ws_idx].to_ascii_lowercase();
        let rest = t[ws_idx..].trim();
        if (cmd.starts_with(".she") && ".shell".starts_with(&cmd))
            || (cmd.starts_with(".sy") && ".system".starts_with(&cmd))
        {
            push_nonempty(rest, payloads);
        } else if matches!(cmd.as_str(), ".output" | ".once" | ".read" | ".import") {
            let target = if cmd == ".import" {
                rest.strip_prefix('\'')
                    .and_then(|r| r.split('\'').next())
                    .or_else(|| rest.strip_prefix('"').and_then(|r| r.split('"').next()))
                    .unwrap_or_else(|| rest.split_whitespace().next().unwrap_or(""))
            } else {
                unquote_shell_arg(rest)
            };
            if let Some(pipe_cmd) = target.trim().strip_prefix('|') {
                push_nonempty(pipe_cmd, payloads);
            }
        }
    }
}

/// `sqlite3`: `-cmd '.shell ...'` or positional `.shell`/`.system`/pipe-exec commands.
fn extract_sqlite3_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_OPTS: &[&str] = &[
        "-init",
        "-separator",
        "-newline",
        "-nullvalue",
        "-lookaside",
        "-maxsize",
        "-mmap",
        "-pagecache",
        "-scratch",
        "-vfs",
        "-A",
    ];
    let mut i = 0usize;
    let mut seen_db = false;
    let mut end_opts = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if !end_opts && arg == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && arg == "-cmd" {
            if let Some(v) = args.get(i + 1) {
                push_sqlite_dot_shell(v, payloads);
            }
            i = i.saturating_add(2);
            continue;
        }
        if !end_opts && VAL_OPTS.contains(&arg) {
            i = i.saturating_add(2);
            continue;
        }
        if !end_opts && arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        if !seen_db {
            seen_db = true;
        } else {
            push_sqlite_dot_shell(arg, payloads);
        }
        i += 1;
    }
}

fn push_psql_copy_program(line: &str, payloads: &mut Vec<String>) {
    let lc = line.to_ascii_lowercase();
    if !lc.contains("copy") || !lc.contains("program") {
        return;
    }
    let lb = lc.as_bytes();
    for i in 0..lb.len().saturating_sub(7) {
        if !lb[i..].starts_with(b"program")
            || (i > 0 && lb[i - 1].is_ascii_alphanumeric())
            || !lb.get(i + 7).is_some_and(u8::is_ascii_whitespace)
        {
            continue;
        }
        let Some(after) = line[i + 7..].trim_start().strip_prefix('\'') else {
            continue;
        };
        let (mut buf, mut chars) = (String::new(), after.chars().peekable());
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    buf.push('\'');
                } else {
                    push_nonempty(&buf, payloads);
                    return;
                }
            } else {
                buf.push(ch);
            }
        }
        return;
    }
}

/// `psql`: `-c '\! <cmd>'`, `\o`/`\g`/`\i |<cmd>`, and `COPY ... TO/FROM PROGRAM '...'`.
fn extract_psql_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--dbname --file --host --port --username --set --variable --output --log-file --field-separator --record-separator --pset --table-attr";
    const SKIP_SHORT: &[char] = &['d', 'f', 'h', 'p', 'U', 'v', 'o', 'L', 'F', 'R', 'P', 'T'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((val, step)) =
            take_long_opt(args, i, "--command").or_else(|| take_short_opt(args, i, 'c', SKIP_SHORT))
        {
            for line in val.lines() {
                let t = line.trim();
                if let Some(cmd) = t.strip_prefix("\\!") {
                    push_nonempty(cmd, payloads);
                } else if let Some(rest) = t
                    .strip_prefix("\\o")
                    .or_else(|| t.strip_prefix("\\g"))
                    .or_else(|| t.strip_prefix("\\i"))
                {
                    if let Some(pipe_cmd) = rest.trim().strip_prefix('|') {
                        push_nonempty(pipe_cmd, payloads);
                    }
                } else {
                    push_psql_copy_program(t, payloads);
                }
            }
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}

/// `mysql`/`mariadb`: `-e '\! <cmd>'` / `--execute='system <cmd>'` and `--pager=<cmd>`.
fn extract_mysql_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--user --host --port --database --socket --defaults-file --defaults-extra-file --default-character-set --protocol --ssl-mode --tee --init-command --delimiter";
    const SKIP_SHORT: &[char] = &['u', 'h', 'P', 'D', 'S'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((pager, step)) = take_long_opt(args, i, "--pager") {
            push_nonempty(pager, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some((val, step)) =
            take_long_opt(args, i, "--execute").or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
        {
            for line in val.lines() {
                let t = line.trim();
                if let Some(cmd) = t.strip_prefix("\\!") {
                    push_nonempty(cmd, payloads);
                } else {
                    let lc = t.to_ascii_lowercase();
                    if lc.starts_with("system ") || lc.starts_with("system\t") {
                        push_nonempty(&t[6..], payloads);
                    }
                }
            }
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}

/// `nc`/`ncat`/`netcat`: `-e`, `-c`, `--exec`, `--sh-exec`, `--lua-exec`.
fn extract_netcat_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--proxy --proxy-type --proxy-auth --source --source-port --max-conns --allow --deny --allowfile --denyfile --ssl-cert --ssl-key --ssl-trustfile --ssl-ciphers --ssl-servername --ssl-alpn --output --hex-dump --append-output --delay --wait --idle-timeout";
    const SKIP_SHORT: &[char] = &[
        'p', 's', 'w', 'i', 'q', 'T', 'X', 'x', 'P', 'I', 'O', 'M', 'V', 'm', 'o',
    ];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((v, step)) = take_long_opt(args, i, "--exec")
            .or_else(|| take_long_opt(args, i, "--sh-exec"))
            .or_else(|| take_long_opt(args, i, "--lua-exec"))
            .or_else(|| take_short_opt(args, i, 'e', SKIP_SHORT))
            .or_else(|| take_short_opt(args, i, 'c', SKIP_SHORT))
        {
            push_nonempty(v, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}

/// `socat`: `EXEC:<cmd>[,opts]` and `SYSTEM:<cmd>[,opts]` endpoint addresses.
fn extract_socat_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_OPTS: &[&str] = &["-b", "-t", "-T", "-l", "-lf", "-lp"];
    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if !end_opts && arg == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && VAL_OPTS.contains(&arg) {
            i = i.saturating_add(2);
            continue;
        }
        if !end_opts && arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        let lc = arg.to_ascii_lowercase();
        let rest = if lc.starts_with("exec:") {
            Some(&arg[5..])
        } else if lc.starts_with("system:") {
            Some(&arg[7..])
        } else {
            None
        };
        if let Some(body) = rest {
            let mut in_s = false;
            let mut in_d = false;
            let mut esc = false;
            let mut end = body.len();
            for (idx, ch) in body.char_indices() {
                if esc {
                    esc = false;
                    continue;
                }
                if ch == '\\' && !in_s {
                    esc = true;
                } else if ch == '\'' && !in_d {
                    in_s = !in_s;
                } else if ch == '"' && !in_s {
                    in_d = !in_d;
                } else if ch == ',' && !in_s && !in_d {
                    end = idx;
                    break;
                }
            }
            push_nonempty(unquote_shell_arg(&body[..end]), payloads);
        }
        i += 1;
    }
}

/// `snap run --command=<cmd> <snap>` and `snap run --shell <snap> -c <cmd>`.
fn extract_snap_payloads(args: &[String], payloads: &mut Vec<String>) {
    let Some(sub_idx) = find_subcommand_index(args, "", &[], (false, false)) else {
        return;
    };
    if args[sub_idx] != "run" {
        return;
    }
    let rest = &args[sub_idx + 1..];
    let mut i = 0usize;
    let mut shell_mode = false;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--shell" {
            shell_mode = true;
            i += 1;
            continue;
        }
        if let Some((cmd, step)) = take_long_opt(rest, i, "--command") {
            push_nonempty(cmd, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if shell_mode {
            if let Some((cmd, step)) = take_short_opt(rest, i, 'c', &[]) {
                push_nonempty(cmd, payloads);
                i = i.saturating_add(step);
                continue;
            }
        }
        i += 1;
    }
}

/// Extract double-quoted string arguments from `system("...")` calls (bpftrace/dtrace).
pub(super) fn push_c_system_calls(prog: &str, payloads: &mut Vec<String>) {
    let bytes = prog.as_bytes();
    let mut i = 0usize;
    while i + 8 < bytes.len() {
        if bytes[i..].starts_with(b"system")
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            let after = prog[i + 6..].trim_start();
            if let Some(inner) = after
                .strip_prefix('(')
                .map(str::trim_start)
                .and_then(|s| s.strip_prefix('"'))
            {
                let (mut buf, mut esc) = (String::new(), false);
                let mut consumed = inner.len();
                for (rel, ch) in inner.char_indices() {
                    if esc {
                        buf.push(ch);
                        esc = false;
                    } else if ch == '\\' {
                        esc = true;
                    } else if ch == '"' {
                        push_nonempty(&buf, payloads);
                        consumed = rel + 1;
                        break;
                    } else {
                        buf.push(ch);
                    }
                }
                i = prog.len() - inner.len() + consumed;
                continue;
            }
        }
        i += 1;
    }
}

fn extract_bpftrace_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_LONGS: &str = "--include --btf --max-map-keys";
    const SKIP_SHORT: &[char] = &['p', 'o', 'f', 'I', 'B'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmd, step)) = take_short_opt(args, i, 'c', SKIP_SHORT) {
            push_nonempty(cmd, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if let Some((prog, step)) = take_short_opt(args, i, 'e', SKIP_SHORT) {
            push_c_system_calls(prog, payloads);
            i = i.saturating_add(step);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, SKIP_LONGS, SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        push_c_system_calls(arg, payloads);
        i += 1;
    }
}

fn extract_dtrace_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SKIP_SHORT: &[char] = &['b', 'D', 'I', 'L', 'o', 'p', 's', 'U', 'x', 'X'];
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if let Some((cmd, step)) = take_short_opt(args, i, 'c', SKIP_SHORT) {
            push_nonempty(cmd, payloads);
            i = i.saturating_add(step);
            continue;
        }
        let mut matched_probe = false;
        for flag in ['n', 'P', 'm', 'f', 'i'] {
            if let Some((probe, step)) = take_short_opt(args, i, flag, SKIP_SHORT) {
                push_c_system_calls(probe, payloads);
                i = i.saturating_add(step);
                matched_probe = true;
                break;
            }
        }
        if matched_probe {
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let step = step_flag_token(arg, "", SKIP_SHORT, (false, false)).unwrap_or(1);
            i = i.saturating_add(step);
            continue;
        }
        i += 1;
    }
}
