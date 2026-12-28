//! Parallel, watcher, benchmark & Procfile exec wrapper payload extractors (Guardrail #145):
//! `parallel`, `fd`, `fdfind`, `hyperfine`, `nodemon`, `reflex`, `cargo-watch`,
//! `concurrently`, `chokidar`, `foreman`, `overmind`, `honcho`.

use super::exec_wrappers_infra::push_cmd_tail;
use super::exec_wrappers_vm::{find_subcommand_index, in_flag_list, step_flag_token};

pub(super) fn extract_runner_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "parallel" => extract_parallel_payloads(args, payloads),
        "fd" | "fdfind" => extract_fd_payloads(args, payloads),
        "hyperfine" => extract_hyperfine_payloads(args, payloads),
        "nodemon" => extract_flag_cmd_payloads(
            args,
            FlagCmdSpec(
                "--exec",
                'x',
                "--config --cwd --delay --exec-map --ext --ignore --signal --watch",
                &['d', 'e', 'i', 'w', 'x'],
                (true, false),
                false,
            ),
            payloads,
        ),
        "reflex" => extract_reflex_payloads(args, payloads),
        "cargo-watch" => extract_cargo_watch_payloads(args, payloads),
        "concurrently" => extract_concurrently_payloads(args, payloads),
        "chokidar" => extract_flag_cmd_payloads(
            args,
            FlagCmdSpec(
                "--command",
                'c',
                "--await-write-finish --debounce --ignore --poll-interval --polling-interval --throttle",
                &['c', 'd', 't'],
                (true, false),
                false,
            ),
            payloads,
        ),
        "foreman" | "overmind" | "honcho" => extract_procfile_run_payloads(args, payloads),
        _ => super::exec_wrappers_sandbox::extract_sandbox_payloads(bin, args, payloads),
    }
}

enum ShortExec {
    NonExec,
    Handled(usize),
    Pass,
}

/// Scans a bundled short-flag token (`-abc`) for help/version (`non_exec_chars`) or
/// an exec-value flag (`exec_chars`). Stops at the first value-taking short flag in `val_short`.
fn scan_short_exec_flag(
    args: &[String],
    i: usize,
    exec_chars: &[char],
    val_short: &[char],
    non_exec_chars: &[char],
    payloads: &mut Vec<String>,
) -> ShortExec {
    let arg = args[i].as_str();
    if arg.starts_with("--") || !arg.starts_with('-') || arg == "-" {
        return ShortExec::Pass;
    }
    for (idx, ch) in arg[1..].char_indices() {
        if non_exec_chars.contains(&ch) {
            return ShortExec::NonExec;
        }
        if exec_chars.contains(&ch) {
            let tail = &arg[1 + idx + ch.len_utf8()..];
            let (val, step) = if tail.is_empty() {
                (args.get(i.saturating_add(1)).map(String::as_str), 2)
            } else {
                (Some(tail.strip_prefix('=').unwrap_or(tail)), 1)
            };
            if let Some(v) = val.filter(|s| !s.is_empty()) {
                payloads.push(v.to_string());
            }
            return ShortExec::Handled(step);
        }
        if val_short.contains(&ch) {
            break;
        }
    }
    ShortExec::Pass
}

struct FlagCmdSpec<'a>(&'a str, char, &'a str, &'a [char], (bool, bool), bool);

/// Shared extractor for single-flag shell-command runners (`nodemon`, `chokidar`, `cargo-watch`).
fn extract_flag_cmd_payloads(args: &[String], spec: FlagCmdSpec<'_>, payloads: &mut Vec<String>) {
    let FlagCmdSpec(long_flag, short_flag, val_long, val_short, ver, dash_dash_tail) = spec;
    let non_exec = if ver.0 { ['h', 'v'] } else { ['h', 'V'] };
    let start_len = payloads.len();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if dash_dash_tail {
                push_cmd_tail(&args[i + 1..], payloads);
            }
            break;
        }
        if let Some(v) = arg
            .strip_prefix(long_flag)
            .and_then(|s| s.strip_prefix('='))
        {
            if !v.is_empty() {
                payloads.push(v.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if arg == long_flag {
            if let Some(v) = args.get(i.saturating_add(1)).filter(|s| !s.is_empty()) {
                payloads.push(v.clone());
            }
            i = i.saturating_add(2);
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            i = i.saturating_add(1);
            continue;
        }
        match scan_short_exec_flag(args, i, &[short_flag], val_short, &non_exec, payloads) {
            ShortExec::NonExec => {
                payloads.truncate(start_len);
                return;
            }
            ShortExec::Handled(step) => {
                i = i.saturating_add(step);
                continue;
            }
            ShortExec::Pass => {}
        }
        let Some(step) = step_flag_token(arg, val_long, val_short, ver) else {
            payloads.truncate(start_len);
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `parallel [opts] [--] [cmd...] [::: <args...>]`
fn extract_parallel_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &[
        'a', 'C', 'd', 'E', 'I', 'j', 'L', 'l', 'M', 'N', 'n', 'P', 'S',
    ];
    const VAL_LONG: &str = "--arg-file --arg-file-sep --arg-sep --basedir --basefile --block --block-size --blocksize --colsep --compress-program --delay --delimiter --eof --env --filter-hosts --halt --halt-on-error --header --id --joblog --jobs --limit --load --max-args --max-chars --max-lines --max-procs --max-replace-args --memfree --memsuspend --nice --recend --recstart --results --retries --return --rpl --semaphorename --seqreplace --slf --ssh --sshdelay --sshlogin --sshloginfile --tagstring --termseq --timeout --tmpdir --transferfile --wd --workdir";
    let is_sep = |s: &str| matches!(s, ":::" | ":::+" | "::::" | "::::+");

    let (mut i, mut cmd_start) = (0usize, None::<usize>);
    while i < args.len() {
        let arg = args[i].as_str();
        if is_sep(arg) {
            if matches!(arg, ":::" | ":::+") {
                for a in args[i + 1..].iter().take_while(|s| !is_sep(s)) {
                    if !a.is_empty() {
                        payloads.push(a.clone());
                    }
                }
            }
            return;
        }
        if arg == "--" {
            cmd_start = Some(i.saturating_add(1));
            break;
        }
        if in_flag_list(
            arg,
            "--citation --dry-run --dryrun --minversion --number-of-cores --number-of-cpus --number-of-sockets --number-of-threads --show-limits --usage",
        ) {
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            cmd_start = Some(i);
            break;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, true)) else {
            return;
        };
        i = i.saturating_add(step);
    }
    let Some(start) = cmd_start else {
        return;
    };
    let sep_idx = args[start..]
        .iter()
        .position(|s| is_sep(s))
        .map(|off| start + off);
    let cmd_slice = &args[start..sep_idx.unwrap_or(args.len())];
    if !cmd_slice.is_empty() {
        push_cmd_tail(cmd_slice, payloads);
    }
    if let Some(sep) = sep_idx.filter(|&s| matches!(args[s].as_str(), ":::" | ":::+")) {
        let joined = cmd_slice.join(" ");
        for a in args[sep + 1..].iter().take_while(|s| !is_sep(s)) {
            if a.is_empty() {
                continue;
            }
            if joined.is_empty() {
                payloads.push(a.clone());
                continue;
            }
            let tok = if a.contains(|c: char| c.is_whitespace() || c == '\'' || c == '"') {
                format!("'{}'", a.replace('\'', "'\\''"))
            } else {
                a.clone()
            };
            payloads.push(if joined.contains("{}") {
                joined.replace("{}", &tok)
            } else {
                format!("{joined} {tok}")
            });
        }
    }
}

/// `fd|fdfind [opts] [pattern] [path...] -x|--exec|-X|--exec-batch <cmd...> [;]`
fn extract_fd_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['c', 'd', 'e', 'E', 'j', 'o', 'S', 't'];
    const VAL_LONG: &str = "--and --base-directory --batch-size --changed-after --changed-before --changed-within --color --exact-depth --exclude --extension --format --ignore-file --max-depth --max-results --min-depth --newer --older --owner --path-separator --search-path --size --threads --type";
    let emit_fd = |cmd_slice: &[String], out: &mut Vec<String>| {
        if !cmd_slice.is_empty() {
            push_cmd_tail(cmd_slice, out);
            let joined = cmd_slice.join(" ");
            if !joined.contains("{}") {
                out.push(format!("{joined} {{}}"));
            }
        }
    };
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return;
        }
        if matches!(arg, "--exec" | "--exec-batch") {
            let rest = &args[i + 1..];
            let end = rest.iter().position(|s| s == ";").unwrap_or(rest.len());
            emit_fd(&rest[..end], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            i = i.saturating_add(1);
            continue;
        }
        if !arg.starts_with("--") {
            for (idx, ch) in arg[1..].char_indices() {
                if matches!(ch, 'h' | 'V') {
                    return;
                }
                if matches!(ch, 'x' | 'X') {
                    let tail = &arg[1 + idx + ch.len_utf8()..];
                    let rest = &args[i + 1..];
                    let end = rest.iter().position(|s| s == ";").unwrap_or(rest.len());
                    if tail.is_empty() {
                        emit_fd(&rest[..end], payloads);
                    } else {
                        let mut full = vec![tail.strip_prefix('=').unwrap_or(tail).to_string()];
                        full.extend_from_slice(&rest[..end]);
                        emit_fd(&full, payloads);
                    }
                    return;
                }
                if VAL_SHORT.contains(&ch) {
                    break;
                }
            }
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, true)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `hyperfine [opts] '<cmd1>' ['<cmd2>' ...]` (plus `--prepare`/`-p`/`--cleanup`/`-c`/`--setup`/`-s`/`--conclude`)
fn extract_hyperfine_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &[
        'c', 'D', 'L', 'm', 'M', 'n', 'p', 'P', 'r', 's', 'S', 'u', 'w',
    ];
    const VAL_LONG: &str = "--cleanup --command-name --conclude --export-asciidoc --export-csv --export-json --export-markdown --export-orgmode --input --max-runs --min-runs --output --parameter-step-size --prepare --runs --setup --shell --sort --style --time-unit --warmup";

    let start_len = payloads.len();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            payloads.extend(args[i + 1..].iter().filter(|s| !s.is_empty()).cloned());
            return;
        }
        let multi_step = if matches!(arg, "-L" | "--parameter-list") {
            3
        } else if arg.starts_with("--parameter-list=") || (arg.starts_with("-L") && arg.len() > 2) {
            2
        } else if matches!(arg, "-P" | "--parameter-scan") {
            4
        } else if arg.starts_with("--parameter-scan=") || (arg.starts_with("-P") && arg.len() > 2) {
            3
        } else {
            0
        };
        if multi_step > 0 {
            i = i.saturating_add(multi_step);
            continue;
        }
        if let Some((_, v)) = arg
            .split_once('=')
            .filter(|(k, _)| matches!(*k, "--prepare" | "--cleanup" | "--setup" | "--conclude"))
        {
            if !v.is_empty() {
                payloads.push(v.to_string());
            }
            i = i.saturating_add(1);
            continue;
        }
        if matches!(arg, "--prepare" | "--cleanup" | "--setup" | "--conclude") {
            if let Some(v) = args.get(i.saturating_add(1)).filter(|s| !s.is_empty()) {
                payloads.push(v.clone());
            }
            i = i.saturating_add(2);
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            payloads.push(arg.to_string());
            i = i.saturating_add(1);
            continue;
        }
        match scan_short_exec_flag(args, i, &['p', 'c', 's'], VAL_SHORT, &['h', 'V'], payloads) {
            ShortExec::NonExec => {
                payloads.truncate(start_len);
                return;
            }
            ShortExec::Handled(step) => {
                i = i.saturating_add(step);
                continue;
            }
            ShortExec::Pass => {}
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (false, true)) else {
            payloads.truncate(start_len);
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `reflex [opts] [--] <cmd...>` (Go flags)
fn extract_reflex_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_FLAGS: &str = "c config d decoration g glob G inverse-glob r regex R inverse-regex";
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            push_cmd_tail(&args[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_cmd_tail(&args[i..], payloads);
            return;
        }
        let stripped = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .unwrap_or(arg);
        let (name, has_eq) = stripped
            .split_once('=')
            .map_or((stripped, false), |(k, _)| (k, true));
        if matches!(name, "h" | "help") {
            return;
        }
        i = i.saturating_add(usize::from(!has_eq && in_flag_list(name, VAL_FLAGS)) + 1);
    }
}

/// `cargo-watch [opts] [-s|--shell '<cmd>'] [-- <cmd...>]`
fn extract_cargo_watch_payloads(args: &[String], payloads: &mut Vec<String>) {
    extract_flag_cmd_payloads(
        args,
        FlagCmdSpec(
            "--shell",
            's',
            "--delay --exec --features --ignore --shell --use-shell --watch --workdir",
            &['B', 'C', 'd', 'i', 's', 'w', 'x'],
            (false, true),
            true,
        ),
        payloads,
    );
}

/// `concurrently [opts] [--] '<cmd1>' '<cmd2>' ...`
fn extract_concurrently_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['c', 'm', 'n', 'p', 't'];
    const VAL_LONG: &str = "--cwd --default-input-target --kill-others-on --max-processes --names --prefix --prefix-colors --prefix-length --restart-after --restart-tries --success --timestamp-format";

    let start_len = payloads.len();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            payloads.extend(args[i + 1..].iter().filter(|s| !s.is_empty()).cloned());
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            payloads.push(arg.to_string());
            i = i.saturating_add(1);
            continue;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (true, false)) else {
            payloads.truncate(start_len);
            return;
        };
        i = i.saturating_add(step);
    }
}

/// `foreman|overmind|honcho [opts] run [opts] [--] <cmd...>`
fn extract_procfile_run_payloads(args: &[String], payloads: &mut Vec<String>) {
    const VAL_SHORT: &[char] = &['c', 'd', 'e', 'f', 'l', 'p', 'r', 's', 't'];
    const VAL_LONG: &str =
        "--app-root --concurrency --env --formation --port --procfile --root --socket --timeout";

    let Some(sub_idx) = find_subcommand_index(args, VAL_LONG, VAL_SHORT, (true, false)) else {
        return;
    };
    if args[sub_idx] != "run" {
        return;
    }
    let rest = &args[sub_idx + 1..];
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            push_cmd_tail(&rest[i + 1..], payloads);
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            push_cmd_tail(&rest[i..], payloads);
            return;
        }
        let Some(step) = step_flag_token(arg, VAL_LONG, VAL_SHORT, (true, false)) else {
            return;
        };
        i = i.saturating_add(step);
    }
}
