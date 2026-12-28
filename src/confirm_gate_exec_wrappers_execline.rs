//! skarnet `execline` chain-loading exec-wrapper payload extraction (`execlineb`,
//! `redirfd`, `fdmove`, `fdclose`, `emptyenv`, `export`, `unexport`,
//! `cd`/`execline-cd`, `umask`/`execline-umask`, `fdswap`, `fdblock`,
//! `fdreserve`, `heredoc`, `envfile`, `getcwd`, `getpid`, `importas`,
//! `define`, `elglob`, `elgetpositionals`, `shift`, `elgetopt`, `piperw`,
//! `withstdinas`). Kept in its own module so every Confirm Gate module stays
//! well below its LOC ceiling.

use super::wrappers::quote_shell_argv;

pub(super) fn is_execline_wrapper(bin: &str) -> bool {
    matches!(
        bin,
        "execlineb"
            | "redirfd"
            | "fdmove"
            | "fdclose"
            | "emptyenv"
            | "export"
            | "unexport"
            | "cd"
            | "execline-cd"
            | "umask"
            | "execline-umask"
            | "fdswap"
            | "fdblock"
            | "fdreserve"
            | "heredoc"
            | "envfile"
            | "getcwd"
            | "getpid"
            | "importas"
            | "define"
            | "elglob"
            | "elgetpositionals"
            | "shift"
            | "elgetopt"
            | "piperw"
            | "withstdinas"
    ) || super::exec_wrappers_execline_blocks::is_execline_block_wrapper(bin)
}

pub(super) fn extract_execline_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "execlineb" => extract_execlineb_payloads(args, payloads),
        "redirfd" => extract_redirfd_payloads(args, payloads),
        "fdmove" => extract_fdmove_payloads(args, payloads),
        "fdclose" => extract_fdclose_payloads(args, payloads),
        "emptyenv" => extract_emptyenv_payloads(args, payloads),
        "export" => extract_export_payloads(args, payloads),
        "unexport" => extract_unexport_payloads(args, payloads),
        "cd" | "execline-cd" => extract_cd_payloads(args, payloads),
        "umask" | "execline-umask" => extract_umask_payloads(args, payloads),
        "fdswap" => extract_fdswap_payloads(args, payloads),
        "fdblock" => extract_fdblock_payloads(args, payloads),
        "fdreserve" => extract_fdreserve_payloads(args, payloads),
        "heredoc" => extract_heredoc_payloads(args, payloads),
        "envfile" => extract_envfile_payloads(args, payloads),
        "getcwd" | "getpid" => extract_execline_var_payloads(args, payloads),
        "importas" => extract_importas_payloads(args, payloads),
        "define" | "elglob" => extract_define_or_elglob_payloads(args, payloads),
        "elgetpositionals" => extract_elgetpositionals_payloads(args, payloads),
        "shift" => extract_shift_payloads(args, payloads),
        "elgetopt" => extract_elgetopt_payloads(args, payloads),
        "piperw" => extract_piperw_payloads(args, payloads),
        "withstdinas" => extract_withstdinas_payloads(args, payloads),
        _ => super::exec_wrappers_execline_blocks::extract_execline_block_payloads(
            bin, args, payloads,
        ),
    }
}

fn extract_execlineb_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet execlineb(1):
    // `execlineb [-p|-P|-S nmin|-s nmin] [-q|-w|-W] [-e] [-c commandline] script args`
    // Upstream `subgetopt_r(argc, argv, "pPqwWec:S:s:", &l)`:
    // `-c` runs an inline execline command string; `-S`/`-s` take an integer arg;
    // without `-c`, the first positional is a script file path (not inline shell).
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || !arg.starts_with('-') || arg == "-" || arg.starts_with("--") {
            break;
        }
        let mut takes_next = false;
        for (idx, ch) in arg[1..].char_indices() {
            if ch == 'c' {
                let rest = &arg[1 + idx + ch.len_utf8()..];
                if !rest.is_empty() {
                    payloads.push(rest.to_string());
                } else {
                    takes_next = true;
                    if let Some(next) = args.get(i + 1) {
                        if !next.is_empty() {
                            payloads.push(next.clone());
                        }
                    }
                }
                break;
            }
            if matches!(ch, 'S' | 's') {
                let rest = &arg[1 + idx + ch.len_utf8()..];
                if rest.is_empty() {
                    takes_next = true;
                }
                break;
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
}

pub(super) fn skip_bool_opts_index(args: &[String], allow_long: bool) -> usize {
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
        if !allow_long && arg.starts_with("--") {
            break;
        }
        i += 1;
    }
    i
}

fn extract_redirfd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet redirfd(1):
    // `redirfd -[r|w|u|a|x] [-N|-n] [-b] [-f] [-E|-e] fd|var file prog...`
    // Upstream `gol_main(..., 0, 0, ...)`: all short and long options are boolean,
    // followed by 2 positional args (`fd|var`, `file`) and `prog...`.
    let i = skip_bool_opts_index(args, true);
    if i.saturating_add(2) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 2..]));
    }
}

fn extract_fdmove_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet fdmove(1): `fdmove [-c] to from prog...`
    // Upstream `subgetopt_r(argc, argv, "c", &l)`: only boolean `-c`,
    // followed by 2 positional args (`to`, `from`) and `prog...`.
    let i = skip_bool_opts_index(args, false);
    if i.saturating_add(2) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 2..]));
    }
}

fn extract_fdclose_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet fdclose(1): `fdclose fd prog...`
    // Upstream parses no options; `args[0]` is `fd` and `args[1..]` is `prog...`.
    if args.len() > 1 {
        payloads.push(quote_shell_argv(&args[1..]));
    }
}

fn extract_emptyenv_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet emptyenv(1): `emptyenv [-p|-l|-c|-o|-P] prog...`
    // Upstream `gol_main(..., 5, 0, 0, ...)`: all short and long options
    // (`--keep-path`, `--keep-ld-library-path`, `--cleanup`, `--pop-elgetopt`,
    // `--pop-execline`) are boolean, followed directly by `prog...`.
    let i = skip_bool_opts_index(args, true);
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_export_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet export(1): `export variable value prog...`
    // Upstream parses no options, rejects `=` in `variable`, and executes `argv+3`.
    // Rejecting `=` in `args[0]` also avoids colliding with POSIX `export VAR=val`.
    if args.len() >= 3 && !args[0].contains('=') {
        payloads.push(quote_shell_argv(&args[2..]));
    }
}

fn extract_unexport_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet unexport(1): `unexport variable prog...`
    // Upstream parses no options, rejects `=` in `variable`, and executes `argv+2`.
    if args.len() >= 2 && !args[0].contains('=') {
        payloads.push(quote_shell_argv(&args[1..]));
    }
}

fn extract_cd_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet cd(1) / execline-cd(1): `cd path prog...`
    // Upstream parses no options; `args[0]` is `path` and `args[1..]` is `prog...`.
    if args.len() > 1 {
        payloads.push(quote_shell_argv(&args[1..]));
    }
}

fn extract_umask_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet umask(1) / execline-umask(1): `umask [-S|--symbolic] [mask] [prog...]`
    // Upstream `gol_main(..., 1, 0, 0, ...)`: boolean `-S`/`--symbolic`, then
    // positional `mask` followed by optional `prog...` (`xexec0(argv+1)`).
    let i = skip_bool_opts_index(args, true);
    if i.saturating_add(1) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_fdswap_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet fdswap(1): `fdswap fd1 fd2 prog...`
    // Upstream parses no options; `args[0]`/`args[1]` are fds, `args[2..]` is `prog...`.
    if args.len() > 2 {
        payloads.push(quote_shell_argv(&args[2..]));
    }
}

fn extract_fdblock_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet fdblock(1): `fdblock [-n] fd prog...`
    // Upstream `subgetopt_r(argc, argv, "n", &l)`: boolean `-n`, 1 positional `fd`, `prog...`.
    let i = skip_bool_opts_index(args, false);
    if i.saturating_add(1) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_fdreserve_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet fdreserve(1): `fdreserve n prog...`
    // Upstream parses no options; `args[0]` is count `n`, `args[1..]` is `prog...`.
    if args.len() > 1 {
        payloads.push(quote_shell_argv(&args[1..]));
    }
}

fn extract_heredoc_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet heredoc(1): `heredoc [-d] fd string command...`
    // Upstream `subgetopt_r(argc, argv, "d", &l)`: boolean `-d`, 2 positionals, `command...`.
    let i = skip_bool_opts_index(args, false);
    if i.saturating_add(2) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 2..]));
    }
}

fn extract_envfile_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet envfile(1): `envfile [-i|-I] file prog...`
    // Upstream `subgetopt_r(argc, argv, "iI", &l)`: boolean `-i`/`-I`, 1 positional `file`, `prog...`.
    let i = skip_bool_opts_index(args, false);
    if i.saturating_add(1) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_execline_var_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet getcwd(1): `getcwd [-E|-e] variable prog...`
    // skarnet getpid(1): `getpid [-E|-e] [-P|-p] variable prog...`
    // Upstream `subgetopt_r`: boolean short opts only, rejects empty or `=` in `variable`.
    let i = skip_bool_opts_index(args, false);
    if i.saturating_add(1) < args.len() && !args[i].is_empty() && !args[i].contains('=') {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

pub(super) fn skip_short_opts_index(
    args: &[String],
    value_opts: &[char],
    flag_to_track: Option<char>,
) -> (usize, bool) {
    let mut i = 0usize;
    let mut saw_flag = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg == "-" || arg.starts_with("--") {
            break;
        }
        let mut takes_next = false;
        for (idx, ch) in arg[1..].char_indices() {
            if flag_to_track == Some(ch) {
                saw_flag = true;
            }
            if value_opts.contains(&ch) {
                let rest = &arg[1 + idx + ch.len_utf8()..];
                if rest.is_empty() {
                    takes_next = true;
                }
                break;
            }
        }
        i = i
            .saturating_add(if takes_next { 2 } else { 1 })
            .min(args.len());
    }
    (i, saw_flag)
}

fn extract_importas_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet importas(1): `importas [-S] [-i|-D default] [-u] [-N|-n] [-s] [-C|-c] [-d delim] key [var] prog...`
    // Upstream `exlsn_importas.c` (`subgetopt_r(argc, argv, "SiuD:NnsCcd:", &localopt)`):
    // `-S` sets `ivar = 0` (1 positional `key`); otherwise `ivar = 1` (2 positionals `key var`).
    let (i, shorthand) = skip_short_opts_index(args, &['D', 'd'], Some('S'));
    let pos_count = if shorthand { 1 } else { 2 };
    if i.saturating_add(pos_count) < args.len() && !args[i].is_empty() {
        payloads.push(quote_shell_argv(&args[i + pos_count..]));
    }
}

fn extract_define_or_elglob_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet define(1): `define [-N|-n] [-s] [-C|-c] [-d delim] key value prog...`
    // skarnet elglob(1): `elglob [-v] [-w] [-s] [-m] [-e] [-0] [-n] [-d delim] key pattern prog...`
    // Both use `subgetopt_r` with `-d` as the only value-taking option, 2 positionals, non-empty `key`.
    let (i, _) = skip_short_opts_index(args, &['d'], None);
    if i.saturating_add(2) < args.len() && !args[i].is_empty() {
        payloads.push(quote_shell_argv(&args[i + 2..]));
    }
}

fn extract_elgetpositionals_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet elgetpositionals(1): `elgetpositionals [-P num] prog...`
    // Upstream `exlsn_exlp.c` (`subgetopt_r(argc, argv, "P:", &localopt)`): 0 positionals before `prog...`.
    let (i, _) = skip_short_opts_index(args, &['P'], None);
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_shift_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet shift(1): `shift [-n arg#] [-b block#] prog...`
    // Upstream `shift.c` (`subgetopt_r(argc, argv, "n:b:", &l)`): 0 positionals before `prog...`.
    let (i, _) = skip_short_opts_index(args, &['n', 'b'], None);
    if i < args.len() {
        payloads.push(quote_shell_argv(&args[i..]));
    }
}

fn extract_elgetopt_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet elgetopt(1): `elgetopt [-D default] optstring prog...`
    // Upstream `elgetopt.c` (`subgetopt_r(argc, argv, "D:", &ll)`): 1 positional `optstring`, then `prog...`.
    let (i, _) = skip_short_opts_index(args, &['D'], None);
    if i.saturating_add(1) < args.len() {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}

fn extract_piperw_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet piperw(1): `piperw fdr fdw prog...`
    // Upstream `piperw.c` parses no options; `args[0]`/`args[1]` are fds, `args[2..]` is `prog...`.
    if args.len() > 2 {
        payloads.push(quote_shell_argv(&args[2..]));
    }
}

fn extract_withstdinas_payloads(args: &[String], payloads: &mut Vec<String>) {
    // skarnet withstdinas(1): `withstdinas [-i|-I|-D default] [-N|-n] [-E|-e] var remainder...`
    // Upstream `withstdinas.c` (`subgetopt_r(argc, argv, "iINnD:Ee", &localopt)`):
    // 1 positional `var` (rejects empty or `=`), then `remainder...`.
    let (i, _) = skip_short_opts_index(args, &['D'], None);
    if i.saturating_add(1) < args.len() && !args[i].is_empty() && !args[i].contains('=') {
        payloads.push(quote_shell_argv(&args[i + 1..]));
    }
}
