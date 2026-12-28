//! Developer runtime & environment-exec wrapper payload extractors (Guardrail #138):
//! `uv`, `poetry`, `pipenv`, `conda`/`mamba`/`micromamba`, `mise`, `asdf`,
//! `bundle`/`bundler`, `nix`, and `nix-shell`.

use super::wrappers::quote_shell_argv;

pub(super) fn extract_dev_payloads(bin: &str, args: &[String], payloads: &mut Vec<String>) {
    match bin {
        "uv" => extract_uv_payloads(args, payloads),
        "poetry" => extract_poetry_payloads(args, payloads),
        "pipenv" => extract_pipenv_payloads(args, payloads),
        "conda" | "mamba" | "micromamba" => extract_conda_payloads(args, payloads),
        "mise" => extract_mise_payloads(args, payloads),
        "asdf" => extract_asdf_payloads(args, payloads),
        "bundle" | "bundler" => extract_bundle_payloads(args, payloads),
        "nix" => extract_nix_payloads(args, payloads),
        "nix-shell" => extract_nix_shell_payloads(args, payloads),
        _ => super::exec_wrappers_container::extract_container_payloads(bin, args, payloads),
    }
}

fn in_flag_list(arg: &str, flags: &str) -> bool {
    flags.split(' ').any(|f| !f.is_empty() && f == arg)
}

fn step_flag_token(
    arg: &str,
    val_a: &str,
    val_b: &str,
    val_short: &[char],
    (lower_v, upper_v): (bool, bool),
) -> Option<usize> {
    if matches!(arg, "-h" | "--help" | "--version")
        || (upper_v && arg == "-V")
        || (lower_v && arg == "-v")
    {
        return None;
    }
    if arg.starts_with("--") {
        let next = !arg.contains('=') && (in_flag_list(arg, val_a) || in_flag_list(arg, val_b));
        return Some(if next { 2 } else { 1 });
    }
    let Some(rest) = arg.strip_prefix('-') else {
        return Some(1);
    };
    let mut chars = rest.chars().peekable();
    let mut takes_next = false;
    while let Some(ch) = chars.next() {
        if ch == 'h' || (upper_v && ch == 'V') || (lower_v && ch == 'v') {
            return None;
        }
        if val_short.contains(&ch) {
            takes_next = chars.peek().is_none();
            break;
        }
    }
    Some(if takes_next { 2 } else { 1 })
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
) -> ShortCScan<'a> {
    let Some(rest) = arg.strip_prefix('-') else {
        return ShortCScan::NotMatched;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return ShortCScan::NotMatched;
    }
    for (byte_idx, ch) in rest.char_indices() {
        if ch == 'h' || ch == 'V' {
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

fn find_subcommand_index(
    args: &[String],
    two_arg: &str,
    val_long: &str,
    val_short: &[char],
    ver: (bool, bool),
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
        if !two_arg.is_empty() && in_flag_list(arg, two_arg) {
            i += 3;
            continue;
        }
        i += step_flag_token(arg, val_long, "", val_short, ver)?;
    }
    None
}

fn push_non_empty(s: &str, payloads: &mut Vec<String>) {
    if !s.trim().is_empty() {
        payloads.push(s.to_string());
    }
}

struct ArgvSubcmdSpec<'a> {
    subcmd: &'a str,
    global_val: &'a str,
    global_short: &'a [char],
    sub_val: &'a str,
    sub_short: &'a [char],
    v_is_version: bool,
    upper_v_is_version: bool,
}

fn extract_argv_subcmd_payloads(args: &[String], spec: &ArgvSubcmdSpec<'_>, out: &mut Vec<String>) {
    let ver = (spec.v_is_version, spec.upper_v_is_version);
    let Some(sub_i) = find_subcommand_index(args, "", spec.global_val, spec.global_short, ver)
    else {
        return;
    };
    if args[sub_i] != spec.subcmd {
        return;
    }
    let mut i = sub_i + 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if i + 1 < args.len() {
                out.push(quote_shell_argv(&args[i + 1..]));
            }
            return;
        }
        if !arg.starts_with('-') || arg == "-" {
            out.push(quote_shell_argv(&args[i..]));
            return;
        }
        let Some(step) = step_flag_token(arg, spec.global_val, spec.sub_val, spec.sub_short, ver)
        else {
            return;
        };
        i += step;
    }
}

fn extract_uv_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Astral uv: `uv [global-flags] run [flags] [--] <cmd...>` (`-v` is `--verbose`).
    const SPEC: ArgvSubcmdSpec<'static> = ArgvSubcmdSpec {
        subcmd: "run",
        global_val: "--cache-dir --color --allow-insecure-host --trusted-host --directory --project --config-file --python-preference --preview-features",
        global_short: &[],
        sub_val: "--extra --no-extra --group --no-group --only-group --no-editable-package --env-file --with --with-editable --with-requirements --package --python-platform --index --default-index --index-url --extra-index-url --find-links --index-strategy --keyring-provider --upgrade-package --upgrade-group --resolution --prerelease --prerelease-package --fork-strategy --exclude-newer --exclude-newer-package --no-sources-package --reinstall-package --link-mode --config-setting --config-settings-package --no-build-isolation-package --no-build-package --no-binary-package --refresh-package --python --module",
        sub_short: &['w', 'i', 'f', 'P', 'C', 'p', 'm'],
        v_is_version: false,
        upper_v_is_version: true,
    };
    extract_argv_subcmd_payloads(args, &SPEC, payloads);
}

fn extract_poetry_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SPEC: ArgvSubcmdSpec<'static> = ArgvSubcmdSpec {
        subcmd: "run",
        global_val: "--directory --project",
        global_short: &['C', 'P'],
        sub_val: "",
        sub_short: &['C', 'P'],
        v_is_version: false,
        upper_v_is_version: true,
    };
    extract_argv_subcmd_payloads(args, &SPEC, payloads);
}

fn extract_pipenv_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SPEC: ArgvSubcmdSpec<'static> = ArgvSubcmdSpec {
        subcmd: "run",
        global_val: "--python --categories --extra-pip-args --pypi-mirror",
        global_short: &[],
        sub_val: "",
        sub_short: &[],
        v_is_version: false,
        upper_v_is_version: true,
    };
    extract_argv_subcmd_payloads(args, &SPEC, payloads);
}

fn extract_conda_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SPEC: ArgvSubcmdSpec<'static> = ArgvSubcmdSpec {
        subcmd: "run",
        global_val: "--root-prefix --rc-file --log-level --console",
        global_short: &['r', 'f'],
        sub_val: "--name --prefix --cwd",
        sub_short: &['n', 'p', 'r', 'f'],
        v_is_version: false,
        upper_v_is_version: true,
    };
    extract_argv_subcmd_payloads(args, &SPEC, payloads);
}

fn extract_asdf_payloads(args: &[String], payloads: &mut Vec<String>) {
    const SPEC: ArgvSubcmdSpec<'static> = ArgvSubcmdSpec {
        subcmd: "exec",
        global_val: "",
        global_short: &[],
        sub_val: "",
        sub_short: &[],
        v_is_version: false,
        upper_v_is_version: true,
    };
    extract_argv_subcmd_payloads(args, &SPEC, payloads);
}

fn extract_bundle_payloads(args: &[String], payloads: &mut Vec<String>) {
    // Bundler: `-v` is `--version`, `-V` is `--verbose`, `--retry`/`-r` takes a value.
    const SPEC: ArgvSubcmdSpec<'static> = ArgvSubcmdSpec {
        subcmd: "exec",
        global_val: "--gemfile --retry",
        global_short: &['r'],
        sub_val: "--gemfile --retry",
        sub_short: &['r'],
        v_is_version: true,
        upper_v_is_version: false,
    };
    extract_argv_subcmd_payloads(args, &SPEC, payloads);
}

fn extract_mise_payloads(args: &[String], payloads: &mut Vec<String>) {
    const GLOBAL_VAL: &str = "--cd --env --jobs --profile --shell --tool --log-level --output";
    const EXEC_VAL: &str = "--jobs --allow-env --allow-net --allow-connect-port --allow-read --allow-write --allow-unix --secrets";
    const SHORT_VAL: &[char] = &['C', 'E', 'j', 'P', 's', 't'];
    let Some(sub_i) = find_subcommand_index(args, "", GLOBAL_VAL, SHORT_VAL, (false, true)) else {
        return;
    };
    if !matches!(args[sub_i].as_str(), "exec" | "x") {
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
        if arg == "--command" {
            if let Some(val) = args.get(i + 1).map(String::as_str) {
                shell_cmds.push(val);
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--command=") {
            shell_cmds.push(val);
            i += 1;
            continue;
        }
        match extract_short_c_command(arg, args.get(i + 1).map(String::as_str), SHORT_VAL) {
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
        if !arg.starts_with('-') || arg == "-" {
            i += 1;
            continue;
        }
        let Some(step) = step_flag_token(arg, GLOBAL_VAL, EXEC_VAL, SHORT_VAL, (false, true))
        else {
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

enum NixShortScan {
    None,
    ExitEarly,
    Command,
    TwoArg,
    SkipOne,
}

fn scan_nix_short_bundle(arg: &str) -> NixShortScan {
    let Some(rest) = arg.strip_prefix('-') else {
        return NixShortScan::None;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return NixShortScan::None;
    }
    let mut chars = rest.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            'h' | 'V' => return NixShortScan::ExitEarly,
            'c' => {
                return if chars.peek().is_none() {
                    NixShortScan::Command
                } else {
                    NixShortScan::SkipOne
                };
            }
            's' => {
                return if chars.peek().is_none() {
                    NixShortScan::TwoArg
                } else {
                    NixShortScan::SkipOne
                };
            }
            'f' | 'I' | 'k' | 'u' => return NixShortScan::None,
            _ => {}
        }
    }
    NixShortScan::None
}

fn extract_nix_payloads(args: &[String], payloads: &mut Vec<String>) {
    const TWO_ARG: &str = "--option --arg --argstr --arg-from-file --override-input --override-flake --redirect --set-env-var";
    const ONE_ARG: &str = "--file --expr --include --profile --phase --keep-env-var --unset-env-var --inputs-from --output-lock-file --reference-lock-file --update-input --experimental-features --extra-experimental-features --store --eval-store --log-format --arg-from-stdin";
    const SHORT_VAL: &[char] = &['f', 'I', 'k', 'u'];
    let Some(sub_i) = find_subcommand_index(args, TWO_ARG, ONE_ARG, SHORT_VAL, (false, true))
    else {
        return;
    };
    if !matches!(args[sub_i].as_str(), "develop" | "shell") {
        return;
    }
    let mut i = sub_i + 1;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return;
        }
        if arg == "--command" {
            if i + 1 < args.len() {
                payloads.push(quote_shell_argv(&args[i + 1..]));
            }
            return;
        }
        if in_flag_list(arg, TWO_ARG) {
            i += 3;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            i += 1;
            continue;
        }
        match scan_nix_short_bundle(arg) {
            NixShortScan::ExitEarly => return,
            NixShortScan::Command => {
                if i + 1 < args.len() {
                    payloads.push(quote_shell_argv(&args[i + 1..]));
                }
                return;
            }
            NixShortScan::TwoArg => {
                i += 3;
                continue;
            }
            NixShortScan::SkipOne => {
                i += 1;
                continue;
            }
            NixShortScan::None => {}
        }
        let Some(step) = step_flag_token(arg, ONE_ARG, "", SHORT_VAL, (false, true)) else {
            return;
        };
        i += step;
    }
}

fn extract_nix_shell_payloads(args: &[String], payloads: &mut Vec<String>) {
    const TWO_ARG: &str = "--option --arg --argstr";
    const ONE_ARG: &str =
        "--exclude --keep --max-jobs --cores --attr --expr --include --store --eval-store";
    const SHORT_VAL: &[char] = &['i', 'I', 'j', 'A', 'E'];
    let mut shell_cmds: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--run" || arg == "--command" {
            if let Some(val) = args.get(i + 1).map(String::as_str) {
                shell_cmds.push(val);
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--run=")
            .or_else(|| arg.strip_prefix("--command="))
        {
            shell_cmds.push(val);
            i += 1;
            continue;
        }
        if in_flag_list(arg, TWO_ARG) {
            i += 3;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            i += 1;
            continue;
        }
        let Some(step) = step_flag_token(arg, ONE_ARG, "", SHORT_VAL, (false, true)) else {
            return;
        };
        i += step;
    }
    for cmd in shell_cmds {
        push_non_empty(cmd, payloads);
    }
}
