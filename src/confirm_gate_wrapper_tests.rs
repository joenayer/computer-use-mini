use super::*;
use serde_json::json;

#[test]
fn classifies_wrapped_shell_and_eval_commands_recursively() {
    // Wrapped destructive commands across POSIX shells, eval, PowerShell, and Windows cmd
    // must be recursively inspected and classified as high-risk.
    for (cmd, expected_cat) in [
        ("bash -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("sh -c 'git push --force origin main'", "git_force_push"),
        ("zsh -lc 'git reset --hard HEAD~1'", "git_reset_hard"),
        ("dash -eu -c 'pkill -9 node'", "destructive_system_command"),
        (
            "bash -o pipefail -c 'chmod -R 777 ./app'",
            "recursive_permission_change",
        ),
        // POSIX -c boolean option followed by --, short flags, or -o/-O option pairs
        ("bash -c -- 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("bash -c -e 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "bash -c -o pipefail 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        ("bash -O extglob -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("bash +O extglob -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("bash -Oextglob -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        // Combined short-flag clusters ending in o/O
        (
            "bash -euo pipefail -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        ("bash -co pipefail 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "bash -eO extglob -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "bash +euo pipefail -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "sudo -u root bash -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        ("fish --command='git clean -fd'", "git_clean_force"),
        (
            "fish -C 'rm -rf ./tmp/demo' -c 'echo ok'",
            "recursive_delete",
        ),
        ("fish -C'rm -rf ./tmp/demo' -c'echo ok'", "recursive_delete"),
        ("fish -c'git push --force origin main'", "git_force_push"),
        (
            "fish --init-command='git reset --hard HEAD~1' -c 'echo ok'",
            "git_reset_hard",
        ),
        ("eval 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("eval -- git push --force origin main", "git_force_push"),
        (
            "pwsh -NoProfile -Command 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "pwsh -NoProfile -Co 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "pwsh -NoProfile -Com 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "pwsh -NoProfile -Comm 'Remove-Item -Recurse ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "powershell -ExecutionPolicy Bypass -c 'Stop-Process -Name foo'",
            "destructive_system_command",
        ),
        ("cmd /c 'rmdir /s /q C:\\temp\\demo'", "recursive_delete"),
        (
            "cmd.exe /d /s /k 'del /f C:\\temp\\demo.txt'",
            "recursive_delete",
        ),
        ("cmd /crmdir /s /q C:\\temp\\demo", "recursive_delete"),
        // Nested shell wrappers within depth limit still detect inner high-risk payload
        (
            "sh -c \"bash -c 'git branch -D release'\"",
            "git_destructive_ref",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for wrapped cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for wrapped cmd: {cmd}"
        );
    }

    // Depth boundary: depth 4 safe nesting is allowed; depth 5 (> MAX_SHELL_SUBSTITUTION_DEPTH = 4) fails closed
    assert!(
        classify_scoped_high_risk(
            "shell_exec",
            &json!({"command": "eval eval eval eval echo hi"})
        )
        .is_none(),
        "depth-4 safe eval nesting should remain allowed"
    );
    for deep_wrapped in [
        "eval eval eval eval eval echo hi",
        r#"sh -c "sh -c \"sh -c \\\"sh -c \\\\\\\"sh -c \\\\\\\\\\\\\\\"echo hi\\\\\\\\\\\\\\\"\\\\\\\"\\\"\"" "#,
    ] {
        let deep_hit = classify_scoped_high_risk("shell_exec", &json!({"command": deep_wrapped}))
            .unwrap_or_else(|| panic!("deeply nested wrapper must fail closed: {deep_wrapped}"));
        assert_eq!(deep_hit.category, "excessive_shell_nesting");
    }

    // Case-insensitive and whitespace-trimmed tool normalization in classify_scoped_high_risk
    for tool_name in ["SHELL_EXEC", "  SHELL_EXEC  "] {
        assert!(classify_scoped_high_risk(
            tool_name,
            &json!({"command": "bash -c 'rm -rf ./tmp/demo'"})
        )
        .is_some());
    }

    // Safe wrapped commands and non-inline script invocations must NOT false-positive
    for safe_cmd in [
        "bash -c 'ls -la'",
        "sh -lc 'echo \"rm -rf /tmp/demo\"'",
        "bash -o noclobber -c 'echo ok'",
        "bash -eonoclobber script.sh",
        "bash script.sh -c 'rm -rf ./tmp/demo'",
        "bash -- -c 'rm -rf ./tmp/demo'",
        "eval 'echo hello'",
        "pwsh -NoProfile -Command 'Get-ChildItem'",
        "pwsh -File deploy.ps1 -Command 'Remove-Item -Recurse ./tmp'",
        "cmd /c 'dir'",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe wrapped cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_xargs_and_find_exec_commands_recursively() {
    for (cmd, expected_cat) in [
        ("echo ./tmp/demo | xargs rm -rf", "recursive_delete"),
        (
            "echo ./tmp/demo | xargs -0 -n 1 -P 4 -r -- rm -rf",
            "recursive_delete",
        ),
        ("echo ./tmp/demo | xargs -0r rm -rf", "recursive_delete"),
        ("echo ./tmp/demo | xargs -0n 1 rm -rf", "recursive_delete"),
        (
            "echo main | xargs -I {} git push --force origin {}",
            "git_force_push",
        ),
        (
            "echo main | xargs -I{} bash -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "echo foo | xargs --max-args 1 --no-run-if-empty chmod -R 777",
            "recursive_permission_change",
        ),
        (
            "echo foo | xargs --max-args=1 git reset --hard",
            "git_reset_hard",
        ),
        ("find ./tmp -type f -exec rm -rf {} +", "recursive_delete"),
        (
            "find . -exec echo ok \\; -exec chmod -R 777 {} \\;",
            "recursive_permission_change",
        ),
        (
            "find . -exec bash -c 'rm -rf ./tmp/demo' \\;",
            "recursive_delete",
        ),
        ("find . -execdir git reset --hard \\;", "git_reset_hard"),
        ("find . -ok rm -rf {} \\;", "recursive_delete"),
        ("find . -okdir rm -rf {} \\;", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Excessive xargs nesting (> MAX_SHELL_SUBSTITUTION_DEPTH = 4) fails closed
    let deep = classify_scoped_high_risk(
        "shell_exec",
        &json!({"command": "xargs xargs xargs xargs xargs echo hi"}),
    )
    .expect("deeply nested xargs must fail closed");
    assert_eq!(deep.category, "excessive_shell_nesting");

    // Safe xargs and find -exec invocations must NOT false-positive
    for safe_cmd in [
        "echo foo | xargs -0",
        "echo foo | xargs echo 'rm -rf ./tmp/demo'",
        "echo foo | xargs ls -la",
        "find . -name '*.log' -exec ls -la {} +",
        "find . -name '*.log' -exec echo 'rm -rf ./tmp/demo' \\;",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_find_delete_strict_plus_and_xargs_long_prefixes() {
    for (cmd, expected_cat) in [
        // Active find -delete primary
        ("find ./tmp -type f -delete", "recursive_delete"),
        ("find . -name -exec -delete", "recursive_delete"),
        ("find . -exec echo ok \\; -delete", "recursive_delete"),
        ("find . -exec echo ok {} + -delete", "recursive_delete"),
        // Strict {} + termination: standalone `+` not preceded by `{}` (or on -ok/-okdir) must not truncate the clause
        ("find . -exec xargs -I + rm -rf {} \\;", "recursive_delete"),
        (
            "find . -execdir xargs -I + chmod -R 777 {} \\;",
            "recursive_permission_change",
        ),
        ("find . -ok xargs -I + rm -rf {} \\;", "recursive_delete"),
        (
            "find . -okdir xargs -I + chmod -R 777 {} \\;",
            "recursive_permission_change",
        ),
        // GNU xargs unambiguous long-option prefixes
        ("echo ./tmp | xargs --max-a 1 rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --max-p 4 rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --max-c 100 rm -rf", "recursive_delete"),
        (
            "echo ./tmp | xargs --arg /tmp/list rm -rf",
            "recursive_delete",
        ),
        ("echo ./tmp | xargs --del '\\n' rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --proc SLOT rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --max-l rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --rep rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --no-run rm -rf", "recursive_delete"),
        (
            "echo ./tmp | xargs --max-a=1 git reset --hard",
            "git_reset_hard",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe find/xargs commands where `-delete` is a literal argument or inside an inert -exec must NOT false-positive
    for safe_cmd in [
        "find . -name -delete -print",
        "find . -path -delete -print",
        "find . -exec echo -delete \\;",
        "find . -exec xargs -I + echo {} \\;",
        "echo foo | xargs --max-a 1 echo 'rm -rf ./tmp/demo'",
        "echo foo | xargs --proc SLOT ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_find_leading_options_strict_newerxy_and_edge_cases() {
    for (cmd, expected_cat) in [
        // GNU find `--` only terminates leading options (-H/-L/-P/-O/-D); predicates after `--` remain active
        ("find -- -delete", "recursive_delete"),
        ("find -H -- -delete", "recursive_delete"),
        ("find -D tree -- -delete", "recursive_delete"),
        ("find -- -D -delete", "recursive_delete"),
        ("find . -D -delete", "recursive_delete"),
        ("find -- -exec rm -rf {} \\;", "recursive_delete"),
        // Invalid -newerXY suffix must fail closed (arity 0) rather than swallowing -delete
        ("find . -newerzz -delete", "recursive_delete"),
        ("find . -newerXt -delete", "recursive_delete"),
        // GNU xargs ambiguous prefixes and optional-arg `=` forms must not swallow inner command
        ("echo ./tmp | xargs --max rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --m rm -rf", "recursive_delete"),
        ("echo ./tmp | xargs --eof=END rm -rf", "recursive_delete"),
        (
            "echo ./tmp | xargs --max-lines=1 rm -rf",
            "recursive_delete",
        ),
        ("echo ./tmp | xargs --replace=X rm -rf", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe edge cases: leading -D before `--`, valid -newerXY, 2-arg -fprintf, and strict {} + / -ok clauses
    for safe_cmd in [
        "find -D -delete .",
        "find . -newermt -delete -print",
        "find . -newerBa -delete -print",
        "find . -fprintf /tmp/out -delete -print",
        "find . -exec echo + -delete \\;",
        "find . -exec echo foo{} + -delete \\;",
        "find . -ok echo {} + -delete \\;",
        "find . -exec echo -delete {} +",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_env_split_string_su_and_script_wrappers_recursively() {
    for (cmd, expected_cat) in [
        // GNU env -S / --split-string wrapper bypasses
        ("env -S 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("env --split-string 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("env --split-string='rm -rf ./tmp/demo'", "recursive_delete"),
        ("env -iS 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "env -u FOO -S 'chmod -R 777 ./tmp'",
            "recursive_permission_change",
        ),
        (
            "env -S 'FOO=1 bash -c \"rm -rf ./tmp/demo\"'",
            "recursive_delete",
        ),
        ("env -S 'rm -rf' ./tmp/demo", "recursive_delete"),
        // -S consumed as the variable name by -u, falling through to normal env unwrapping
        ("env -u -S rm -rf ./tmp/demo", "recursive_delete"),
        // GNU env optional =SIG flags must NOT swallow following -S / --split-string
        (
            "env --default-signal -S 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "env --ignore-signal -S 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "env --block-signal -S 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "env --ignore-signal --split-string='rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        // GNU env -S \_ escape, leading flags inside -S, and empty first -S
        (r"env -S 'rm\_-rf\_./tmp/demo'", "recursive_delete"),
        ("env -S '-i rm -rf ./tmp/demo'", "recursive_delete"),
        ("env -S '' -S 'rm -rf ./tmp/demo'", "recursive_delete"),
        // su -c / --command / --session-command wrapper bypasses
        ("su -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("su root -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "su - root -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("su --command='rm -rf ./tmp/demo' root", "recursive_delete"),
        ("su --command 'git reset --hard' root", "git_reset_hard"),
        (
            "su --session-command='rm -rf ./tmp/demo' root",
            "recursive_delete",
        ),
        ("su -lc 'rm -rf ./tmp/demo' root", "recursive_delete"),
        // script -c / --command wrapper bypasses
        (
            "script -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script -q -c 'chmod -R 777 ./tmp' /dev/null",
            "recursive_permission_change",
        ),
        (
            "script -qc 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script --command='git reset --hard' /dev/null",
            "git_reset_hard",
        ),
        (
            "script --command 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        // util-linux script optional -t / --timing must NOT swallow following -c / --command
        (
            "script -t -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script -qt -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script --timing -c 'rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
        (
            "script --timing --command='rm -rf ./tmp/demo' /tmp/out.log",
            "recursive_delete",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe env -S, su, and script invocations must NOT false-positive
    for safe_cmd in [
        "env -S 'ls -la ./tmp'",
        "env --split-string='echo rm -rf ./tmp/demo'",
        "su - root -c 'ls -la'",
        "su -s /bin/bash root",
        "su -- -c 'rm -rf ./tmp/demo'",
        "script -q -c 'ls -la' /dev/null",
        "script /tmp/typescript",
        "script -t/tmp/cmd.log /tmp/typescript",
        "script -- -c 'rm -rf ./tmp/demo'",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_watch_and_env_split_string_escape_edge_cases() {
    for (cmd, expected_cat) in [
        // procps-ng watch (default sh -c mode and -x/--exec mode)
        ("watch 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("watch -n 1 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "watch -n1 'chmod -R 777 ./tmp'",
            "recursive_permission_change",
        ),
        ("watch --interval=0.5 'git reset --hard'", "git_reset_hard"),
        (
            "watch --interval 1 'git push --force origin main'",
            "git_force_push",
        ),
        ("watch -q 3 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("watch --equexit 2 'rm -rf ./tmp/demo'", "recursive_delete"),
        // Optional -d / --differences must NOT swallow the command token
        ("watch -d 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("watch -td 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "watch --differences 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "watch --differences=permanent 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "watch -d=permanent -n1 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        // -x / --exec passes argv directly to exec (no sh -c)
        ("watch -x rm -rf ./tmp/demo", "recursive_delete"),
        ("watch -tx rm -rf ./tmp/demo", "recursive_delete"),
        (
            "watch --exec chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        ("watch -- rm -rf ./tmp/demo", "recursive_delete"),
        // GNU env -S escaped quote (\') must NOT enter single-quote mode, so trailing \_ splits
        (
            r#"env -S "FOO=\'x\_rm\_-rf\_./tmp/demo""#,
            "recursive_delete",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe watch and GNU env -S \_ (escaped backslash before underscore) must NOT false-positive
    for safe_cmd in [
        "watch -n 2 'ls -la'",
        "watch -n 2 echo rm -rf ./tmp/demo",
        "watch -x 'rm -rf ./tmp/demo'",
        "watch --exec 'rm -rf ./tmp/demo'",
        // Escaped backslash before literal underscore keeps token intact (not split into `rm -rf`)
        r"env -S 'rm\\_-rf\\_./tmp/demo'",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn classifies_watch_abbrevs_env_double_quotes_and_exec_wrappers() {
    for (cmd, expected_cat) in [
        // Beta 48 P2: GNU getopt_long abbreviated watch flags (--int, --eq, --ex, --equexit=2, -dx, -nx)
        ("watch --int 1 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("watch --eq 2 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("watch --equexit=2 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("watch --ex rm -rf ./tmp/demo", "recursive_delete"),
        ("watch -dx 'rm -rf ./tmp/demo'", "recursive_delete"),
        ("watch -nx 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "watch -s /tmp/shots 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "watch --shotsdir /tmp/shots 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "watch --sh /tmp/shots 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        // Beta 48 P2: env -S in_double tracking (literal ' inside "..." does not enter in_single)
        (
            r#"env -S "FOO=\"it's\"\_rm\_-rf\_./tmp/demo""#,
            "recursive_delete",
        ),
        // Beta 48 P2: POSIX \<newline> line continuation inside double quotes
        ("bash -c \"rm -\\\nrf ./tmp/demo\"", "recursive_delete"),
        // setsid wrapper bypasses
        ("setsid rm -rf ./tmp/demo", "recursive_delete"),
        (
            "setsid -f -w chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        ("setsid -- git reset --hard", "git_reset_hard"),
        // stdbuf wrapper bypasses (including GNU getopt_long abbreviations)
        ("stdbuf -o0 -e0 rm -rf ./tmp/demo", "recursive_delete"),
        ("stdbuf -o L rm -rf ./tmp/demo", "recursive_delete"),
        (
            "stdbuf --out L --in 0 rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "stdbuf --output 0 --error=L chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        // ionice wrapper bypasses (including GNU getopt_long abbreviations)
        ("ionice -c 3 rm -rf ./tmp/demo", "recursive_delete"),
        (
            "ionice -c2 -n7 git push --force origin main",
            "git_force_push",
        ),
        ("ionice -tc 3 rm -rf ./tmp/demo", "recursive_delete"),
        (
            "ionice --class 3 --classdata 7 rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "ionice -c 3 --classd 7 rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        // flock wrapper bypasses (direct exec, -c/--command, --wait, attached -c, GNU abbreviations)
        ("flock /tmp/demo.lock rm -rf ./tmp/demo", "recursive_delete"),
        (
            "flock -n -w 5 /tmp/demo.lock chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        (
            "flock --wait 5 /tmp/demo.lock rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "flock --wa 5 --conf 1 /tmp/demo.lock rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "flock --time 5 /tmp/demo.lock --comm 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "flock /tmp/demo.lock --comm='rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "flock /tmp/demo.lock -c'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "flock -c 'rm -rf ./tmp/demo' /tmp/demo.lock",
            "recursive_delete",
        ),
        (
            "flock -nw 5 /tmp/demo.lock -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        (
            "flock --nonblock --timeout 5 /tmp/demo.lock --command 'git reset --hard'",
            "git_reset_hard",
        ),
        (
            "flock -- /tmp/demo.lock -c 'rm -rf ./tmp/demo'",
            "recursive_delete",
        ),
        // runuser wrapper bypasses (-u direct exec + su-compatible + GNU getopt_long abbreviations)
        ("runuser -u root -- rm -rf ./tmp/demo", "recursive_delete"),
        ("runuser --user root rm -rf ./tmp/demo", "recursive_delete"),
        ("runuser --us root rm -rf ./tmp/demo", "recursive_delete"),
        (
            "runuser --us=root --sh /bin/sh --gr wheel rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "runuser -u root -g wheel chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        ("runuser -l root -c 'rm -rf ./tmp/demo'", "recursive_delete"),
        (
            "runuser --comm='rm -rf ./tmp/demo' root",
            "recursive_delete",
        ),
        (
            "runuser --comm 'rm -rf ./tmp/demo' root",
            "recursive_delete",
        ),
        (
            "runuser --sess='rm -rf ./tmp/demo' root",
            "recursive_delete",
        ),
        (
            "runuser --command='git push --force origin main' root",
            "git_force_push",
        ),
        (
            "runuser --session-command 'rm -rf ./tmp/demo' root",
            "recursive_delete",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations must NOT false-positive
    for safe_cmd in [
        // Double-quoted \\_ (escaped backslash before literal underscore) stays intact
        r#"env -S "rm\\\\_-rf\\\\_./tmp/demo""#,
        // watch --ex 'rm -rf' is single exec argv (not sh -c); watch -dx 'ls -la' is safe
        "watch --ex 'rm -rf ./tmp/demo'",
        "watch -dx 'ls -la'",
        "setsid -f ls -la ./tmp",
        "stdbuf -o0 ls -la ./tmp",
        "ionice -p 1234",
        "ionice -c 3 ls -la",
        "flock -n 200",
        "flock -n /tmp/demo.lock ls -la",
        "flock -n /tmp/demo.lock -c 'ls -la'",
        "runuser -u root -- ls -la",
        "runuser -l root -c 'ls -la'",
        "runuser -- -c 'rm -rf ./tmp/demo'",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
