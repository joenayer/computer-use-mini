use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_134_execline_subst_positional_pipe_and_stdin_wrappers_classified() {
    for (cmd, expected_cat) in [
        // importas(1): `importas [-S] [-i|-D default] [-u] [-N|-n] [-s] [-C|-c] [-d delim] key [var] prog...`
        ("importas HOME HOME rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/importas -i -u -D /tmp -d : TARGET ENV_TARGET chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("importas -S TARGET rm -rf /tmp/foo", "recursive_delete"),
        (
            "importas -SiD/tmp TARGET git reset --hard",
            "git_reset_hard",
        ),
        (
            "importas -u -d: -S TARGET git push --force origin main",
            "git_force_push",
        ),
        ("importas -i -- KEY VAR rm -rf /tmp/foo", "recursive_delete"),
        ("importas -D -S KEY VAR rm -rf /tmp/foo", "recursive_delete"),
        // define(1): `define [-N|-n] [-s] [-C|-c] [-d delim] key value prog...`
        ("define DIR /tmp/foo rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/define -s -C -d , ITEMS a,b chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("define -nd: KEY val git reset --hard", "git_reset_hard"),
        ("define -- KEY val rm -rf /tmp/foo", "recursive_delete"),
        // elglob(1): `elglob [-v] [-w] [-s] [-m] [-e] [-0] [-n] [-d delim] key pattern prog...`
        ("elglob FILES '/tmp/*' rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/elglob -v -w -s -0 -d : FILES '/tmp/*' chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "elglob -v0nd: FILES '/tmp/*' git reset --hard",
            "git_reset_hard",
        ),
        (
            "elglob -- FILES '/tmp/*' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // elgetpositionals(1): `elgetpositionals [-P num] prog...`
        ("elgetpositionals rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/elgetpositionals -P 2 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("elgetpositionals -P0 git reset --hard", "git_reset_hard"),
        ("elgetpositionals -- rm -rf /tmp/foo", "recursive_delete"),
        // shift(1): `shift [-n arg#] [-b block#] prog...`
        ("shift rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/shift -n 2 -b 1 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("shift -n2 -b0 git reset --hard", "git_reset_hard"),
        ("shift -- rm -rf /tmp/foo", "recursive_delete"),
        // elgetopt(1): `elgetopt [-D default] optstring prog...`
        ("elgetopt ab: rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/elgetopt -D yes ab: chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("elgetopt -D1 ab: git reset --hard", "git_reset_hard"),
        ("elgetopt -- ab: rm -rf /tmp/foo", "recursive_delete"),
        // piperw(1): `piperw fdr fdw prog...`
        ("piperw 3 4 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/piperw 0 1 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        // withstdinas(1): `withstdinas [-i|-I|-D default] [-N|-n] [-E|-e] var remainder...`
        ("withstdinas OUT rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/withstdinas -i -N -E -D fallback OUT chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "withstdinas -nEDfallback OUT git reset --hard",
            "git_reset_hard",
        ),
        (
            "withstdinas -I -- OUT git push --force origin main",
            "git_force_push",
        ),
        // Nested execline chains combining Guardrail #134 with earlier execline wrappers
        (
            "importas -S FOO define BAR baz elglob FILES '/tmp/*' piperw 3 4 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "elgetpositionals -P 1 shift -n 1 elgetopt ab: withstdinas -E OUT git reset --hard",
            "git_reset_hard",
        ),
        (
            "elgetopt ab: withstdinas -E OUT sh -c 'git reset --hard'",
            "git_reset_hard",
        ),
    ] {
        let m = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            m.is_some(),
            "expected Guardrail #134 execline wrapper `{cmd}` to be classified high-risk"
        );
        assert_eq!(
            m.unwrap().category,
            expected_cat,
            "unexpected category for `{cmd}`"
        );
    }

    // Benign commands and invalid/missing-prog forms must remain safe (fail-closed)
    for safe_cmd in [
        "importas HOME HOME echo ok",
        "importas -S HOME echo ok",
        "importas -i -D fallback KEY VAR ls -la",
        "importas KEY VAR",
        "importas -S KEY",
        "importas -D",
        "importas '' VAR rm -rf /tmp/foo",
        "importas -S '' rm -rf /tmp/foo",
        "define DIR /tmp echo ok",
        "define -s -d : KEY val ls -la",
        "define KEY val",
        "define '' val rm -rf /tmp/foo",
        "elglob FILES '/tmp/*' echo ok",
        "elglob -v -0 FILES '/tmp/*' ls -la",
        "elglob FILES '/tmp/*'",
        "elglob '' '/tmp/*' rm -rf /tmp/foo",
        "elgetpositionals echo ok",
        "elgetpositionals -P 2 ls -la",
        "elgetpositionals",
        "elgetpositionals -P",
        "shift",
        "shift 2",
        "shift -n 2 echo ok",
        "shift -n",
        "elgetopt ab: echo ok",
        "elgetopt -D 1 ab: ls -la",
        "elgetopt ab:",
        "elgetopt -D",
        "piperw 3 4 echo ok",
        "piperw 3 4",
        "piperw 3",
        "withstdinas OUT echo ok",
        "withstdinas -D fallback -E OUT ls -la",
        "withstdinas OUT",
        "withstdinas -D",
        "withstdinas '' rm -rf /tmp/foo",
        "withstdinas BAD=NAME rm -rf /tmp/foo",
        "importas KEY rm -rf",
        "define KEY rm",
        "elglob KEY rm",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({ "command": safe_cmd })).is_none(),
            "expected benign/invalid execline command `{safe_cmd}` to stay safe"
        );
    }
}

#[test]
fn guardrail_135_execline_block_control_flow_wrappers_classified() {
    for (cmd, expected_cat) in [
        // foreground(1): `foreground { prog1... } prog2...` (both braced & el_semicolon forms)
        (
            "foreground { rm -rf /tmp/foo } echo done",
            "recursive_delete",
        ),
        (
            "/usr/bin/foreground { echo ok } chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "foreground ' rm' ' -rf' ' /tmp/foo' '' echo done",
            "recursive_delete",
        ),
        (
            "foreground ' echo' ' ok' '' git reset --hard",
            "git_reset_hard",
        ),
        (
            "execlineb -c 'foreground { rm -rf /tmp/foo } echo ok'",
            "recursive_delete",
        ),
        // background(1): `background [-d] { prog1... } [prog2...]`
        ("background { rm -rf /tmp/foo }", "recursive_delete"),
        (
            "/usr/bin/background -d { chmod -R 777 /tmp/foo } echo ok",
            "recursive_permission_change",
        ),
        (
            "background -d { echo ok } git reset --hard",
            "git_reset_hard",
        ),
        ("background ' rm' ' -rf' ' /tmp/foo' ''", "recursive_delete"),
        // pipeline(1): `pipeline [-d] [-r|-w] { prog1... } prog2...`
        ("pipeline { rm -rf /tmp/foo } cat", "recursive_delete"),
        (
            "/usr/bin/pipeline -d -w { echo ok } chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "pipeline -dr { echo ok } git push --force origin main",
            "git_force_push",
        ),
        (
            "pipeline ' rm' ' -rf' ' /tmp/foo' '' cat",
            "recursive_delete",
        ),
        // backtick(1): `backtick [-i|-I|-x|-D default] [-N|-n] [-E|-e] var { prog... } remainder...`
        (
            "backtick OUT { rm -rf /tmp/foo } echo ok",
            "recursive_delete",
        ),
        (
            "/usr/bin/backtick -i -N -E -D fallback OUT { echo ok } chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "backtick -xDval OUT { git reset --hard } echo ok",
            "git_reset_hard",
        ),
        (
            "backtick -E OUT ' rm' ' -rf' ' /tmp/foo' '' echo ok",
            "recursive_delete",
        ),
        // ifelse(1): `ifelse [-n] [-X] { prog-if } { prog-then } prog-else...`
        (
            "ifelse { rm -rf /tmp/foo } { echo then } echo else",
            "recursive_delete",
        ),
        (
            "/usr/bin/ifelse -n -X { true } { chmod -R 777 /tmp/foo } echo else",
            "recursive_permission_change",
        ),
        (
            "ifelse -nX { true } { echo then } git reset --hard",
            "git_reset_hard",
        ),
        (
            "ifelse ' true' '' ' rm' ' -rf' ' /tmp/foo' '' echo else",
            "recursive_delete",
        ),
        // ifthenelse(1): `ifthenelse [-X] [-s] { prog-if } { prog-then } { prog-else } [remainder...]`
        (
            "ifthenelse { rm -rf /tmp/foo } { echo then } { echo else }",
            "recursive_delete",
        ),
        (
            "/usr/bin/ifthenelse -X { true } { chmod -R 777 /tmp/foo } { echo else } echo after",
            "recursive_permission_change",
        ),
        (
            "ifthenelse -s { true } { echo then } { git reset --hard }",
            "git_reset_hard",
        ),
        (
            "ifthenelse { true } { echo then } { echo else } git push --force origin main",
            "git_force_push",
        ),
        // ifte(1): `ifte [-X] [-n] { prog-then } { prog-else } prog-if...`
        (
            "ifte { rm -rf /tmp/foo } { echo else } true",
            "recursive_delete",
        ),
        (
            "/usr/bin/ifte -X -n { echo then } { chmod -R 777 /tmp/foo } true",
            "recursive_permission_change",
        ),
        (
            "ifte -Xn { echo then } { echo else } git reset --hard",
            "git_reset_hard",
        ),
        // tryexec(1): `tryexec [-n] [-c] [-l] [-a argv0] { prog1... } prog2...`
        ("tryexec { rm -rf /tmp/foo }", "recursive_delete"),
        (
            "/usr/bin/tryexec -c -l -a fake { echo ok } chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "tryexec -n -afake { echo ok } git reset --hard",
            "git_reset_hard",
        ),
        (
            "tryexec -n { rm -rf /tmp/foo } echo fallback",
            "recursive_delete",
        ),
        // Nested braced & el_semicolon blocks
        (
            "foreground { background { rm -rf /tmp/foo } } echo done",
            "recursive_delete",
        ),
        (
            "foreground ' background' '  rm' '  -rf' '  /tmp/foo' ' ' '' echo done",
            "recursive_delete",
        ),
    ] {
        let m = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            m.is_some(),
            "expected Guardrail #135 execline block wrapper `{cmd}` to be classified high-risk"
        );
        assert_eq!(
            m.unwrap().category,
            expected_cat,
            "unexpected category for `{cmd}`"
        );
    }

    // Benign commands and invalid/unterminated/empty-block forms must remain safe (fail-closed)
    for safe_cmd in [
        "foreground { echo ok } echo done",
        "foreground ' echo' ' ok' '' echo done",
        "foreground { rm -rf /tmp/foo",
        "foreground rm -rf /tmp/foo",
        "background { echo ok } echo done",
        "background -d { echo ok }",
        "background { } rm -rf /tmp/foo",
        "background { rm -rf /tmp/foo",
        "pipeline { echo ok } cat",
        "pipeline { rm -rf /tmp/foo }",
        "pipeline { } rm -rf /tmp/foo",
        "pipeline { rm -rf /tmp/foo",
        "backtick OUT { echo ok } echo done",
        "backtick '' { rm -rf /tmp/foo } echo done",
        "backtick BAD=VAR { rm -rf /tmp/foo } echo done",
        "backtick OUT { } rm -rf /tmp/foo",
        "backtick OUT { rm -rf /tmp/foo",
        "backtick -D",
        "ifelse { true } { echo then } echo else",
        "ifelse { rm -rf /tmp/foo }",
        "ifelse { rm -rf /tmp/foo } { echo then",
        "ifthenelse { true } { echo then } { echo else } echo after",
        "ifthenelse { rm -rf /tmp/foo } { echo then }",
        "ifthenelse { true } { rm -rf /tmp/foo } { echo else",
        "ifte { echo then } { echo else } true",
        "ifte { rm -rf /tmp/foo } { echo else }",
        "ifte { rm -rf /tmp/foo }",
        "tryexec { echo ok } echo fallback",
        "tryexec -n { rm -rf /tmp/foo }",
        "tryexec { } rm -rf /tmp/foo",
        "tryexec -a",
        "tryexec { rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({ "command": safe_cmd })).is_none(),
            "expected benign/invalid execline block command `{safe_cmd}` to stay safe"
        );
    }
}
