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
