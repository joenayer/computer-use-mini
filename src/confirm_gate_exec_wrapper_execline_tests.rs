use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_131_execline_wrappers_classified() {
    for (cmd, expected_cat) in [
        // execlineb(1): `execlineb [-p|-P|-S nmin|-s nmin] [-q|-w|-W] [-e] [-c commandline] script args`
        ("execlineb -c 'rm -rf /tmp/foo'", "recursive_delete"),
        (
            "/usr/bin/execlineb -p -W -c 'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "execlineb -S 0 -s 0 -q -e -c 'git reset --hard'",
            "git_reset_hard",
        ),
        ("execlineb -pc 'rm -rf /tmp/foo'", "recursive_delete"),
        ("execlineb -c'rm -rf /tmp/foo'", "recursive_delete"),
        (
            "execlineb -S0 -c \"sh -c 'git push --force origin main'\"",
            "git_force_push",
        ),
        // redirfd(1): `redirfd -[r|w|u|a|x] [-N|-n] [-b] [-f] [-E|-e] fd|var file prog...`
        ("redirfd -w 1 /dev/null rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/redirfd -wnb 1 /tmp/fifo chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "redirfd --write --nonblock --no-autoimport 1 /dev/null git reset --hard",
            "git_reset_hard",
        ),
        (
            "redirfd -r -- 0 /tmp/-weird-file sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // fdmove(1): `fdmove [-c] to from prog...`
        ("fdmove 2 1 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/fdmove -c 2 1 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("fdmove -- 2 1 git reset --hard", "git_reset_hard"),
        (
            "fdmove -c -- 2 1 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // fdclose(1): `fdclose fd prog...` (no options)
        ("fdclose 0 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/fdclose 3 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("fdclose 1 git reset --hard", "git_reset_hard"),
        (
            "fdclose 0 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested execline chain
        (
            "redirfd -w 1 /dev/null fdmove -c 2 1 fdclose 0 execlineb -pc 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected high-risk classification for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }

    for safe in [
        // Safe execlineb usages (benign -c, script file only, dangerous string as -S/-s arg or post-`--`)
        "execlineb -c 'echo hello'",
        "execlineb -p /tmp/my-script.el",
        "execlineb -S 'rm -rf /tmp/foo' /tmp/my-script.el",
        "execlineb -s 'rm -rf /tmp/foo' /tmp/my-script.el",
        "execlineb -p -- -c 'rm -rf /tmp/foo'",
        // Safe redirfd usages (benign prog, dangerous string as file positional, missing prog)
        "redirfd -w 1 /dev/null echo hello",
        "redirfd -r 0 'rm -rf /tmp/foo' cat",
        "redirfd -w 1 'rm -rf /tmp/foo'",
        // Safe fdmove usages (benign prog, dangerous string as fd positional, missing prog)
        "fdmove -c 2 1 echo hello",
        "fdmove 2 'rm -rf /tmp/foo'",
        // Safe fdclose usages (benign prog, missing prog)
        "fdclose 0 echo hello",
        "fdclose 'rm -rf /tmp/foo'",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe }));
        assert!(
            hit.is_none(),
            "expected safe command `{safe}` not to trigger confirm gate, got {hit:?}"
        );
    }
}
