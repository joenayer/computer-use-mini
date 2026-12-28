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

#[test]
fn guardrail_132_execline_env_and_state_wrappers_classified() {
    for (cmd, expected_cat) in [
        // emptyenv(1): `emptyenv [-p|-l|-c|-o|-P] prog...`
        ("emptyenv rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/emptyenv -p -l chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "emptyenv --cleanup --pop-execline git reset --hard",
            "git_reset_hard",
        ),
        (
            "emptyenv -coP -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // export(1): `export variable value prog...` (no options; variable cannot contain `=`)
        ("export FOO bar rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/export PATH /usr/bin chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("export -v 1 git reset --hard", "git_reset_hard"),
        (
            "export A '' sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // unexport(1): `unexport variable prog...` (no options; variable cannot contain `=`)
        ("unexport FOO rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/unexport LD_PRELOAD chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("unexport -v git reset --hard", "git_reset_hard"),
        (
            "unexport SECRET sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // cd(1) / execline-cd(1): `cd path prog...` (no options)
        ("cd /tmp rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/execline-cd /tmp chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("cd -weird-dir git reset --hard", "git_reset_hard"),
        (
            "execline-cd /var/tmp sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // umask(1) / execline-umask(1): `umask [-S|--symbolic] [mask] [prog...]`
        ("umask 0022 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/execline-umask -S u=rwx,g=rx,o=rx chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "umask --symbolic -- 0077 git reset --hard",
            "git_reset_hard",
        ),
        (
            "execline-umask 0027 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested execline chains combining Guardrail #131 and #132 wrappers
        (
            "emptyenv -p export FOO bar unexport BAZ rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "execlineb -c 'cd /tmp umask 0022 rm -rf /tmp/foo'",
            "recursive_delete",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected high-risk classification for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }

    for safe in [
        // Safe emptyenv usages
        "emptyenv",
        "emptyenv -p",
        "emptyenv -p echo hello",
        // Safe export usages (including POSIX shell `export VAR=val` and missing prog)
        "export",
        "export FOO=bar",
        "export FOO='rm -rf /tmp/foo'",
        "export FOO=1 BAR=2 'rm -rf /tmp/foo'",
        "export FOO bar",
        "export FOO 'rm -rf /tmp/foo'",
        "export FOO bar echo hello",
        // Safe unexport usages
        "unexport",
        "unexport FOO",
        "unexport 'rm -rf /tmp/foo'",
        "unexport FOO=bar rm -rf /tmp/foo",
        "unexport FOO echo hello",
        // Safe cd / execline-cd usages (including POSIX shell `cd /tmp`)
        "cd",
        "cd /tmp",
        "cd -P /tmp",
        "cd 'rm -rf /tmp/foo'",
        "cd /tmp echo hello",
        "execline-cd /tmp echo hello",
        // Safe umask / execline-umask usages (including POSIX shell `umask -S` / `umask 0022`)
        "umask",
        "umask -S",
        "umask --symbolic",
        "umask 0022",
        "umask -S u=rwx",
        "umask 'rm -rf /tmp/foo'",
        "umask 0022 echo hello",
        "execline-umask -S 0022 echo hello",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe }));
        assert!(
            hit.is_none(),
            "expected safe command `{safe}` not to trigger confirm gate, got {hit:?}"
        );
    }
}

#[test]
fn guardrail_133_execline_fd_envfile_and_var_wrappers_classified() {
    for (cmd, expected_cat) in [
        // fdswap(1): `fdswap fd1 fd2 prog...` (no options)
        ("fdswap 1 2 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/fdswap 0 3 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("fdswap 1 2 git reset --hard", "git_reset_hard"),
        (
            "fdswap 1 2 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // fdblock(1): `fdblock [-n] fd prog...`
        ("fdblock 0 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/fdblock -n 3 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("fdblock -n -- 1 git reset --hard", "git_reset_hard"),
        (
            "fdblock 0 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // fdreserve(1): `fdreserve n prog...` (no options)
        ("fdreserve 2 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/fdreserve 4 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("fdreserve 1 git reset --hard", "git_reset_hard"),
        (
            "fdreserve 3 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // heredoc(1): `heredoc [-d] fd string command...`
        ("heredoc 0 'hello' rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/heredoc -d 0 'payload' chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "heredoc -d -- 3 '-weird-body' git reset --hard",
            "git_reset_hard",
        ),
        (
            "heredoc 0 '' sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // envfile(1): `envfile [-i|-I] file prog...`
        ("envfile /etc/app.env rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/envfile -I /etc/app.env chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "envfile -i -- -weird.env git reset --hard",
            "git_reset_hard",
        ),
        (
            "envfile - sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // getcwd(1): `getcwd [-E|-e] variable prog...`
        ("getcwd CWD rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/getcwd -E PWD_VAR chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("getcwd -e -- DIR git reset --hard", "git_reset_hard"),
        (
            "getcwd MYDIR sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // getpid(1): `getpid [-E|-e] [-P|-p] variable prog...`
        ("getpid PID rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/getpid -E -P PPID_VAR chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("getpid -ep -- MYPID git reset --hard", "git_reset_hard"),
        (
            "getpid -P PID sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested chains combining Guardrails #131, #132 & #133
        (
            "envfile -I /etc/app.env fdswap 1 2 heredoc -d 0 'ok' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "getcwd CWD getpid -P PID fdblock -n 0 rm -rf /tmp/foo",
            "recursive_delete",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected high-risk classification for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }

    for safe in [
        "fdswap",
        "fdswap 1",
        "fdswap 1 'rm -rf /tmp/foo'",
        "fdswap 1 2 echo hello",
        "fdblock",
        "fdblock -n 0",
        "fdblock -n 'rm -rf /tmp/foo'",
        "fdblock -n 0 echo hello",
        "fdreserve",
        "fdreserve 2",
        "fdreserve 'rm -rf /tmp/foo'",
        "fdreserve 2 echo hello",
        "heredoc",
        "heredoc -d 0",
        "heredoc -d 0 'rm -rf /tmp/foo'",
        "heredoc -d 0 'hello' echo ok",
        "envfile",
        "envfile -I",
        "envfile -I 'rm -rf /tmp/foo'",
        "envfile /etc/app.env echo hello",
        "getcwd",
        "getcwd -E CWD",
        "getcwd -E '' rm -rf /tmp/foo",
        "getcwd -E A=B rm -rf /tmp/foo",
        "getcwd CWD echo hello",
        "getpid",
        "getpid -E -P PID",
        "getpid -P '' rm -rf /tmp/foo",
        "getpid -E A=B rm -rf /tmp/foo",
        "getpid -P PID echo hello",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe }));
        assert!(
            hit.is_none(),
            "expected safe command `{safe}` not to trigger confirm gate, got {hit:?}"
        );
    }
}
