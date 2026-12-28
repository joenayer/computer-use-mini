//! Tests for Guardrail #148 classic Unix GTFOBins CLI exec wrapper payload extractors.

use super::classify_scoped_high_risk;
use serde_json::json;

fn assert_blocked(cmds: &[(&str, &str)]) {
    for &(cmd, expected_cat) in cmds {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected high-risk classification for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }
}

fn assert_safe(cmds: &[&str]) {
    for &cmd in cmds {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            hit.is_none(),
            "expected safe command `{cmd}` not to trigger confirm gate, got {hit:?}"
        );
    }
}

#[test]
fn guardrail_148_awk_sed_vim_emacs_wrappers_classified() {
    assert_blocked(&[
        // awk / gawk / mawk / nawk
        (
            r#"awk 'BEGIN { system("rm -rf /tmp/foo") }'"#,
            "recursive_delete",
        ),
        (
            r#"gawk -v a=1 -e 'BEGIN { system("chmod -R 777 /tmp/foo") }'"#,
            "recursive_permission_change",
        ),
        (
            r#"mawk -F: 'BEGIN { "git reset --hard" | getline }'"#,
            "git_reset_hard",
        ),
        (
            r#"nawk 'BEGIN { print "x" | "rm -rf /tmp/foo" }'"#,
            "recursive_delete",
        ),
        (
            r#"/usr/bin/gawk --source='BEGIN { system("rm -rf /tmp/foo") }'"#,
            "recursive_delete",
        ),
        (
            r#"gawk 'BEGIN { print "x" |& "rm -rf /tmp/foo" }'"#,
            "recursive_delete",
        ),
        (
            r#"gawk 'BEGIN { "git reset --hard" |& getline x }'"#,
            "git_reset_hard",
        ),
        // sed / gsed
        (
            "sed -n '1e rm -rf /tmp/foo' /tmp/in.txt",
            "recursive_delete",
        ),
        ("sed '1d;e rm -rf /tmp/foo' /tmp/in.txt", "recursive_delete"),
        (
            "sed -n 'p;s/.*/rm -rf \\/tmp\\/foo/e' /tmp/in.txt",
            "recursive_delete",
        ),
        ("sed '{e rm -rf /tmp/foo}' /tmp/in.txt", "recursive_delete"),
        (
            "sed '/foo/!e chmod -R 777 /tmp/foo' /tmp/in.txt",
            "recursive_permission_change",
        ),
        (
            "sed '\\#foo#e git reset --hard' /tmp/in.txt",
            "git_reset_hard",
        ),
        (
            "gsed -e 'e chmod -R 777 /tmp/foo' /tmp/in.txt",
            "recursive_permission_change",
        ),
        (
            "sed --expression='s/.*/rm -rf \\/tmp\\/foo/e' /tmp/in.txt",
            "recursive_delete",
        ),
        (
            "sed 's|.*|git reset --hard|ge' /tmp/in.txt",
            "git_reset_hard",
        ),
        (
            "sed -n '1,2e rm -rf /tmp/foo' /tmp/in.txt",
            "recursive_delete",
        ),
        // vim / vi / nvim / ex / view / vimdiff
        ("vim -c ':!rm -rf /tmp/foo'", "recursive_delete"),
        ("vim -c 'echo 1 | !rm -rf /tmp/foo'", "recursive_delete"),
        ("vim -c '%!rm -rf /tmp/foo'", "recursive_delete"),
        (
            r#"vim -c 'py3 import os; os.system("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            "nvim --headless -u NONE --cmd '!chmod -R 777 /tmp/foo' +q",
            "recursive_permission_change",
        ),
        ("vi '+!git reset --hard' /tmp/in.txt", "git_reset_hard"),
        ("ex -c 'silent !rm -rf /tmp/foo' -c q", "recursive_delete"),
        ("vim -c 'r !rm -rf /tmp/foo'", "recursive_delete"),
        (
            "view -c 'call system(\"rm -rf /tmp/foo\")'",
            "recursive_delete",
        ),
        (
            "vimdiff -c \"echo system('rm -rf /tmp/foo')\" a b",
            "recursive_delete",
        ),
        // emacs / emacsclient
        (
            r#"emacs -Q --batch --eval '(shell-command "rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"emacs -Q --batch --eval '(shell-command-to-string "chmod -R 777 /tmp/foo")'"#,
            "recursive_permission_change",
        ),
        (
            r#"emacsclient -e '(async-shell-command "git reset --hard")'"#,
            "git_reset_hard",
        ),
        (
            "emacsclient -a 'rm -rf /tmp/foo' /tmp/in.txt",
            "recursive_delete",
        ),
        (
            r#"emacs -Q --batch --execute '(shell-command "rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"emacs -Q --batch --eval '(start-process-shell-command "x" nil "rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"emacs -Q --batch --eval '(process-lines "rm" "-rf" "/tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"emacs -Q --batch --eval '(call-process "sh" nil nil nil "-c" "rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            "emacsclient --alternate-editor='rm -rf /tmp/foo' /tmp/in.txt",
            "recursive_delete",
        ),
    ]);

    assert_safe(&[
        "awk '{print $1}' /tmp/in.txt",
        r#"awk 'BEGIN { system("echo hello") }'"#,
        "awk -f script.awk /tmp/in.txt",
        "awk -F 'rm -rf /tmp/foo' '{print $1}' /tmp/in.txt",
        "sed 's/foo/bar/g' /tmp/in.txt",
        "sed 's/foo/bar/w/tmp/test' /tmp/in.txt",
        "sed -n '1,5p' /tmp/in.txt",
        "sed 's/.*/rm -rf \\/tmp\\/foo/g' /tmp/in.txt",
        "sed -f script.sed /tmp/in.txt",
        "vim /tmp/in.txt",
        "vim -c ':echo \"hello\"' /tmp/in.txt",
        "nvim -u NONE /tmp/in.txt",
        "emacs -Q --batch --eval '(+ 1 2)'",
        "emacsclient -a '' /tmp/in.txt",
    ]);
}

#[test]
fn guardrail_148_zip_sort_split_tcpdump_scp_man_less_wrappers_classified() {
    assert_blocked(&[
        // zip
        (
            "zip /tmp/a.zip /tmp/in.txt -T -TT 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "zip /tmp/a.zip /tmp/in.txt -T --unzip-command 'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "zip /tmp/a.zip /tmp/in.txt -T --unzip-command='git reset --hard'",
            "git_reset_hard",
        ),
        // sort
        (
            "sort --compress-program='rm -rf /tmp/foo' /tmp/in.txt",
            "recursive_delete",
        ),
        (
            "sort -k 1 --compress-pro 'chmod -R 777 /tmp/foo' /tmp/in.txt",
            "recursive_permission_change",
        ),
        // split
        (
            "split --filter='rm -rf /tmp/foo' /tmp/in.txt",
            "recursive_delete",
        ),
        (
            "split -l 10 --fi 'chmod -R 777 /tmp/foo' /tmp/in.txt",
            "recursive_permission_change",
        ),
        // tcpdump
        (
            "tcpdump -ln -i lo -w /dev/null -W 1 -G 1 -z 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "tcpdump -z'chmod -R 777 /tmp/foo' -r /tmp/cap.pcap",
            "recursive_permission_change",
        ),
        // scp
        ("scp -S 'rm -rf /tmp/foo' a host:b", "recursive_delete"),
        (
            "scp -o ProxyCommand='chmod -R 777 /tmp/foo' a host:b",
            "recursive_permission_change",
        ),
        (
            "scp -o 'LocalCommand rm -rf /tmp/foo' a host:b",
            "recursive_delete",
        ),
        (
            "scp -o KnownHostsCommand='rm -rf /tmp/foo' a host:b",
            "recursive_delete",
        ),
        // man
        ("man -P 'rm -rf /tmp/foo' ls", "recursive_delete"),
        (
            "man --pager='chmod -R 777 /tmp/foo' ls",
            "recursive_permission_change",
        ),
        ("man --html='git reset --hard' ls", "git_reset_hard"),
        ("man -H'rm -rf /tmp/foo' ls", "recursive_delete"),
        // less / more
        ("less '+!rm -rf /tmp/foo' /tmp/in.txt", "recursive_delete"),
        (
            "less --cmd='!rm -rf /tmp/foo' /tmp/in.txt",
            "recursive_delete",
        ),
        (
            "less --cmd '!chmod -R 777 /tmp/foo' /tmp/in.txt",
            "recursive_permission_change",
        ),
        (
            "more '+!chmod -R 777 /tmp/foo' /tmp/in.txt",
            "recursive_permission_change",
        ),
    ]);

    assert_safe(&[
        "zip /tmp/a.zip /tmp/in.txt",
        "zip /tmp/a.zip /tmp/in.txt -T -TT 'echo ok'",
        "sort -k 1 /tmp/in.txt",
        "sort --compress-program=gzip /tmp/in.txt",
        "split -l 100 /tmp/in.txt /tmp/part_",
        "split --filter='gzip > $FILE.gz' /tmp/in.txt",
        "tcpdump -i lo -c 5",
        "tcpdump -Q in -E 'rm -rf /tmp/foo' -i lo",
        "tcpdump -z gzip -w /tmp/out.pcap",
        "scp -P 2222 a host:b",
        "scp -o StrictHostKeyChecking=no a host:b",
        "man -P cat ls",
        "man --html ls",
        "man -H ls",
        "man -p 'rm -rf /tmp/foo' ls",
        "man ls",
        "less /tmp/in.txt",
        "less --cmd='/rm -rf /tmp/foo' /tmp/in.txt",
        "less +/pattern /tmp/in.txt",
        "more /tmp/in.txt",
    ]);
}

#[test]
fn guardrail_148_php_and_lua_wrappers_classified() {
    assert_blocked(&[
        // php
        (r#"php -r 'system("rm -rf /tmp/foo");'"#, "recursive_delete"),
        (
            r#"php --run 'exec("chmod -R 777 /tmp/foo");'"#,
            "recursive_permission_change",
        ),
        (
            r#"php -r "passthru('git reset --hard');""#,
            "git_reset_hard",
        ),
        (
            r#"php -r 'shell_exec("rm -rf /tmp/foo");'"#,
            "recursive_delete",
        ),
        (
            r#"php -r 'popen("rm -rf /tmp/foo", "r");'"#,
            "recursive_delete",
        ),
        (
            r#"php -R 'proc_open("rm -rf /tmp/foo", [], $p);'"#,
            "recursive_delete",
        ),
        (r#"php -r 'SYSTEM("rm -rf /tmp/foo");'"#, "recursive_delete"),
        (
            r#"php -r 'Shell_Exec("chmod -R 777 /tmp/foo");'"#,
            "recursive_permission_change",
        ),
        ("php -r 'echo `rm -rf /tmp/foo`;'", "recursive_delete"),
        // lua / luajit
        (
            r#"lua -e 'os.execute("rm -rf /tmp/foo")'"#,
            "recursive_delete",
        ),
        (
            r#"lua -e 'os.execute "rm -rf /tmp/foo"'"#,
            "recursive_delete",
        ),
        (
            r#"lua -e 'io.popen"chmod -R 777 /tmp/foo"'"#,
            "recursive_permission_change",
        ),
        (
            r#"luajit -e "os.execute'git reset --hard'""#,
            "git_reset_hard",
        ),
        (
            r#"luajit -e "io.popen('chmod -R 777 /tmp/foo')""#,
            "recursive_permission_change",
        ),
        (
            r#"lua -e'os.execute("git reset --hard")'"#,
            "git_reset_hard",
        ),
    ]);

    assert_safe(&[
        "php -r 'echo 1 + 1;'",
        r#"php -r 'echo "`rm -rf /tmp/foo`";'"#,
        r#"php -r 'system("echo ok");'"#,
        "php script.php",
        "lua -e 'print(1 + 1)'",
        r#"lua -e 'os.execute("echo ok")'"#,
        "luajit script.lua",
    ]);
}

#[test]
fn guardrail_148_utf8_double_dash_and_pty_start_symmetry() {
    assert_safe(&[
        "awk 'BEGIN { x = \"ééé\"; print x }'",
        "sed 's/é/à/g' /tmp/in.txt",
        "vim -c 'echo \"🚀\"' -- '+!rm -rf /tmp/foo'",
        "emacs -Q --batch --eval '(message \"ééé\")'",
        "zip /tmp/a.zip -- -TT 'rm -rf /tmp/foo'",
        "sort -- --compress-program='rm -rf /tmp/foo'",
        "split -- --filter='rm -rf /tmp/foo'",
        "tcpdump -- -z 'rm -rf /tmp/foo'",
        "scp -- -S 'rm -rf /tmp/foo' host:b",
        "man -- -P 'rm -rf /tmp/foo'",
        "less -- '+!rm -rf /tmp/foo'",
        "php -r 'echo \"ééé\";' -- -r 'system(\"rm -rf /tmp/foo\");'",
        "lua -- -e 'os.execute(\"rm -rf /tmp/foo\")'",
    ]);

    for (cmd, expected_cat) in [
        (
            r#"awk 'BEGIN { system("rm -rf /tmp/foo") }'"#,
            "recursive_delete",
        ),
        (
            "zip /tmp/a.zip /tmp/in.txt -T -TT 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        ("scp -S 'rm -rf /tmp/foo' a host:b", "recursive_delete"),
        (r#"php -r 'system("rm -rf /tmp/foo");'"#, "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("pty_start", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected pty_start classification for `{cmd}`"));
        assert_eq!(
            hit.category, expected_cat,
            "wrong pty_start category for `{cmd}`"
        );
    }
}
