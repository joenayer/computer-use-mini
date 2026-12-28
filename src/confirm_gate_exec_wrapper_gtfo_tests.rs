//! Regression tests for Guardrail #147: Archive, transfer, VCS, DB, network,
//! snap, tracing & build CLI exec wrappers (`tar`/`gtar`, `rsync`, `git`,
//! `sqlite3`, `psql`, `mysql`/`mariadb`, `nc`/`ncat`/`netcat`, `socat`,
//! `snap`, `bpftrace`, `dtrace`, `make`/`gmake`/`bmake`).

use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_147_archive_transfer_vcs_db_net_trace_build_wrappers_classified() {
    for (cmd, expected_cat) in [
        (
            "tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec='rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "tar -xf a.tar --to-command='chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        ("gtar -I 'rm -rf /tmp/x' -cf a.tar src", "recursive_delete"),
        (
            "tar --use-compress-program='rm -rf /tmp/x' -cf a.tar src",
            "recursive_delete",
        ),
        (
            "tar --rsh-command='rm -rf /tmp/x' -cf host:a.tar src",
            "recursive_delete",
        ),
        (
            "tar -F 'rm -rf /tmp/x' -M -cf a.tar src",
            "recursive_delete",
        ),
        (
            "rsync -e 'chmod -R 777 /tmp/x' src/ dst/",
            "recursive_permission_change",
        ),
        (
            "rsync --rsh='rm -rf /tmp/x' src/ host:dst/",
            "recursive_delete",
        ),
        (
            "rsync --rsync-path='chmod -R 777 /tmp/x' src/ host:dst/",
            "recursive_permission_change",
        ),
        (
            "git -c core.sshCommand='rm -rf /tmp/x' fetch",
            "recursive_delete",
        ),
        (
            "git -c alias.boom='!rm -rf /tmp/x' boom",
            "recursive_delete",
        ),
        (
            "git -c core.fsmonitor='chmod -R 777 /tmp/x' status",
            "recursive_permission_change",
        ),
        (
            "git -C /repo submodule foreach 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        ("git rebase -x 'rm -rf /tmp/x' HEAD~1", "recursive_delete"),
        (
            "git rebase --exec='chmod -R 777 /tmp/x' main",
            "recursive_permission_change",
        ),
        ("git bisect run rm -rf /tmp/x", "recursive_delete"),
        (
            "git filter-branch --tree-filter 'rm -rf /tmp/x' HEAD",
            "recursive_delete",
        ),
        (
            "sqlite3 :memory: '.shell rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "sqlite3 -cmd '.system chmod -R 777 /tmp/x' :memory:",
            "recursive_permission_change",
        ),
        ("psql -c '\\! rm -rf /tmp/x'", "recursive_delete"),
        (
            "psql -U postgres --command='\\! chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        ("mysql -e '\\! rm -rf /tmp/x'", "recursive_delete"),
        (
            "mariadb --execute='system chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        ("nc -c 'rm -rf /tmp/x' 127.0.0.1 9999", "recursive_delete"),
        (
            "ncat --sh-exec 'rm -rf /tmp/x' 127.0.0.1 9999",
            "recursive_delete",
        ),
        (
            "netcat -e 'chmod -R 777 /tmp/x' 127.0.0.1 9999",
            "recursive_permission_change",
        ),
        ("ncat --exec='rm -rf /tmp/x' -l 9999", "recursive_delete"),
        ("socat - EXEC:'rm -rf /tmp/x'", "recursive_delete"),
        (
            "socat -d -d TCP-LISTEN:1234 SYSTEM:'chmod -R 777 /tmp/x',pty,stderr",
            "recursive_permission_change",
        ),
        (
            "snap run --command='rm -rf /tmp/x' core",
            "recursive_delete",
        ),
        (
            "snap run --shell core -c 'chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "bpftrace -c 'rm -rf /tmp/x' -e 'BEGIN { exit(); }'",
            "recursive_delete",
        ),
        (
            "bpftrace --unsafe -e 'BEGIN { system(\"rm -rf /tmp/x\"); exit(); }'",
            "recursive_delete",
        ),
        (
            "dtrace -c 'rm -rf /tmp/x' -n 'BEGIN { exit(0); }'",
            "recursive_delete",
        ),
        (
            "dtrace -w -n 'BEGIN { system(\"chmod -R 777 /tmp/x\"); exit(0); }'",
            "recursive_permission_change",
        ),
        (
            "make -s --eval='$(shell rm -rf /tmp/x)'",
            "recursive_delete",
        ),
        ("gmake -E 'x:; rm -rf /tmp/x'", "recursive_delete"),
        (
            "make 'FOO:=$(shell chmod -R 777 /tmp/x)'",
            "recursive_permission_change",
        ),
        ("bmake 'X!=rm -rf /tmp/x'", "recursive_delete"),
    ] {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert_eq!(
            got.as_ref().map(|h| h.category),
            Some(expected_cat),
            "expected `{cmd}` to classify as `{expected_cat}`, got {got:?}"
        );
    }

    for safe_cmd in [
        "tar -czf archive.tar.gz src/",
        "tar -cf /dev/null -- --to-command='rm -rf /tmp/x'",
        "tar -fI a.tar",
        "rsync -avz src/ dst/",
        "rsync -av src/ -- --rsh='rm -rf /tmp/x'",
        "git status",
        "git -C /repo log -n 5",
        "git -c user.name='rm -rf /tmp/x' status",
        "git rebase main",
        "git submodule status",
        "sqlite3 app.db 'SELECT 1;'",
        "psql -U postgres -c 'SELECT 1;'",
        "mysql -u root -e 'SHOW DATABASES;'",
        "mariadb -e 'SELECT 1;'",
        "nc -zv localhost 8080",
        "ncat -z 127.0.0.1 8080",
        "socat TCP-LISTEN:8080,reuseaddr,fork TCP:127.0.0.1:80",
        "snap list",
        "snap run firefox",
        "bpftrace -e 'BEGIN { printf(\"ok\\n\"); exit(); }'",
        "dtrace -n 'BEGIN { printf(\"ok\"); exit(0); }'",
        "make -j4 build",
        "gmake CC=clang test",
    ] {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": safe_cmd }));
        assert!(
            got.is_none(),
            "expected benign command `{safe_cmd}` to stay unflagged, got {got:?}"
        );
    }
}

#[test]
fn guardrail_147_round2_bypass_and_hardening_regressions() {
    for (cmd, expected_cat) in [
        // tar bundled -I/-F, dashless cluster, unique long prefix
        ("tar -xI'rm -rf /tmp/x' -f a.tar", "recursive_delete"),
        ("tar cfI a.tar 'rm -rf /tmp/x' src", "recursive_delete"),
        (
            "tar -xf a.tar --to-com='chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "tar --rmt-command='rm -rf /tmp/x' -cf host:a.tar src",
            "recursive_delete",
        ),
        (
            "tar --use='rm -rf /tmp/x' -cf a.tar src",
            "recursive_delete",
        ),
        (
            "tar --to-='chmod -R 777 /tmp/x' -xf a.tar",
            "recursive_permission_change",
        ),
        (
            "git -c interactive.diffFilter='rm -rf /tmp/x' add -p",
            "recursive_delete",
        ),
        (
            "git -c gpg.x509.program='chmod -R 777 /tmp/x' commit",
            "recursive_permission_change",
        ),
        // git optional global/rebase flags, submodule foreach multi-token tail, extra exec keys/subcmds
        (
            "git --exec-path -c alias.x='!rm -rf /tmp/x' x",
            "recursive_delete",
        ),
        (
            "git --list-cmds -c core.gitproxy='rm -rf /tmp/x' fetch",
            "recursive_delete",
        ),
        (
            "git -c gpg.program='chmod -R 777 /tmp/x' commit",
            "recursive_permission_change",
        ),
        (
            "git -c credential.https://example.com.helper='rm -rf /tmp/x' fetch",
            "recursive_delete",
        ),
        (
            "git -c filter.lfs.process='rm -rf /tmp/x' checkout",
            "recursive_delete",
        ),
        (
            "git rebase -S -x 'rm -rf /tmp/x' HEAD~1",
            "recursive_delete",
        ),
        (
            "git rebase --gpg-sign -x 'chmod -R 777 /tmp/x' main",
            "recursive_permission_change",
        ),
        ("git submodule foreach rm -rf /tmp/x", "recursive_delete"),
        (
            "git archive --exec='rm -rf /tmp/x' --remote=host:/r HEAD",
            "recursive_delete",
        ),
        (
            "git clone --upload-pack='chmod -R 777 /tmp/x' host:/r",
            "recursive_permission_change",
        ),
        (
            "git push --receive-pack='rm -rf /tmp/x' origin main",
            "recursive_delete",
        ),
        ("git difftool -x 'rm -rf /tmp/x' HEAD", "recursive_delete"),
        // make optional flags & != inside --eval
        (
            "make -j --eval='$(shell rm -rf /tmp/x)'",
            "recursive_delete",
        ),
        (
            "make --debug --eval='X!=chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        // mysql optional -p/--password & --pager
        ("mysql -p -e '\\! rm -rf /tmp/x'", "recursive_delete"),
        (
            "mysql --password -e 'system chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        ("mysql --pager='rm -rf /tmp/x' mydb", "recursive_delete"),
        // ncat --lua-exec
        (
            "ncat --lua-exec 'rm -rf /tmp/x' 127.0.0.1 9999",
            "recursive_delete",
        ),
        // bpftrace boolean --usdt-file-activation & dtrace -P/-m/-f/-i
        (
            "bpftrace --usdt-file-activation -c 'rm -rf /tmp/x' -e 'BEGIN { exit(); }'",
            "recursive_delete",
        ),
        (
            "dtrace -w -P 'BEGIN { system(\"rm -rf /tmp/x\"); }'",
            "recursive_delete",
        ),
        (
            "dtrace -w -f 'BEGIN { system(\"chmod -R 777 /tmp/x\"); }'",
            "recursive_permission_change",
        ),
        // sqlite3 prefixes & pipe-exec dot commands
        ("sqlite3 :memory: '.she rm -rf /tmp/x'", "recursive_delete"),
        (
            "sqlite3 :memory: '.sy chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "sqlite3 :memory: \".output '|rm -rf /tmp/x'\"",
            "recursive_delete",
        ),
        (
            "sqlite3 :memory: \".read '|chmod -R 777 /tmp/x'\"",
            "recursive_permission_change",
        ),
        // psql COPY PROGRAM & \o/\g/\i |cmd
        (
            "psql -c \"COPY t TO PROGRAM 'rm -rf /tmp/x'\"",
            "recursive_delete",
        ),
        (
            "psql -c '\\o |chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
    ] {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert_eq!(
            got.as_ref().map(|h| h.category),
            Some(expected_cat),
            "expected `{cmd}` to classify as `{expected_cat}`, got {got:?}"
        );
    }
}

#[test]
fn guardrail_147_utf8_and_short_prefix_safety() {
    for cmd in [
        "make --eval='İKé中文🔥 $(shell rm -rf /tmp/İ)'",
        "bpftrace -e 'BEGIN { /* İKé中文🔥 */ system(\"rm -rf /tmp/中文\"); }'",
        "dtrace -w -n 'BEGIN { /* 🔥 */ system(\"chmod -R 777 /tmp/é\"); }'",
        "sqlite3 :memory: '.she rm -rf /tmp/🔥'",
        "mysql -e 'system rm -rf /tmp/中文'",
        "socat - EXEC:'rm -rf /tmp/é'",
    ] {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            got.is_some(),
            "expected UTF-8 command `{cmd}` to classify without panicking"
        );
    }
    // Non-ASCII benign & short inputs must never panic or false-positive.
    for safe in [
        "make --eval='İKé中文🔥'",
        "bpftrace -e 'İKé中文🔥'",
        "dtrace -n '🔥'",
        "sqlite3 :memory: 'İ'",
        "mysql -e 'K'",
        "socat - 'İ:x'",
    ] {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": safe }));
        assert!(
            got.is_none(),
            "expected safe UTF-8 `{safe}` unflagged, got {got:?}"
        );
    }
}

#[test]
fn guardrail_147_pty_start_symmetry_and_double_dash_stops() {
    for (cmd, expected_cat) in [
        (
            "tar -xf a.tar --to-command='rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "git rebase -x 'chmod -R 777 /tmp/x' HEAD~1",
            "recursive_permission_change",
        ),
        ("make --eval='$(shell rm -rf /tmp/x)'", "recursive_delete"),
        (
            "ncat --sh-exec 'rm -rf /tmp/x' 127.0.0.1 9999",
            "recursive_delete",
        ),
        ("psql -c '\\! rm -rf /tmp/x'", "recursive_delete"),
        (
            "dtrace -c 'chmod -R 777 /tmp/x' -n 'BEGIN { exit(0); }'",
            "recursive_permission_change",
        ),
    ] {
        let got = classify_scoped_high_risk("pty_start", &json!({ "command": cmd }));
        assert_eq!(
            got.as_ref().map(|h| h.category),
            Some(expected_cat),
            "expected pty_start `{cmd}` to classify as `{expected_cat}`, got {got:?}"
        );
    }

    for safe_dd in [
        "git -- -c core.sshCommand='rm -rf /tmp/x'",
        "make -- --eval='$(shell rm -rf /tmp/x)'",
        "psql -- -c '\\! rm -rf /tmp/x'",
        "mysql -- -e '\\! rm -rf /tmp/x'",
        "ncat -- --exec='rm -rf /tmp/x'",
        "bpftrace -- -c 'rm -rf /tmp/x'",
        "dtrace -- -c 'rm -rf /tmp/x'",
    ] {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": safe_dd }));
        assert!(
            got.is_none(),
            "expected `--` stop `{safe_dd}` unflagged, got {got:?}"
        );
    }
}
