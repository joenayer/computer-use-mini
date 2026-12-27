//! Extended unit tests for Confirm Gate exec-wrapper classification (Beta 56+).

use super::classify_scoped_high_risk;
use serde_json::json;

#[test]
fn beta56_xvfb_run_numactl_and_sg_wrappers_classified() {
    for (cmd, expected_cat) in [
        // Xvfb xvfb-run
        ("xvfb-run rm -rf /tmp/foo", "recursive_delete"),
        (
            "xvfb-run -a -e /tmp/err.log -f /tmp/auth -n 99 -l -p MIT-MAGIC-COOKIE-1 -s '-screen 0 1280x720x24' -w 2 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "xvfb-run --auto-servernum --server-args='-screen 0 1024x768x24' --error-file /tmp/err -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "xvfb-run -d --auto-display rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/xvfb-run -ae/tmp/err.log sh -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // Linux numactl
        ("numactl rm -rf /tmp/foo", "recursive_delete"),
        ("numactl -w all rm -rf /tmp/foo", "recursive_delete"),
        (
            "numactl --interleave=all --physcpubind 0-3 --membind=0 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "numactl -a -b -i all -C 0-1 -N 0 -m 0 -p 0 -P 0,1 -w all -- git push --force origin main",
            "git_force_push",
        ),
        (
            "numactl -l -c 0 -- sh -c 'git reset --hard'",
            "git_reset_hard",
        ),
        (
            "/usr/bin/numactl --weighted-interleave=0,1 --cpunodebind=0 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // shadow-utils sg
        ("sg staff -c 'rm -rf /tmp/foo'", "recursive_delete"),
        ("sg staff 'chmod -R 777 /tmp/foo'", "recursive_permission_change"),
        ("sg - wheel -c 'git reset --hard'", "git_reset_hard"),
        ("/usr/bin/sg - sudo 'git push --force origin main'", "git_force_push"),
        ("sg staff -c reboot", "protected_command"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + NonExec inspection modes must NOT false-positive
    for safe_cmd in [
        "xvfb-run -a ls -la",
        "xvfb-run -h rm -rf /tmp/foo",
        "xvfb-run --help rm -rf /tmp/foo",
        "xvfb-run -a --help rm -rf /tmp/foo",
        "xvfb-run -a",
        "numactl --interleave=all ls -la",
        "numactl --show rm -rf /tmp/foo",
        "numactl -s rm -rf /tmp/foo",
        "numactl --hardware rm -rf /tmp/foo",
        "numactl -H rm -rf /tmp/foo",
        "numactl --version rm -rf /tmp/foo",
        "numactl --verify rm -rf /tmp/foo",
        "numactl -V rm -rf /tmp/foo",
        "numactl --show",
        "sg staff -c 'ls -la'",
        "sg staff 'ls -la'",
        "sg - staff",
        "sg staff",
        "sg --help rm -rf /tmp/foo",
        "sg -h rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta57_capsh_start_stop_daemon_and_ltrace_wrappers_classified() {
    for (cmd, expected_cat) in [
        // libcap capsh
        ("capsh -- -c 'rm -rf /tmp/foo'", "recursive_delete"),
        ("capsh --gid=0 --uid=0 -- -c 'chmod -R 777 /tmp/foo'", "recursive_permission_change"),
        ("capsh -+ -c 'git reset --hard'", "git_reset_hard"),
        ("capsh == -- -c 'git push --force origin main'", "git_force_push"),
        ("capsh =+ --shell=/bin/sh -- -c 'rm -rf /tmp/foo'", "recursive_delete"),
        ("/usr/sbin/capsh --shell=/bin/rm -- -rf /tmp/foo", "recursive_delete"),
        ("capsh --shell=/sbin/reboot --", "protected_command"),
        // dpkg start-stop-daemon
        ("start-stop-daemon -S -x /bin/rm -- -rf /tmp/foo", "recursive_delete"),
        (
            "start-stop-daemon --start --background --startas /bin/sh -- -c 'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "start-stop-daemon -Sbx /bin/true -a /bin/sh -- -c 'git reset --hard'",
            "git_reset_hard",
        ),
        (
            "/usr/sbin/start-stop-daemon --start --pidfile /tmp/p.pid --chdir /tmp --exec /usr/bin/git -- push --force origin main",
            "git_force_push",
        ),
        (
            "start-stop-daemon -S -u root -O /tmp/out.log -a /sbin/reboot",
            "protected_command",
        ),
        (
            "start-stop-daemon -S --startas='' --exec /bin/rm -- -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "start-stop-daemon -S -a ' ' -x /bin/rm -- -rf /tmp/foo",
            "recursive_delete",
        ),
        // Linux ltrace
        ("ltrace rm -rf /tmp/foo", "recursive_delete"),
        (
            "ltrace -f -S -e malloc -o /tmp/ltrace.out -s 128 -u root chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "ltrace --config /tmp/l.conf --library libc.so.6 --output=/tmp/out -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/ltrace -fo/tmp/out -p 1234 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + NonExec modes must NOT false-positive
    for safe_cmd in [
        "capsh --print",
        "capsh --help -- -c 'rm -rf /tmp/foo'",
        "capsh -h -- -c 'rm -rf /tmp/foo'",
        "capsh -- -c 'ls -la'",
        "capsh --",
        "start-stop-daemon -K -x /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon --stop --exec /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon -T -x /bin/rm",
        "start-stop-daemon --pidof -x /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon -S --pidof -x /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon -S -t -x /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon -S --test -x /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon -H -S -x /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon -V -S -x /bin/rm -- -rf /tmp/foo",
        "start-stop-daemon -S -x /bin/ls -- -la",
        "ltrace ls -la",
        "ltrace -p 1234",
        "ltrace -h rm -rf /tmp/foo",
        "ltrace --help rm -rf /tmp/foo",
        "ltrace -V rm -rf /tmp/foo",
        "ltrace --version rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta58_sshpass_gosu_su_exec_and_proxychains_wrappers_classified() {
    for (cmd, expected_cat) in [
        // sshpass
        ("sshpass -p secret rm -rf /tmp/foo", "recursive_delete"),
        ("sshpass -pMY_V_PASS rm -rf /tmp/foo", "recursive_delete"),
        (
            "sshpass -eMY_VALUE chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "sshpass -e -v -P 'Enter pass:' -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/sshpass -f /tmp/pw -d 3 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // gosu & su-exec
        ("gosu root rm -rf /tmp/foo", "recursive_delete"),
        (
            "gosu 1000:1000 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/local/bin/gosu nobody:root bash -c 'git reset --hard'",
            "git_reset_hard",
        ),
        (
            "su-exec root git push --force origin main",
            "git_force_push",
        ),
        ("su-exec 0:0 reboot", "protected_command"),
        // proxychains / proxychains4
        ("proxychains rm -rf /tmp/foo", "recursive_delete"),
        (
            "proxychains4 -q -f /etc/proxychains4.conf chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "proxychains4 -qf/tmp/pc.conf -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/proxychains4 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + NonExec modes must NOT false-positive
    for safe_cmd in [
        "sshpass -p secret ls -la",
        "sshpass -h rm -rf /tmp/foo",
        "sshpass -V rm -rf /tmp/foo",
        "sshpass -e -V rm -rf /tmp/foo",
        "gosu root ls -la",
        "gosu --help rm -rf /tmp/foo",
        "gosu -h rm -rf /tmp/foo",
        "gosu -? rm -rf /tmp/foo",
        "gosu --version rm -rf /tmp/foo",
        "gosu -v rm -rf /tmp/foo",
        "gosu root",
        "su-exec root ls -la",
        "su-exec root",
        "proxychains ls -la",
        "proxychains4 -q -f /etc/proxychains4.conf ls -la",
        "proxychains4 --help rm -rf /tmp/foo",
        "proxychains4 -h rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta59_eatmydata_torsocks_and_chpst_wrappers_classified() {
    for (cmd, expected_cat) in [
        // eatmydata
        ("eatmydata rm -rf /tmp/foo", "recursive_delete"),
        ("eatmydata -- rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/eatmydata chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "eatmydata -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // torsocks
        ("torsocks rm -rf /tmp/foo", "recursive_delete"),
        (
            "torsocks -q -a 127.0.0.1 -P 9050 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "torsocks -u alice -p secret -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/torsocks --address=127.0.0.1 --port=9050 -i bash -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "torsocks --debug --user alice --pass secret --quiet rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // chpst (runit / BusyBox)
        ("chpst -u nobody rm -rf /tmp/foo", "recursive_delete"),
        ("chpst -a 1048576 rm -rf /tmp/foo", "recursive_delete"),
        ("chpst -s 65536 rm -rf /tmp/foo", "recursive_delete"),
        ("chpst -n -5 rm -rf /tmp/foo", "recursive_delete"),
        (
            "chpst -vP012 -C /tmp -e /etc/envdir -n 10 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "chpst -/ /mnt/root -m 1048576 -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "chpst -/mnt/root -l /tmp/lock -b custom0 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("/usr/bin/chpst -U www-data reboot", "protected_command"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + NonExec modes must NOT false-positive
    for safe_cmd in [
        "eatmydata ls -la",
        "eatmydata -- ls -la",
        "eatmydata --",
        "eatmydata -- -- rm -rf /tmp/foo",
        "torsocks ls -la",
        "torsocks -q -a 127.0.0.1 -P 9050 ls -la",
        "torsocks -h rm -rf /tmp/foo",
        "torsocks --help rm -rf /tmp/foo",
        "torsocks --version rm -rf /tmp/foo",
        "torsocks --shell rm -rf /tmp/foo",
        "chpst -u nobody ls -la",
        "chpst -V rm -rf /tmp/foo",
        "chpst -v -V rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta60_chronic_unbuffer_and_daemontools_wrappers_classified() {
    for (cmd, expected_cat) in [
        // chronic (moreutils)
        ("chronic rm -rf /tmp/foo", "recursive_delete"),
        ("chronic -e -v rm -rf /tmp/foo", "recursive_delete"),
        (
            "chronic -ev -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/chronic sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // unbuffer (expect)
        ("unbuffer rm -rf /tmp/foo", "recursive_delete"),
        ("unbuffer -p rm -rf /tmp/foo", "recursive_delete"),
        ("unbuffer -p -- git reset --hard", "git_reset_hard"),
        (
            "/usr/bin/unbuffer chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        // softlimit (daemontools / BusyBox)
        ("softlimit -m 1048576 rm -rf /tmp/foo", "recursive_delete"),
        ("softlimit -m = rm -rf /tmp/foo", "recursive_delete"),
        ("softlimit -u nobody rm -rf /tmp/foo", "recursive_delete"),
        (
            "softlimit -U nobody chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "softlimit -e /etc/app/env git reset --hard",
            "git_reset_hard",
        ),
        ("softlimit -/ /jail reboot", "protected_command"),
        ("softlimit -n 10 rm -rf /tmp/foo", "recursive_delete"),
        (
            "softlimit -a1048576 -s 65536 -t 30 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/softlimit -d 10000 -o 64 -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "softlimit -p 10 -f 1024 -c 0 -r 1024 -l 1024 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // setlock (daemontools / BusyBox)
        ("setlock /tmp/app.lock rm -rf /tmp/foo", "recursive_delete"),
        (
            "setlock -nX /tmp/app.lock chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/setlock -N -- -weird.lock git reset --hard",
            "git_reset_hard",
        ),
        // setuidgid / envuidgid / envdir (daemontools / BusyBox)
        ("setuidgid root rm -rf /tmp/foo", "recursive_delete"),
        (
            "setuidgid -- nobody chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("envuidgid www-data git reset --hard", "git_reset_hard"),
        (
            "/usr/bin/envdir /etc/app/env sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // pgrphack (daemontools)
        ("pgrphack rm -rf /tmp/foo", "recursive_delete"),
        ("/usr/bin/pgrphack -- reboot", "protected_command"),
        // Nested wrapper chains
        (
            "chronic unbuffer softlimit -m 1048576 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "setlock -n /tmp/app.lock envdir /etc/app/env rm -rf /tmp/foo",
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

    // Safe invocations + NonExec + missing-operand forms must NOT false-positive
    for safe_cmd in [
        "chronic ls -la",
        "chronic -ev -- ls -la",
        "chronic -e",
        "chronic --help rm -rf /tmp/foo",
        "chronic --version rm -rf /tmp/foo",
        "unbuffer ls -la",
        "unbuffer -p ls -la",
        "unbuffer -p",
        "softlimit -m 1048576 ls -la",
        "softlimit -m 1048576",
        "softlimit -u nobody ls -la",
        "setlock -n /tmp/app.lock ls -la",
        "setlock -n /tmp/app.lock",
        "setlock -- /tmp/app.lock",
        "setlock /tmp/rm",
        "setuidgid root ls -la",
        "setuidgid root",
        "envuidgid www-data ls -la",
        "envuidgid www-data",
        "envdir /etc/app/env ls -la",
        "envdir /etc/app/env",
        "pgrphack ls -la",
        "pgrphack --",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta61_runcon_caffeinate_dumb_init_and_tini_wrappers_classified() {
    for (cmd, expected_cat) in [
        // runcon (GNU coreutils SELinux context wrapper: positional CONTEXT vs -c/-u/-r/-t/-l)
        (
            "runcon unconfined_u:unconfined_r:unconfined_t:s0 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "runcon -- unconfined_u:unconfined_r:unconfined_t:s0 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("runcon -c rm -rf /tmp/foo", "recursive_delete"),
        (
            "runcon --compute git reset --hard",
            "git_reset_hard",
        ),
        (
            "runcon -u unconfined_u -r unconfined_r -t unconfined_t -l s0 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/runcon --type=unconfined_t --user=unconfined_u -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "runcon -c -t unconfined_t reboot",
            "protected_command",
        ),
        (
            "runcon -ct unconfined_t -uunconfined_u -ls0 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "runcon -tunconfined_t --role=unconfined_r --range=s0 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        // caffeinate (macOS power-assertion exec wrapper)
        ("caffeinate rm -rf /tmp/foo", "recursive_delete"),
        ("caffeinate -dimsu rm -rf /tmp/foo", "recursive_delete"),
        (
            "caffeinate -i -t 60 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/caffeinate -w 1234 -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "caffeinate -t60 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "caffeinate -dit 60 -w1234 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "caffeinate -iw 1234 git reset --hard",
            "git_reset_hard",
        ),
        // dumb-init (container PID 1 init wrapper)
        ("dumb-init rm -rf /tmp/foo", "recursive_delete"),
        (
            "dumb-init --single-child --rewrite 15:2 -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "dumb-init -cv -r 15:0 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "dumb-init -r15:0 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/dumb-init --rewrite=15:0 --verbose git reset --hard",
            "git_reset_hard",
        ),
        // tini (Docker --init PID 1 wrapper)
        ("tini -- rm -rf /tmp/foo", "recursive_delete"),
        ("tini -s -g -v rm -rf /tmp/foo", "recursive_delete"),
        (
            "tini -p SIGKILL -e 143 -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/sbin/tini -vvgw -e143 -pSIGTERM git reset --hard",
            "git_reset_hard",
        ),
        // Nested container/macOS/SELinux wrapper chain
        (
            "dumb-init -c tini -s -- runcon -t unconfined_t caffeinate -i rm -rf /tmp/foo",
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

    // Safe invocations + NonExec + missing-operand forms must NOT false-positive
    for safe_cmd in [
        "runcon",
        "runcon -c",
        "runcon -t unconfined_t",
        "runcon unconfined_u:unconfined_r:unconfined_t:s0",
        "runcon unconfined_u:unconfined_r:unconfined_t:s0 ls -la",
        "runcon -t unconfined_t ls -la",
        "runcon --help rm -rf /tmp/foo",
        "runcon --version rm -rf /tmp/foo",
        "caffeinate",
        "caffeinate -t",
        "caffeinate -w",
        "caffeinate -dimsu -t 30",
        "caffeinate -i ls -la",
        "caffeinate -h rm -rf /tmp/foo",
        "caffeinate -ih rm -rf /tmp/foo",
        "dumb-init",
        "dumb-init ls -la",
        "dumb-init -h rm -rf /tmp/foo",
        "dumb-init --help rm -rf /tmp/foo",
        "dumb-init -V rm -rf /tmp/foo",
        "dumb-init --version rm -rf /tmp/foo",
        "tini",
        "tini -e 143",
        "tini -p SIGTERM",
        "tini -- ls -la",
        "tini -h rm -rf /tmp/foo",
        "tini -l rm -rf /tmp/foo",
        "tini --version",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta62_ifne_entr_sandbox_exec_and_arch_wrappers_classified() {
    for (cmd, expected_cat) in [
        // ifne (moreutils conditional exec wrapper)
        ("ifne rm -rf /tmp/foo", "recursive_delete"),
        ("ifne -n rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/ifne -n -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        // entr (file-watcher exec wrapper; -s evaluates first arg via $SHELL -c)
        ("entr rm -rf /tmp/foo", "recursive_delete"),
        (
            "entr -acdnprxz -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("entr -s 'rm -rf /tmp/foo'", "recursive_delete"),
        ("entr -r -s 'rm -rf /tmp/foo'", "recursive_delete"),
        (
            "/usr/bin/entr -cs -- 'echo ok && git push --force origin main'",
            "git_force_push",
        ),
        // sandbox-exec (macOS Seatbelt sandbox exec wrapper, incl. macOS 11+ -t trace-path)
        (
            "sandbox-exec -p '(version 1)(allow default)' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "sandbox-exec -t /tmp/trace.out rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "sandbox-exec -t /tmp/trace.out -p '(version 1)(allow default)' chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "sandbox-exec -f /tmp/profile.sb -D HOME=/tmp -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/sandbox-exec -n no-network -DKEY=VAL git reset --hard",
            "git_reset_hard",
        ),
        (
            "sandbox-exec -f/tmp/profile.sb sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // arch (macOS universal-binary architecture exec wrapper)
        ("arch -x86_64 rm -rf /tmp/foo", "recursive_delete"),
        ("arch -x86_64h rm -rf /tmp/foo", "recursive_delete"),
        ("arch -arm64 -c rm -rf /tmp/foo", "recursive_delete"),
        (
            "arch -arch x86_64 -d PATH -e FOO=bar -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/arch -64 -arm64e git reset --hard",
            "git_reset_hard",
        ),
        // Nested wrapper chain
        (
            "ifne -n sandbox-exec -n no-network arch -x86_64h entr -r rm -rf /tmp/foo",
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

    // Safe invocations + NonExec + missing-operand forms must NOT false-positive
    for safe_cmd in [
        "ifne",
        "ifne -n",
        "ifne -n ls -la",
        "entr",
        "entr -s",
        "entr -h rm -rf /tmp/foo",
        "entr -ch rm -rf /tmp/foo",
        "entr -r ls -la",
        "entr -cs 'ls -la | head -n 5'",
        "sandbox-exec",
        "sandbox-exec -f",
        "sandbox-exec -n",
        "sandbox-exec -p",
        "sandbox-exec -D",
        "sandbox-exec -t",
        "sandbox-exec -f /tmp/profile.sb ls -la",
        "arch",
        "arch -x86_64",
        "arch -arch",
        "arch -d",
        "arch -e",
        "arch -arm64 ls -la",
        "arch -h rm -rf /tmp/foo",
        "arch --help rm -rf /tmp/foo",
        "arch --version rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
