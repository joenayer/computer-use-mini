use super::classify_scoped_high_risk;
use serde_json::json;

#[test]
fn guardrail_112_screen_gpg_agent_and_dbus_launch_wrappers_classified() {
    for (cmd, expected_cat) in [
        // screen (GNU Screen)
        ("screen -dmS work rm -rf /tmp/foo", "recursive_delete"),
        (
            "screen -D -m -S work -c /dev/null -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/screen -S build -h 5000 git reset --hard",
            "git_reset_hard",
        ),
        (
            "screen -Logfile /tmp/screen.log -L -dm sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("screen -R -S work rm -rf /tmp/foo", "recursive_delete"),
        (
            "screen -S work -X screen -t cleanup rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "screen -S work -X screen -Logfile /tmp/out rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "screen -S work -X exec .! chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "screen -S work -X at '#' exec rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "screen -S work -X at 0 screen sh -c 'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "screen -S work -X eval 'screen rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // gpg-agent (GnuPG 2.4 --daemon command wrapper, incl. unambiguous prefixes)
        ("gpg-agent --daemon rm -rf /tmp/foo", "recursive_delete"),
        ("gpg-agent --daemo rm -rf /tmp/foo", "recursive_delete"),
        (
            "gpg-agent --daemo --homedi /tmp/gnupg rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/gpg-agent --daemon --homedir /tmp/gnupg --no-detach -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "gpg-agent --homedir=/tmp/gnupg --pinentry-timeout 30 --daemon git reset --hard",
            "git_reset_hard",
        ),
        (
            "gpg-agent -s -v --daemon --log-file /tmp/gpg.log sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // dbus-launch (D-Bus session launcher)
        (
            "dbus-launch --exit-with-session rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/dbus-launch --config-file /etc/dbus.conf --sh-syntax -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "dbus-launch --config-file=/etc/dbus.conf --autolaunch abc123 git reset --hard",
            "git_reset_hard",
        ),
        (
            "dbus-launch --auto-syntax --close-stderr sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested wrapper chain
        (
            "dbus-launch --exit-with-session gpg-agent --daemon screen -dmS work rm -rf /tmp/foo",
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

    for safe_cmd in [
        "screen",
        "screen -ls",
        "screen -list",
        "screen -wipe",
        "screen -v rm -rf /tmp/foo",
        "screen --version rm -rf /tmp/foo",
        "screen --help rm -rf /tmp/foo",
        "screen -r work",
        "screen -x work",
        "screen -d work",
        "screen -D work",
        "screen -Q windows",
        "screen -Q title rm -rf /tmp/foo",
        "screen -dmS work ls -la",
        "screen -S work -X quit",
        "screen -S work -X screen ls -la",
        "screen -S work -X exec .! cat",
        "screen -S work -X at '#' title ok",
        "gpg-agent",
        "gpg-agent rm -rf /tmp/foo",
        "gpg-agent --server rm -rf /tmp/foo",
        "gpg-agent --supervised rm -rf /tmp/foo",
        "gpg-agent --daemon",
        "gpg-agent --daemon ls -la",
        "gpg-agent --daemon --version rm -rf /tmp/foo",
        "gpg-agent --daemo --versio rm -rf /tmp/foo",
        "gpg-agent --daemon --help rm -rf /tmp/foo",
        "gpg-agent --daemon --dump-options rm -rf /tmp/foo",
        "dbus-launch",
        "dbus-launch --sh-syntax",
        "dbus-launch --exit-with-session ls -la",
        "dbus-launch --version rm -rf /tmp/foo",
        "dbus-launch --help rm -rf /tmp/foo",
        "dbus-launch -h rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_113_systemd_cat_dtach_and_rlwrap_wrappers_classified() {
    for (cmd, expected_cat) in [
        // systemd-cat (systemd journal exec wrapper)
        ("systemd-cat rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/systemd-cat -t app -p info -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "systemd-cat --identifier=deploy --stderr-priority err --level-prefix=false git reset --hard",
            "git_reset_hard",
        ),
        (
            "systemd-cat -tjob sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "systemd-cat --namespace myns rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // dtach (session wrapper: -A, -c, -n, -N execute command)
        ("dtach -n /tmp/s.sock rm -rf /tmp/foo", "recursive_delete"),
        (
            "dtach -c /tmp/s.sock -e ^D -z chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/dtach -A /tmp/s.sock -r winch -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "dtach -N/tmp/s.sock -E sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // rlwrap (GNU Readline wrapper)
        ("rlwrap rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/rlwrap -a -c -H /dev/null -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "rlwrap --histsize 1000 --prompt-colour=blue --command-name sql git reset --hard",
            "git_reset_hard",
        ),
        (
            "rlwrap -b '()' -w 100 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("rlwrap -e '' rm -rf /tmp/foo", "recursive_delete"),
        (
            "rlwrap -M .sql -z 'chmod -R 777 /tmp/foo' cat",
            "recursive_permission_change",
        ),
        ("rlwrap -O '^>' git reset --hard", "git_reset_hard"),
        (
            "rlwrap --extra-char-after-completion ' ' --multi-line-ext .sql --only-cook '^>' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("rlwrap --multi-line rm -rf /tmp/foo", "recursive_delete"),
        ("rlwrap -pwhite rm -rf /tmp/foo", "recursive_delete"),
        (
            "rlwrap -aauth: chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("rlwrap -averify: git reset --hard", "git_reset_hard"),
        ("rlwrap -m__ -A! rm -rf /tmp/foo", "recursive_delete"),
        (
            "rlwrap -z 'rm -rf /tmp/foo' cat",
            "recursive_delete",
        ),
        (
            "rlwrap --filter='chmod -R 777 /tmp/foo' cat",
            "recursive_permission_change",
        ),
        // Nested wrapper chain
        (
            "systemd-cat -t sess dtach -n /tmp/s.sock rlwrap rm -rf /tmp/foo",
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

    for safe_cmd in [
        "systemd-cat",
        "systemd-cat -t app ls -la",
        "systemd-cat --namespace myns ls -la",
        "systemd-cat -h rm -rf /tmp/foo",
        "systemd-cat --help rm -rf /tmp/foo",
        "systemd-cat --version rm -rf /tmp/foo",
        "dtach",
        "dtach -a /tmp/s.sock",
        "dtach -a /tmp/s.sock rm -rf /tmp/foo",
        "dtach -p /tmp/s.sock rm -rf /tmp/foo",
        "dtach -n /tmp/s.sock",
        "dtach -n /tmp/s.sock ls -la",
        "dtach --help rm -rf /tmp/foo",
        "dtach --version rm -rf /tmp/foo",
        "rlwrap",
        "rlwrap -H /dev/null ls -la",
        "rlwrap -pazure ls -la",
        "rlwrap -z listing cat",
        "rlwrap -z 'rm -rf /tmp/foo' --help",
        "rlwrap -h rm -rf /tmp/foo",
        "rlwrap --help rm -rf /tmp/foo",
        "rlwrap -v rm -rf /tmp/foo",
        "rlwrap --version rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_114_cpulimit_trickle_and_authbind_wrappers_classified() {
    for (cmd, expected_cat) in [
        // cpulimit (CPU throttling exec wrapper)
        ("cpulimit -l 50 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/cpulimit -l 25 -m -b -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "cpulimit --limit=50 --cpu 2 --signal SIGTERM git reset --hard",
            "git_reset_hard",
        ),
        (
            "cpulimit -l50 -c2 -k sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // trickle (userspace bandwidth shaper exec wrapper)
        ("trickle -d 100 -u 50 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/trickle -s -d200 -u50 -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "trickle -v -w 512 -t 5 -l 10 -n /tmp/.trickled.sock git reset --hard",
            "git_reset_hard",
        ),
        (
            "trickle -s sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // authbind (privileged-port bind exec wrapper)
        ("authbind rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/authbind --deep chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("authbind --depth 2 -- git reset --hard", "git_reset_hard"),
        (
            "authbind --depth=3 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested wrapper chain
        (
            "cpulimit -l 50 trickle -s -d 100 authbind --deep rm -rf /tmp/foo",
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

    for safe_cmd in [
        "cpulimit",
        "cpulimit -l 50 ls -la",
        "cpulimit -l 50 -p 1234",
        "cpulimit -l 50 -p 1234 rm -rf /tmp/foo",
        "cpulimit -l 50 -e firefox rm -rf /tmp/foo",
        "cpulimit -l 50 -P /usr/bin/firefox rm -rf /tmp/foo",
        "cpulimit -l 50 --pid=1234 rm -rf /tmp/foo",
        "cpulimit -l 50 --exe=firefox rm -rf /tmp/foo",
        "cpulimit -l 50 --path=/usr/bin/firefox rm -rf /tmp/foo",
        "cpulimit -h rm -rf /tmp/foo",
        "cpulimit --help rm -rf /tmp/foo",
        "trickle",
        "trickle -s -d 100 ls -la",
        "trickle -h rm -rf /tmp/foo",
        "trickle -V rm -rf /tmp/foo",
        "authbind",
        "authbind --deep ls -la",
        "authbind --depth",
        "authbind --depth 2 ls -la",
        "authbind --help rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_115_run0_choom_and_uclampset_wrappers_classified() {
    for (cmd, expected_cat) in [
        // run0 (systemd v256+ privilege elevation wrapper)
        ("run0 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/run0 -u root -g root -D /tmp -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "run0 --user=root --slice=ops.slice --property=MemoryMax=1G --setenv=FOO=bar git reset --hard",
            "git_reset_hard",
        ),
        (
            "run0 --unit deploy --description 'cleanup' --nice 10 --background 44 --machine box1 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "run0 --empower --no-ask-password --pty-late --same-root-dir rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "run0 --via-shell 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "run0 -i 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "run0 --via-shell sh -c 'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        ("run0 -k rm -rf /tmp/foo", "recursive_delete"),
        ("run0 -n rm -rf /tmp/foo", "recursive_delete"),
        ("run0 --nice -10 rm -rf /tmp/foo", "recursive_delete"),
        ("run0 -iu root 'rm -rf /tmp/foo'", "recursive_delete"),
        // choom (util-linux OOM-killer score wrapper)
        ("choom -n 500 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/choom -n -500 -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "choom --adjust=100 git reset --hard",
            "git_reset_hard",
        ),
        (
            "choom --adjust -200 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // uclampset (util-linux utilization clamping wrapper)
        ("uclampset -m 100 -M 512 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/uclampset -m -1 -M -1 -R -v -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "uclampset -m100 -M512 --reset-on-fork git reset --hard",
            "git_reset_hard",
        ),
        (
            "uclampset -m 256 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested wrapper chain
        (
            "run0 -u root choom -n 100 uclampset -m 256 rm -rf /tmp/foo",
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

    for safe_cmd in [
        "run0",
        "run0 -u root ls -la",
        "run0 -i 'ls -la'",
        "run0 -k",
        "run0 -K",
        "run0 -v",
        "run0 -h rm -rf /tmp/foo",
        "run0 --help rm -rf /tmp/foo",
        "run0 -V rm -rf /tmp/foo",
        "run0 --version rm -rf /tmp/foo",
        "choom",
        "choom -n 100 ls -la",
        "choom -p 1234",
        "choom -p 1234 rm -rf /tmp/foo",
        "choom --pid=1234 rm -rf /tmp/foo",
        "choom -n 100 --pid 1234 rm -rf /tmp/foo",
        "choom -h rm -rf /tmp/foo",
        "choom --help rm -rf /tmp/foo",
        "choom -V rm -rf /tmp/foo",
        "choom --version rm -rf /tmp/foo",
        "uclampset",
        "uclampset -m 100 ls -la",
        "uclampset -p 1234 rm -rf /tmp/foo",
        "uclampset --pid=1234 rm -rf /tmp/foo",
        "uclampset -s rm -rf /tmp/foo",
        "uclampset --system rm -rf /tmp/foo",
        "uclampset -h rm -rf /tmp/foo",
        "uclampset --help rm -rf /tmp/foo",
        "uclampset -V rm -rf /tmp/foo",
        "uclampset --version rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_116_schedtool_daemonize_and_abduco_wrappers_classified() {
    for (cmd, expected_cat) in [
        // schedtool(8) CPU scheduler/affinity wrapper (`-e command [arg ...]`)
        ("schedtool -e rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/schedtool -B -a 0,1 -n -5 -e chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("schedtool -3e git reset --hard", "git_reset_hard"),
        ("schedtool -M 2 -p 50 -erm -rf /tmp/foo", "recursive_delete"),
        (
            "schedtool -n -10 -e sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // daemonize(1) POSIX daemonizer (`daemonize [opts] path [arg ...]`)
        ("daemonize /bin/rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/sbin/daemonize -a -c /tmp -e /tmp/err -o /tmp/out -p /tmp/p.pid -l /tmp/p.lock -u root -E FOO=bar -v -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "daemonize -c/tmp -EFOO=bar git reset --hard",
            "git_reset_hard",
        ),
        (
            "daemonize -avc /tmp sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // abduco(1) terminal session manager (`-c|-n|-A name command [args ...]`)
        ("abduco -c sess rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/abduco -n sess chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("abduco -A sess git reset --hard", "git_reset_hard"),
        (
            "abduco -r -f -l -e ^] -c sess -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("abduco -fc sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -csess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -c -f sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -c -r sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -c -e '^]' sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -ce '^]' sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -ce'^]' sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -cfe'^]' sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -a -c sess rm -rf /tmp/foo", "recursive_delete"),
        ("abduco -c -- -sess rm -rf /tmp/foo", "recursive_delete"),
        // Nested wrapper chain
        (
            "daemonize -c /tmp schedtool -B -e abduco -n sess rm -rf /tmp/foo",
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

    for safe_cmd in [
        "schedtool",
        "schedtool 1234",
        "schedtool -3 1234",
        "schedtool -a 0x1 1234",
        "schedtool -B -n -5 -- rm -rf /tmp/foo",
        "schedtool -e ls -la",
        "schedtool -h -e rm -rf /tmp/foo",
        "schedtool -e",
        "daemonize",
        "daemonize -c /tmp ls -la",
        "daemonize -h rm -rf /tmp/foo",
        "daemonize -? rm -rf /tmp/foo",
        "daemonize -c",
        "abduco",
        "abduco -v rm -rf /tmp/foo",
        "abduco -v -c sess rm -rf /tmp/foo",
        "abduco -cv sess rm -rf /tmp/foo",
        "abduco -c -a sess rm -rf /tmp/foo",
        "abduco -a sess",
        "abduco -a sess rm -rf /tmp/foo",
        "abduco -c sess ls -la",
        "abduco -c sess",
        "abduco -c",
        "abduco sess rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_117_direnv_lockf_and_s6_applyuidgid_wrappers_classified() {
    for (cmd, expected_cat) in [
        // direnv(1): `direnv exec DIR COMMAND [...ARGS]`
        ("direnv exec /tmp/proj rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/direnv exec . chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("direnv exec /app -- git reset --hard", "git_reset_hard"),
        (
            "direnv exec ~/proj sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // lockf(1): `lockf [-knpsTw] [-t seconds] file command [arguments ...]`
        ("lockf /tmp/a.lock rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/lockf -k -n -p -s -T -w -t 5 /tmp/a.lock chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "lockf -ksnt5 /tmp/a.lock git reset --hard",
            "git_reset_hard",
        ),
        (
            "lockf -t 0 -- -weird.lock sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "lockf -t 10 /tmp/a.lock -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "lockf -- -weird.lock -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // s6-applyuidgid(8): `s6-applyuidgid [-z] [-u uid] [-g gid] [-G gidlist] [-U] prog...`
        (
            "s6-applyuidgid -u 1000 -g 1000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-applyuidgid -z -U -G 10,20 -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("s6-applyuidgid -Uzu 0 git reset --hard", "git_reset_hard"),
        (
            "s6-applyuidgid -u1000 -g1000 -G10,20 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested wrapper chain
        (
            "s6-applyuidgid -u 1000 lockf -s -t 5 /tmp/a.lock direnv exec /app rm -rf /tmp/foo",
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

    for safe_cmd in [
        "direnv",
        "direnv status",
        "direnv allow /tmp/proj",
        "direnv deny /tmp/proj",
        "direnv export bash",
        "direnv dump",
        "direnv version",
        "direnv help rm -rf /tmp/foo",
        "direnv exec",
        "direnv exec /tmp/proj",
        "direnv exec /tmp/proj ls -la",
        "direnv exec -h rm -rf /tmp/foo",
        "direnv exec --help rm -rf /tmp/foo",
        "lockf",
        "lockf /tmp/a.lock",
        "lockf -s -t 5 9",
        "lockf -s -t 5 /tmp/a.lock",
        "lockf -t 5 /tmp/a.lock ls -la",
        "lockf -t",
        "s6-applyuidgid",
        "s6-applyuidgid -u 1000",
        "s6-applyuidgid -u 1000 ls -la",
        "s6-applyuidgid -z -U",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_118_s6_softlimit_setlock_and_setuidgid_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-softlimit(8): `s6-softlimit [-H|-h] [-a|-c|-d|-f|-l|-m|-o|-P|-p|-r|-s|-t val] prog...`
        ("s6-softlimit -m 1048576 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-softlimit -H -a 2097152 -c 0 -d 1024 -f 1024 -l 1024 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-softlimit -h -o 64 -P 10 -p 32 -r 1024 -s 65536 -t 30 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-softlimit -Hm= -t30 -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("s6-softlimit -h rm -rf /tmp/foo", "recursive_delete"),
        // s6-setlock(8): `s6-setlock [-n|-N] [-t timeout] [-d fd] [-r|-w] file prog...`
        ("s6-setlock /tmp/a.lock rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-setlock -n -t 500 -d 3 -w /tmp/a.lock chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-setlock -Nrt500 -d4 /tmp/a.lock git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-setlock -n -- -weird.lock sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-setuidgid(8): `s6-setuidgid account prog...`
        ("s6-setuidgid root rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-setuidgid 1000:1000 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("s6-setuidgid '' git reset --hard", "git_reset_hard"),
        (
            "s6-setuidgid nobody sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6 wrapper chain
        (
            "s6-setuidgid nobody s6-softlimit -m 1048576 s6-setlock -n -t 500 /tmp/a.lock rm -rf /tmp/foo",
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

    for safe_cmd in [
        "s6-softlimit",
        "s6-softlimit -m",
        "s6-softlimit -m 1048576",
        "s6-softlimit -H -m 1048576 ls -la",
        "s6-softlimit -h -t 10 ls -la",
        "s6-setlock",
        "s6-setlock /tmp/a.lock",
        "s6-setlock -n -t 500 /tmp/a.lock",
        "s6-setlock -n -t 500 /tmp/a.lock ls -la",
        "s6-setlock -t",
        "s6-setlock -t 500",
        "s6-setlock -d",
        "s6-setuidgid",
        "s6-setuidgid root",
        "s6-setuidgid ''",
        "s6-setuidgid root ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
