use super::*;
use serde_json::json;

#[test]
fn classifies_chroot_taskset_chrt_unshare_nsenter_and_flock_v2() {
    for (cmd, expected_cat) in [
        // Beta 49 P2 + Round 2: newer util-linux flock --fd/--start/--length/--fcntl
        (
            "flock --start 0 --length 16 /tmp/demo.lock rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "flock --fcntl --st 0 --len 8 /tmp/demo.lock chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        ("flock --fd 10 rm -rf ./tmp/demo", "recursive_delete"),
        (
            "flock --fd=10 chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        (
            "flock --fd 10 -c 'git reset --hard'",
            "git_reset_hard",
        ),
        // chroot wrapper bypasses (GNU getopt_long abbreviations + spaced/=)
        ("chroot /mnt/target rm -rf ./tmp/demo", "recursive_delete"),
        (
            "chroot --userspec=0:0 --skip-chdir /mnt/target chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        (
            "chroot --us 0:0 --gr 0,10 /mnt/target git reset --hard",
            "git_reset_hard",
        ),
        (
            "chroot -- /mnt/target rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        // taskset wrapper bypasses
        ("taskset 0x1 rm -rf ./tmp/demo", "recursive_delete"),
        (
            "taskset -c 0,1 chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        (
            "taskset --cpu-list 0-3 git push --force origin main",
            "git_force_push",
        ),
        ("taskset -- 0x3 rm -rf ./tmp/demo", "recursive_delete"),
        // chrt wrapper bypasses (scheduling policies + DEADLINE/clamp value flags + v2.42 optional priority)
        ("chrt -f 50 rm -rf ./tmp/demo", "recursive_delete"),
        (
            "chrt --batch 0 chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        (
            "chrt -d -T 10000 -P 20000 -D 15000 0 rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "chrt --dead --sched-r 10000 --sched-p 20000 0 git reset --hard",
            "git_reset_hard",
        ),
        (
            "chrt -U 100 -X 512 -f 1 rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "chrt --clamp-min 100 --clamp-max 512 0 chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        ("chrt -o rm -rf ./tmp/demo", "recursive_delete"),
        ("chrt --idle git reset --hard", "git_reset_hard"),
        ("chrt -f 1 -- rm -rf ./tmp/demo", "recursive_delete"),
        ("chrt -- 10 rm -rf ./tmp/demo", "recursive_delete"),
        // unshare wrapper bypasses
        ("unshare -r -m rm -rf ./tmp/demo", "recursive_delete"),
        (
            "unshare --user --map-root-user -R /mnt/target -w /tmp chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        (
            "unshare -f --prop private --setgr deny -- rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "unshare --map-user 1000 --map-group 1000 git push --force origin main",
            "git_force_push",
        ),
        (
            "unshare -Ul /tmp/interp rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "unshare -U --load-interp /tmp/interp --owner 1000:1000 --whitelist-env PATH chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        // nsenter wrapper bypasses (required -S/-G/-N and optional -W/--wdns)
        (
            "nsenter -t 1 -m -u -i -n -p rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "nsenter -t 1 -U -S 0 -G 0 rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        (
            "nsenter -t 1 -U --setuid 0 --setgid 0 chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        ("nsenter -t 1 -N 3 git reset --hard", "git_reset_hard"),
        (
            "nsenter -t 1 --net-s 3 rm -rf ./tmp/demo",
            "recursive_delete",
        ),
        ("nsenter -t 1 -W rm -rf ./tmp/demo", "recursive_delete"),
        (
            "nsenter --tar 1 -a --wdns=/tmp chmod -R 777 ./tmp",
            "recursive_permission_change",
        ),
        (
            "nsenter -t1 --root=/mnt -- git reset --hard",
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

    // Safe invocations + PID-only modes must NOT false-positive
    for safe_cmd in [
        "flock --fd 10",
        "chroot /mnt/target",
        "chroot --userspec=0:0 /mnt/target ls -la",
        "taskset -p 1234",
        "taskset -pc 0,1 1234",
        "taskset --pid 0x1 1234",
        "taskset -c 0 ls -la",
        "chrt -p 1234",
        "chrt -fp 50 1234",
        "chrt --pid 50 1234",
        "chrt -m",
        "chrt -f 50 ls -la",
        "unshare -r -m ls -la",
        "nsenter -t 1 -m ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }

    // Beta 49 P2: explicit GNU getopt_long ambiguous-prefix rejection in match_long_opt
    const TABLE: &[(&str, u8)] = &[
        ("--class", 1),
        ("--classdata", 2),
        ("--command", 3),
        ("--conflict-exit-code", 4),
        ("--pid", 5),
        ("--pgid", 6),
    ];
    assert_eq!(super::classifier::match_long_opt("--class", TABLE), Some(1));
    assert_eq!(
        super::classifier::match_long_opt("--classd", TABLE),
        Some(2)
    );
    assert_eq!(super::classifier::match_long_opt("--c", TABLE), None);
    assert_eq!(super::classifier::match_long_opt("--cl", TABLE), None);
    assert_eq!(super::classifier::match_long_opt("--co", TABLE), None);
    assert_eq!(super::classifier::match_long_opt("--com", TABLE), Some(3));
    assert_eq!(super::classifier::match_long_opt("--con", TABLE), Some(4));
    assert_eq!(super::classifier::match_long_opt("--p", TABLE), None);
    assert_eq!(super::classifier::match_long_opt("--pi", TABLE), Some(5));
    assert_eq!(super::classifier::match_long_opt("--pg", TABLE), Some(6));
}

#[test]
fn beta51_time_prlimit_setpriv_setarch_wrappers_classified() {
    for (cmd, expected_cat) in [
        // GNU /usr/bin/time (+af:o:pqvV) value-taking short & abbreviated long flags
        (
            "/usr/bin/time -o /tmp/t.log rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/time -ao /tmp/t.log rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("/usr/bin/time -f \"%e\" git reset --hard", "git_reset_hard"),
        (
            "/usr/bin/time --output /tmp/t.log rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/time --ou /tmp/t.log --fo \"%e\" rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("/usr/bin/time -v -- rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/time -o/tmp/t.log rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/time --output=/tmp/t.log --format=\"%e\" rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // prlimit (+c::d::e::f::i::l::m::n::q::r::s::t::u::v::x::y::p:o:vVh)
        ("prlimit --nofile=1024 rm -rf /tmp/foo", "recursive_delete"),
        ("prlimit -n1024 rm -rf /tmp/foo", "recursive_delete"),
        ("prlimit -n rm -rf /tmp/foo", "recursive_delete"),
        (
            "prlimit -o RESOURCE --nofile=1024 -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "prlimit --ou RESOURCE --core=0 git push --force",
            "git_force_push",
        ),
        (
            "prlimit --verbose --as=1048576 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // setpriv (+dhV + util-linux 2.39-2.41 long options)
        ("setpriv --no-new-privs rm -rf /tmp/foo", "recursive_delete"),
        (
            "setpriv --reuid 1000 --regid 1000 --clear-groups rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "setpriv --reui 1000 --inh -all -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "setpriv --landlock-access fs --landlock-rule path-beneath:read:/tmp rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("setpriv --ptracer any git reset --hard", "git_reset_hard"),
        (
            "setpriv --pdeathsig keep --reset-env rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "setpriv --seccomp-filter /tmp/filter.bpf rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "setpriv --seccomp /tmp/filter.bpf rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "setpriv --seccomp-filter=/tmp/filter.bpf rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "setpriv --reuid=1000 --regid=1000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // setarch / linux32 / linux64 / uname26 (+hVv3BFILRSTXZ)
        ("setarch x86_64 rm -rf /tmp/foo", "recursive_delete"),
        ("setarch x86_64 -R rm -rf /tmp/foo", "recursive_delete"),
        ("setarch -R x86_64 -v rm -rf /tmp/foo", "recursive_delete"),
        ("setarch -R rm -rf /tmp/foo", "recursive_delete"),
        ("setarch -R -- rm -rf /tmp/foo", "recursive_delete"),
        ("setarch x86_64 -R -- git push --force", "git_force_push"),
        (
            "setarch aarch64 --addr-no-randomize rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("linux32 -R rm -rf /tmp/foo", "recursive_delete"),
        (
            "linux64 --addr-no-randomize git reset --hard",
            "git_reset_hard",
        ),
        ("uname26 -v -- rm -rf /tmp/foo", "recursive_delete"),
        ("linux32 -p 1234 rm -rf /tmp/foo", "recursive_delete"),
        (
            "linux32 --pid 1234 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("linux64 -p1234 git reset --hard", "git_reset_hard"),
        ("uname26 --pid=1234 rm -rf /tmp/foo", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + non-exec inspection modes must NOT false-positive
    for safe_cmd in [
        "/usr/bin/time -o /tmp/t.log -f \"%e\" ls -la",
        "prlimit -p 1234",
        "prlimit -p1234",
        "prlimit --pid 1234 --output RESOURCE,SOFT,HARD",
        "prlimit --nofile=1024 ls -la",
        "setpriv -d",
        "setpriv --dump",
        "setpriv --list-caps",
        "setpriv --reuid 1000 --regid 1000 ls -la",
        "setarch --list",
        "setarch --show",
        "setarch --show=0",
        "setarch -p 1234 --show",
        "setarch --pid 1234 --show rm -rf /tmp/foo",
        "setarch --pid=1234 --show",
        "setarch -h rm -rf /tmp/foo",
        "setarch -V rm -rf /tmp/foo",
        "setarch --list rm -rf /tmp/foo",
        "setarch --show rm -rf /tmp/foo",
        "setarch x86_64 -R ls -la",
        "linux32 -R ls -la",
        "linux32 -p 1234 --show rm -rf /tmp/foo",
        "linux32 --list rm -rf /tmp/foo",
        "linux64 ls -la",
        "linux64 -h rm -rf /tmp/foo",
        "uname26 ls -la",
        "uname26 -V rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta52_strace_systemd_run_and_busybox_wrappers_classified() {
    for (cmd, expected_cat) in [
        // strace wrappers (spaced, attached, '=', abbreviated long opts, optional-arg flags, -p + PROG, --)
        ("strace rm -rf /tmp/foo", "recursive_delete"),
        (
            "strace -f -o /tmp/trace.log -e trace=execve rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "strace -fo/tmp/trace.log -s 128 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "strace --output /tmp/trace.log --trace execve git reset --hard",
            "git_reset_hard",
        ),
        (
            "strace --output=/tmp/trace.log --env FOO=1 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "strace --output /tmp/trace.log --argv fake -O 10 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "strace --quiet --daemonize --decode-fds --strings-in-hex rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("strace -p 1234 rm -rf /tmp/foo", "recursive_delete"),
        (
            "strace -p1234 git push --force origin main",
            "git_force_push",
        ),
        (
            "strace --attach 1234 --user root rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "strace --decode-pids comm -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/strace -E PATH=/usr/bin -- bash -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // strace -o / --output pipe-command execution (`|` and `!` prefixes) + short -u
        ("strace -o '|rm -rf /tmp/foo' true", "recursive_delete"),
        ("strace -o'!rm -rf /tmp/foo' -p 1", "recursive_delete"),
        (
            "strace -fo'|chmod -R 777 /tmp/foo' true",
            "recursive_permission_change",
        ),
        (
            "strace --output '|git reset --hard' -p 1",
            "git_reset_hard",
        ),
        (
            "strace --output='|rm -rf /tmp/foo' -p 1",
            "recursive_delete",
        ),
        ("strace -u root rm -rf /tmp/foo", "recursive_delete"),
        // systemd-run wrappers (short value flags, long required-arg flags, '=', abbreviated long opts, --)
        ("systemd-run rm -rf /tmp/foo", "recursive_delete"),
        (
            "systemd-run --user --scope --unit myjob --property MemoryMax=1G rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-run -u myjob -p MemoryMax=1G -E FOO=1 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "systemd-run -umyjob -H root@host -M box git reset --hard",
            "git_reset_hard",
        ),
        (
            "systemd-run --working-directory /tmp --uid 1000 --gid 1000 --nice 5 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-run --work /tmp --desc 'clean' --slice app.slice -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-run --user --wait --collect --pipe --quiet -- sh -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "systemd-run --on-active 5s --timer-property AccuracySec=1s rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-run --unit=myjob --property=CPUQuota=50% rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-run --root-directory /tmp/rootfs --job-mode replace --background 44 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-run --setenv=FOO=1 --working-directory=/tmp --host=root@box rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // busybox multi-call wrappers
        ("busybox rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/busybox chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("busybox sh -c 'rm -rf /tmp/foo'", "recursive_delete"),
        ("busybox ash -c 'rm -rf /tmp/foo'", "recursive_delete"),
        ("busybox env -S 'rm -rf /tmp/foo'", "recursive_delete"),
        ("busybox find /tmp/foo -delete", "recursive_delete"),
        ("busybox xargs rm -rf /tmp/foo", "recursive_delete"),
        ("busybox nice rm -rf /tmp/foo", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + non-exec inspection modes must NOT false-positive
    for safe_cmd in [
        "strace -p 1234",
        "strace -e trace=execve -o /tmp/t.log",
        "strace -f -o /tmp/t.log ls -la",
        "strace -o '|ls -la' -p 1",
        "strace -o '|rm -rf /tmp/foo' -h",
        "strace -h rm -rf /tmp/foo",
        "strace -V rm -rf /tmp/foo",
        "strace --help rm -rf /tmp/foo",
        "strace --version rm -rf /tmp/foo",
        "systemd-run --user --scope ls -la",
        "systemd-run -h rm -rf /tmp/foo",
        "systemd-run --help rm -rf /tmp/foo",
        "systemd-run --version rm -rf /tmp/foo",
        "busybox ls -la",
        "busybox --list",
        "busybox --list-full",
        "busybox --install -s /tmp/bin",
        "busybox --help rm -rf /tmp/foo",
        // Real BusyBox rejects `--` as an unknown applet rather than executing subsequent args.
        "busybox -- rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta53_systemd_inhibit_aa_exec_and_fakeroot_wrappers_classified() {
    for (cmd, expected_cat) in [
        // systemd-inhibit wrappers (long value flags, '=', abbreviated long opts, --)
        ("systemd-inhibit rm -rf /tmp/foo", "recursive_delete"),
        (
            "systemd-inhibit --what sleep --who agent --why cleanup --mode block rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-inhibit --what=shutdown:sleep --mode=delay chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "systemd-inhibit --no-pager --no-legend --what=idle -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/systemd-inhibit --who=ops --why='maintenance' sh -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "systemd-inhibit --json short rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "systemd-inhibit --no-ask-password --signal SIGTERM --mo block rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // aa-exec wrappers (short value flags, attached short flags, long =/spaced, --)
        ("aa-exec rm -rf /tmp/foo", "recursive_delete"),
        (
            "aa-exec -p unconfined rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "aa-exec -punconfined -n myns chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "aa-exec --profile unconfined --namespace myns -div -- git push --force origin main",
            "git_force_push",
        ),
        (
            "/usr/bin/aa-exec --profile=unconfined --immediate bash -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // fakeroot wrappers (short value flags, attached short flags, long =/spaced, --)
        ("fakeroot rm -rf /tmp/foo", "recursive_delete"),
        (
            "fakeroot -u -i /tmp/f.env -s /tmp/f.env rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "fakeroot -b10 -l/usr/lib/libfakeroot.so chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "fakeroot --unknown-is-real --faked /usr/bin/faked-sysv --fd-base 10 -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/fakeroot --lib=/usr/lib/libfakeroot.so --faked=/usr/bin/faked sh -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // fakeroot -f / --faked executes via `eval $FAKED ...`
        ("fakeroot -f 'rm -rf /tmp/foo' ls", "recursive_delete"),
        ("fakeroot --faked='git reset --hard' ls", "git_reset_hard"),
        (
            "fakeroot -uf'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + non-exec inspection modes must NOT false-positive
    for safe_cmd in [
        "systemd-inhibit --what=sleep ls -la",
        "systemd-inhibit --list",
        "systemd-inhibit --list rm -rf /tmp/foo",
        "systemd-inhibit -h rm -rf /tmp/foo",
        "systemd-inhibit --help rm -rf /tmp/foo",
        "systemd-inhibit --version rm -rf /tmp/foo",
        "aa-exec -p unconfined ls -la",
        "aa-exec -h rm -rf /tmp/foo",
        "aa-exec --help rm -rf /tmp/foo",
        "fakeroot ls -la",
        "fakeroot --faked /usr/bin/faked-sysv ls",
        "fakeroot -u",
        "fakeroot -f 'rm -rf /tmp/foo' -h",
        "fakeroot -f 'rm -rf /tmp/foo' -v",
        "fakeroot -h rm -rf /tmp/foo",
        "fakeroot -v rm -rf /tmp/foo",
        "fakeroot --help rm -rf /tmp/foo",
        "fakeroot --version rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta54_bwrap_wrapper_classified() {
    for (cmd, expected_cat) in [
        // 0-arg, 1-arg, 2-arg, and 3-arg bubblewrap (v0.9–v0.11) options + `--` + absolute path
        ("bwrap --ro-bind / / rm -rf /tmp/foo", "recursive_delete"),
        (
            "bwrap --unshare-all --share-net --die-with-parent --new-session --bind / / rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "bwrap --dev-bind / / --proc /proc --dev /dev --tmpfs /tmp --chdir /tmp chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "bwrap --ro-bind-try /usr /usr --symlink usr/bin /bin --setenv PATH /bin --unsetenv HOME -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "bwrap --uid 0 --gid 0 --hostname box --cap-add ALL --perms 0755 --chmod 0755 /tmp --file 3 /tmp/f rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "bwrap --overlay-src /lower --overlay /upper /work /merged --ro-overlay /ro --tmp-overlay /rw sh -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "/usr/bin/bwrap --bind-fd 3 /mnt --ro-bind-fd 4 /ro --bind-data 5 /f --ro-bind-data 6 /g --argv0 fake -- git push --force origin main",
            "git_force_push",
        ),
        (
            "bwrap --seccomp 7 --add-seccomp-fd 8 --info-fd 9 --json-status-fd 10 --sync-fd 11 --lock-file /tmp/l --size 65536 --tmpfs /tmp rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "bwrap --umask 0022 --ro-bind / / rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "bwrap --args 3 --userns 4 --pidns 5 --block-fd 6 --remount-ro / --cap-drop ALL --dir /var/tmp --mqueue /dev/mqueue chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({"command": cmd}))
            .unwrap_or_else(|| panic!("expected high-risk classification for cmd: {cmd}"));
        assert_eq!(
            hit.category, expected_cat,
            "unexpected category for cmd: {cmd}"
        );
    }

    // Safe invocations + non-exec inspection modes must NOT false-positive
    for safe_cmd in [
        "bwrap --ro-bind / / ls -la",
        "bwrap --unshare-all --bind / / -- echo hello",
        "bwrap --help rm -rf /tmp/foo",
        "bwrap --version rm -rf /tmp/foo",
        "bwrap --ro-bind / / --help rm -rf /tmp/foo",
        "bwrap --ro-bind / /",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn beta55_pkexec_dbus_run_session_and_ssh_agent_wrappers_classified() {
    for (cmd, expected_cat) in [
        // Polkit pkexec
        ("pkexec rm -rf /tmp/foo", "recursive_delete"),
        ("pkexec -u root rm -rf /tmp/foo", "recursive_delete"),
        (
            "pkexec --user root --keep-cwd --disable-internal-agent chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/pkexec --user alice -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "pkexec --keep-cwd sh -c 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // D-Bus dbus-run-session
        ("dbus-run-session rm -rf /tmp/foo", "recursive_delete"),
        (
            "dbus-run-session --dbus-daemon=reboot true",
            "protected_command",
        ),
        (
            "dbus-run-session --dbus-daemon /sbin/reboot ls",
            "protected_command",
        ),
        (
            "dbus-run-session --config-file /etc/dbus-1/session.conf --dbus-daemon /usr/bin/dbus-daemon chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "dbus-run-session --config-file=/etc/dbus-1/session.conf --dbus-daemon=/usr/bin/dbus-daemon -- git push --force origin main",
            "git_force_push",
        ),
        (
            "/usr/bin/dbus-run-session -- sh -c 'git reset --hard'",
            "git_reset_hard",
        ),
        // OpenSSH ssh-agent
        ("ssh-agent rm -rf /tmp/foo", "recursive_delete"),
        (
            "ssh-agent -A /tmp/sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "ssh-agent -sA /tmp/sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "ssh-agent -A/tmp/key.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "ssh-agent -t 60 -a /tmp/agent.sock -E sha256 -O no-restrict-websafe -P /usr/lib/openssh chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "ssh-agent -s -D -t60 -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/ssh-agent -c -d sh -c 'rm -rf /tmp/foo'",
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

    // Safe invocations + non-exec inspection/kill modes must NOT false-positive
    for safe_cmd in [
        "pkexec --user root ls -la",
        "pkexec -u root ls -la",
        "pkexec --help rm -rf /tmp/foo",
        "pkexec --version rm -rf /tmp/foo",
        "pkexec --keep-cwd --help rm -rf /tmp/foo",
        "pkexec --user root",
        "dbus-run-session -- ls -la",
        "dbus-run-session --help rm -rf /tmp/foo",
        "dbus-run-session -h rm -rf /tmp/foo",
        "dbus-run-session -? rm -rf /tmp/foo",
        "dbus-run-session --version rm -rf /tmp/foo",
        "dbus-run-session --dbus-daemon=reboot --help true",
        "dbus-run-session --config-file /etc/dbus-1/session.conf --help rm -rf /tmp/foo",
        "dbus-run-session",
        "ssh-agent -t 60 ls -la",
        "ssh-agent -s",
        "ssh-agent -k rm -rf /tmp/foo",
        "ssh-agent -sk rm -rf /tmp/foo",
        "ssh-agent -u rm -rf /tmp/foo",
        "ssh-agent -V rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
