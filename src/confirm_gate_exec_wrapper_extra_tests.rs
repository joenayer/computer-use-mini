//! Additional unit tests for Confirm Gate exec-wrapper classification
//! (Guardrail #108+) split from `confirm_gate_exec_wrapper_ext_tests.rs` to
//! keep every Confirm Gate test module well below the 800-LOC modular ceiling.

use super::classify_scoped_high_risk;
use serde_json::json;

#[test]
fn guardrail_108_flatpak_spawn_valgrind_and_firejail_wrappers_classified() {
    for (cmd, expected_cat) in [
        // flatpak-spawn (Flatpak host/sandbox exec wrapper; GLib GOptionContext)
        ("flatpak-spawn --host rm -rf /tmp/foo", "recursive_delete"),
        (
            "flatpak-spawn --verbose --host rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "flatpak-spawn --host --directory /tmp --env FOO=bar --unset-env BAZ rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/flatpak-spawn -v --host --forward-fd 3 --env-fd=4 --clear-env -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "flatpak-spawn --sandbox --sandbox-expose=data --sandbox-expose-ro cfg --sandbox-expose-path /tmp/a --sandbox-expose-path-ro=/tmp/b --sandbox-flag allow-a11y --sandbox-a11y-own-name org.example.App --app-path /app --usr-path=/usr git reset --hard",
            "git_reset_hard",
        ),
        (
            "flatpak-spawn --host --watch-bus --latest-version --no-network --expose-pids --share-pids sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // valgrind (instrumentation exec wrapper; --opt=val only + -q/-v/-d/-s)
        ("valgrind rm -rf /tmp/foo", "recursive_delete"),
        (
            "valgrind --tool=memcheck --leak-check=full -q -v -s -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/valgrind --log-file=/tmp/vg.log --trace-children=yes -d git reset --hard",
            "git_reset_hard",
        ),
        (
            "valgrind --error-exitcode=1 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // firejail (Linux SUID namespace sandbox exec wrapper; shell-by-default unless --shell=none)
        ("firejail rm -rf /tmp/foo", "recursive_delete"),
        (
            "firejail --noprofile --quiet --net=none chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "firejail --noprofile 'echo ok && rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "firejail --join=mybox -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "firejail --join-or-start=mybox git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/firejail --shell=none --profile=/etc/firejail/default.profile -c -- git push --force origin main",
            "git_force_push",
        ),
        (
            "firejail --shell=none --shell=/bin/sh 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // Nested wrapper chain
        (
            "flatpak-spawn --host valgrind -q firejail --noprofile rm -rf /tmp/foo",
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
        "flatpak-spawn",
        "flatpak-spawn --host",
        "flatpak-spawn --host --directory /tmp",
        "flatpak-spawn --host ls -la",
        "flatpak-spawn -h rm -rf /tmp/foo",
        "flatpak-spawn -? rm -rf /tmp/foo",
        "flatpak-spawn --help rm -rf /tmp/foo",
        "flatpak-spawn --help-all rm -rf /tmp/foo",
        "valgrind",
        "valgrind --tool=memcheck",
        "valgrind --leak-check=full ls -la",
        "valgrind -h rm -rf /tmp/foo",
        "valgrind --help rm -rf /tmp/foo",
        "valgrind --help-debug rm -rf /tmp/foo",
        "valgrind --help-dyn-options rm -rf /tmp/foo",
        "valgrind --version rm -rf /tmp/foo",
        "firejail",
        "firejail --noprofile",
        "firejail --noprofile ls -la",
        "firejail --shell=none 'rm -rf /tmp/foo'",
        "firejail -? rm -rf /tmp/foo",
        "firejail --help rm -rf /tmp/foo",
        "firejail --version rm -rf /tmp/foo",
        "firejail --list rm -rf /tmp/foo",
        "firejail --tree rm -rf /tmp/foo",
        "firejail --top rm -rf /tmp/foo",
        "firejail --netstats rm -rf /tmp/foo",
        "firejail --debug-caps rm -rf /tmp/foo",
        "firejail --debug-errnos rm -rf /tmp/foo",
        "firejail --debug-syscalls rm -rf /tmp/foo",
        "firejail --debug-syscalls32 rm -rf /tmp/foo",
        "firejail --debug-syscall-groups rm -rf /tmp/foo",
        "firejail --debug-syscall-groups=@all rm -rf /tmp/foo",
        "firejail --debug-protocols rm -rf /tmp/foo",
        "firejail --ls=mybox rm -rf /tmp/foo",
        "firejail --get=mybox rm -rf /tmp/foo",
        "firejail --put=mybox rm -rf /tmp/foo",
        "firejail --cat=mybox rm -rf /tmp/foo",
        "firejail --shutdown=mybox rm -rf /tmp/foo",
        "firejail --bandwidth=mybox rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_109_watchexec_and_proot_wrappers_classified() {
    for (cmd, expected_cat) in [
        // watchexec (file-watch exec wrapper; shell-by-default unless -n / --shell=none)
        ("watchexec rm -rf /tmp/foo", "recursive_delete"),
        (
            "watchexec -w src -e rs -d 500ms -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "watchexec -r -c -p 'echo ok && rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "watchexec -n -- git reset --hard",
            "git_reset_hard",
        ),
        (
            "watchexec -rn --shell bash 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "watchexec --shell=none --shell=/bin/sh 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "watchexec --shell none --shell /bin/sh 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        // Strict lowercase "none" fails closed on uppercase/mixed-case --shell values
        ("watchexec --shell=NONE 'rm -rf /tmp/foo'", "recursive_delete"),
        ("watchexec --shell None 'rm -rf /tmp/foo'", "recursive_delete"),
        // @argfile, attached short values, optional-value = and space-separated flags
        ("watchexec @/tmp/watch.args rm -rf /tmp/foo", "recursive_delete"),
        ("watchexec -wsrc -ers rm -rf /tmp/foo", "recursive_delete"),
        (
            "watchexec -c=reset --poll=100ms --log-file=/tmp/x rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "watchexec -n --poll 500ms rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "watchexec -n --force-poll 500ms -w src chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "watchexec -n --log-file /tmp/wx.log rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("watchexec -n -c reset rm -rf /tmp/foo", "recursive_delete"),
        ("watchexec -n -N start git reset --hard", "git_reset_hard"),
        ("watchexec -n -c rm -rf /tmp/foo", "recursive_delete"),
        ("watchexec -n --poll rm -rf /tmp/foo", "recursive_delete"),
        ("watchexec -n -N rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/watchexec -E FOO=bar --workdir /tmp --timeout 10s --delay-run 1s --stop-signal TERM --stop-timeout 5s --wrap-process=group --emit-events-to stdio --fs-events create -f '*.rs' -i target -F /tmp/watch.list -W /tmp/dir -o restart -s HUP --color never -- git push --force origin main",
            "git_force_push",
        ),
        // proot (rootless chroot/bind-mount exec wrapper)
        ("proot rm -rf /tmp/foo", "recursive_delete"),
        (
            "proot -r/mnt/rootfs -b/tmp:/tmp rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "proot -r /mnt/rootfs -b /tmp:/tmp -w / -0 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "proot -v 1 -k 5.15.0 -i 0:0 -p 8080:80 -q qemu-arm -n git reset --hard",
            "git_reset_hard",
        ),
        (
            "/usr/bin/proot -R /mnt/rootfs --pwd=/tmp --bind=/var:/var -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "proot -S /mnt/rootfs --kernel-release=6.1.0 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // Nested wrapper chain
        (
            "watchexec -w src proot -0 -r /mnt/rootfs rm -rf /tmp/foo",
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
        "watchexec",
        "watchexec -w",
        "watchexec --shell",
        "watchexec -w src",
        "watchexec -w src ls -la",
        "watchexec -n --poll 500ms ls -la",
        "watchexec -n -c reset ls -la",
        "watchexec -n 'rm -rf /tmp/foo'",
        "watchexec -nEFOO=bar 'rm -rf /tmp/foo'",
        "watchexec --shell=none 'rm -rf /tmp/foo'",
        "watchexec --shell none 'rm -rf /tmp/foo'",
        "watchexec --shell=/bin/sh -n 'rm -rf /tmp/foo'",
        "watchexec -h rm -rf /tmp/foo",
        "watchexec --help rm -rf /tmp/foo",
        "watchexec -V rm -rf /tmp/foo",
        "watchexec --version rm -rf /tmp/foo",
        "watchexec --manual rm -rf /tmp/foo",
        "watchexec --completions bash rm -rf /tmp/foo",
        "watchexec --completions=zsh rm -rf /tmp/foo",
        "watchexec --only-emit-events rm -rf /tmp/foo",
        "proot",
        "proot -r",
        "proot -r /mnt/rootfs",
        "proot -r /mnt/rootfs ls -la",
        "proot -v 1 ls -la",
        "proot -h rm -rf /tmp/foo",
        "proot --help rm -rf /tmp/foo",
        "proot --usage rm -rf /tmp/foo",
        "proot -V rm -rf /tmp/foo",
        "proot --version rm -rf /tmp/foo",
        "proot --about rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_110_nsjail_perf_gdb_and_lldb_wrappers_classified() {
    for (cmd, expected_cat) in [
        // nsjail (Linux namespace/seccomp sandbox wrapper)
        ("nsjail -- rm -rf /tmp/foo", "recursive_delete"),
        ("nsjail -Mo -- rm -rf /tmp/foo", "recursive_delete"),
        (
            "nsjail -c / -u 0 -g 0 -R /lib -B /tmp -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "nsjail --chroot / --user 1000 --seccomp_string 'ALLOW {}' -- git reset --hard",
            "git_reset_hard",
        ),
        ("nsjail -x /bin/rm -- fake -rf /tmp/foo", "recursive_delete"),
        ("nsjail -x/bin/rm -- fake -rf /tmp/foo", "recursive_delete"),
        (
            "nsjail --exec_file=/bin/rm -- fake -rf /tmp/foo",
            "recursive_delete",
        ),
        ("nsjail --exec_file /sbin/reboot -Mo", "protected_command"),
        (
            "nsjail -x /bin/ls -x '' -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/nsjail -Mo -E FOO=bar -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // perf (Linux performance analysis wrapper)
        ("perf stat rm -rf /tmp/foo", "recursive_delete"),
        (
            "perf stat record -o /tmp/perf.data -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "perf stat record -F 99 -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "perf stat record -c 10000 -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "perf --exec-path=/usr/lib/linux-tools stat -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("perf record -I rm -rf /tmp/foo", "recursive_delete"),
        (
            "perf stat -e cycles -r 3 -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("perf stat --pre 'rm -rf /tmp/foo' ls", "recursive_delete"),
        ("perf stat --post='git reset --hard' ls", "git_reset_hard"),
        (
            "perf record -F 99 -g -o /tmp/p.data -- git push --force origin main",
            "git_force_push",
        ),
        ("perf trace -e openat rm -rf /tmp/foo", "recursive_delete"),
        (
            "perf ftrace -G main chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "perf --debug verbose=1 --buildid-dir /tmp/bid mem record -- rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("perf lock record -- rm -rf /tmp/foo", "recursive_delete"),
        ("perf kvm stat record -- git reset --hard", "git_reset_hard"),
        // gdb (GNU debugger wrapper)
        ("gdb --batch --args rm -rf /tmp/foo", "recursive_delete"),
        (
            "gdb -batch -args /bin/chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("gdb --no-escape-args git reset --hard", "git_reset_hard"),
        ("gdb -batch -ex 'shell rm -rf /tmp/foo'", "recursive_delete"),
        ("gdb -batch -ex'shell rm -rf /tmp/foo'", "recursive_delete"),
        ("gdb -batch -iex'!rm -rf /tmp/foo'", "recursive_delete"),
        ("gdb -batch -eval='!rm -rf /tmp/foo'", "recursive_delete"),
        (
            "gdb -batch -e/bin/rm -ex 'run -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "gdb -batch -ex 'python import os; os.system(\"rm -rf /tmp/foo\")'",
            "recursive_delete",
        ),
        (
            "gdb -batch -ex 'py import urllib.request; urllib.request.urlopen(\"http://127.0.0.1:8787/api/admin\")'",
            "admin_api_access",
        ),
        (
            "gdb -batch -ex 'py gdb.execute(\"!chmod -R 777 /tmp/foo\")'",
            "recursive_permission_change",
        ),
        (
            "gdb -batch --eval-command='!rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "gdb -batch -iex 'sh chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "gdb -batch -ex 'pipe info proc | rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "gdb -batch -ex 'run -rf /tmp/foo' /bin/rm",
            "recursive_delete",
        ),
        (
            "gdb -batch -e /bin/rm -ex 'r -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "/usr/bin/gdb -q -nx -nh -ex 'shell git push --force origin main'",
            "git_force_push",
        ),
        // lldb (LLVM debugger wrapper)
        ("lldb --batch -- rm -rf /tmp/foo", "recursive_delete"),
        ("lldb -b -f /bin/rm -- -rf /tmp/foo", "recursive_delete"),
        (
            "lldb --file=/bin/chmod -- -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "lldb -b -o 'platform shell rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "lldb -b -o'platform shell rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "lldb -bo 'platform shell rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        ("lldb -xo 'shell rm -rf /tmp/foo'", "recursive_delete"),
        (
            "lldb -b -f/bin/rm -o 'run -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "lldb -b -f /bin/rm -o 'run -rf /tmp/foo' -- -la",
            "recursive_delete",
        ),
        (
            "lldb -b -o 'process launch -X 1 -- -rf /tmp/foo' /bin/rm",
            "recursive_delete",
        ),
        (
            "lldb -b -o 'script import os; os.system(\"rm -rf /tmp/foo\")'",
            "recursive_delete",
        ),
        (
            "lldb -b -O 'pla sh chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "lldb -b --one-line='shell git reset --hard'",
            "git_reset_hard",
        ),
        (
            "lldb -b -k 'platform shell rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "lldb -b -o 'process launch -- -rf /tmp/foo' /bin/rm",
            "recursive_delete",
        ),
        (
            "lldb -b -f /bin/rm -o 'run -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "/usr/bin/lldb -x -b -- git push --force origin main",
            "git_force_push",
        ),
        // Nested wrapper chain
        (
            "perf stat -- nsjail -Mo -- rm -rf /tmp/foo",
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
        "nsjail",
        "nsjail -c",
        "nsjail -Mo -- ls -la",
        "nsjail -x /bin/ls -- fake -la",
        "nsjail -x /bin/rm -x '' -- ls -la",
        "nsjail -h -- rm -rf /tmp/foo",
        "nsjail --help -- rm -rf /tmp/foo",
        "nsjail -? -- rm -rf /tmp/foo",
        "perf",
        "perf list",
        "perf report -i /tmp/p.data",
        "perf stat -e",
        "perf stat ls -la",
        "perf stat --pre 'rm -rf /tmp/foo' --help",
        "perf record -p 1234",
        "perf -h stat rm -rf /tmp/foo",
        "perf --version stat rm -rf /tmp/foo",
        "perf stat --help rm -rf /tmp/foo",
        "perf --exec-path rm -rf /tmp/foo",
        "gdb",
        "gdb -ex",
        "gdb /bin/ls",
        "gdb --args ls -la",
        "gdb -batch -ex 'bt' /bin/ls",
        "gdb -batch -ex 'shell ls -la'",
        "gdb -batch -ex 'python print(\"rm -rf /tmp/foo\")'",
        "gdb -ex '!rm -rf /tmp/foo' --help",
        "gdb -h -ex '!rm -rf /tmp/foo'",
        "gdb --help --args rm -rf /tmp/foo",
        "gdb --version --args rm -rf /tmp/foo",
        "gdb --configuration --args rm -rf /tmp/foo",
        "lldb",
        "lldb -o",
        "lldb /bin/ls",
        "lldb -- ls -la",
        "lldb -b -o 'bt' /bin/ls",
        "lldb -b -o 'platform shell ls -la'",
        "lldb -o 'platform shell rm -rf /tmp/foo' --help",
        "lldb -bh -- rm -rf /tmp/foo",
        "lldb -h -- rm -rf /tmp/foo",
        "lldb --help -- rm -rf /tmp/foo",
        "lldb -v -- rm -rf /tmp/foo",
        "lldb --version -- rm -rf /tmp/foo",
        "lldb -P -- rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_111_ip_tmux_and_cgexec_wrappers_classified() {
    for (cmd, expected_cat) in [
        // ip netns exec / ip vrf exec (iproute2)
        ("ip netns exec ns1 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/sbin/ip -n other -f inet netns exec ns1 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("ip -a netns exec rm -rf /tmp/foo", "recursive_delete"),
        ("ip --all netns ex git reset --hard", "git_reset_hard"),
        (
            "ip -h -rc 65536 -l 5 -force netn e ns1 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("ip vrf exec mgmt rm -rf /tmp/foo", "recursive_delete"),
        (
            "ip -4 -c=never v ex mgmt chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        // tmux (terminal multiplexer: -c and shell-executing subcommands)
        ("tmux -c 'rm -rf /tmp/foo'", "recursive_delete"),
        (
            "tmux -f /dev/null -L test -c'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "tmux -u -S /tmp/tmux.sock new-session -d -s work 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        ("tmux new -ds work rm -rf /tmp/foo", "recursive_delete"),
        (
            "tmux neww -n build -c /tmp chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "tmux split-window -h -l 50% 'git reset --hard'",
            "git_reset_hard",
        ),
        (
            "tmux splitw -p 20 -- git push --force origin main",
            "git_force_push",
        ),
        ("tmux run-shell -b 'rm -rf /tmp/foo'", "recursive_delete"),
        (
            "tmux run -d 1 -t 0 'chmod -R 777 /tmp/foo'",
            "recursive_permission_change",
        ),
        (
            "tmux if-shell -b 'rm -rf /tmp/foo' 'display-message ok'",
            "recursive_delete",
        ),
        (
            "tmux respawn-pane -k -t 0 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        ("tmux respawnw -k rm -rf /tmp/foo", "recursive_delete"),
        (
            "tmux display-popup -E -w 80% 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "tmux popup -d /tmp chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("tmux pipe-pane -o 'rm -rf /tmp/foo'", "recursive_delete"),
        (
            "tmux new-session -d 'ls -la' \\; run-shell 'rm -rf /tmp/foo'",
            "recursive_delete",
        ),
        (
            "tmux if-shell -F 1 'run-shell \"rm -rf /tmp/foo\"'",
            "recursive_delete",
        ),
        (
            "tmux if-shell true 'run-shell \"chmod -R 777 /tmp/foo\"'",
            "recursive_permission_change",
        ),
        (
            "tmux if-shell false 'display-message ok' 'new-session \"git reset --hard\"'",
            "git_reset_hard",
        ),
        (
            "tmux run-shell -C 'run-shell \"rm -rf /tmp/foo\"'",
            "recursive_delete",
        ),
        (
            "tmux run-shell -C 'display-message ok; new-session \"git push --force origin main\"'",
            "git_force_push",
        ),
        // cgexec (libcgroup)
        (
            "cgexec -g cpu,memory:/app rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "cgexec --sticky -g cpu:/app -- chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/cgexec --cancel-sticky -gmemory:/app git reset --hard",
            "git_reset_hard",
        ),
        // Nested wrapper chain
        (
            "ip netns exec ns1 cgexec -g cpu:/app rm -rf /tmp/foo",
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
        "ip addr show",
        "ip netns list",
        "ip netns exec ns1",
        "ip netns exec ns1 ls -la",
        "ip -a netns exec ls -la",
        "ip vrf show",
        "ip vrf exec mgmt",
        "ip vrf exec mgmt ls -la",
        "ip -V netns exec ns1 rm -rf /tmp/foo",
        "ip --Version netns exec ns1 rm -rf /tmp/foo",
        "ip -help netns exec ns1 rm -rf /tmp/foo",
        "ip -b /tmp/batch netns exec ns1 rm -rf /tmp/foo",
        "tmux",
        "tmux -c",
        "tmux -c 'ls -la'",
        "tmux -V -c 'rm -rf /tmp/foo'",
        "tmux -c 'rm -rf /tmp/foo' -V",
        "tmux list-sessions",
        "tmux new-session -d -s work 'ls -la'",
        "tmux run-shell -C 'kill-server'",
        "tmux if-shell -F '#{==:a,a}' 'display-message ok'",
        "tmux pipe-pane -o 'cat > /tmp/pane.log'",
        "cgexec",
        "cgexec -g cpu:/app",
        "cgexec -g cpu:/app ls -la",
        "cgexec -h rm -rf /tmp/foo",
        "cgexec --help rm -rf /tmp/foo",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
