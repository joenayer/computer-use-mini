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
