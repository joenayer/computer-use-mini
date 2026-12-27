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
