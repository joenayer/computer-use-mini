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
