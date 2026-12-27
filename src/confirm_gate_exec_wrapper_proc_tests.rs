use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_119_s6_envdir_envuidgid_and_fghack_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-envdir(8): `s6-envdir [-I|-i] [-n] [-f] [-L] [-c nullis] dir prog...`
        ("s6-envdir /etc/app/env rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-envdir -I -n -f -L -c : /etc/app/env chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-envdir -ifLc: /etc/app/env git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-envdir -i -- -weird-dir sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        (
            "s6-envdir -c ' ' /etc/app/env rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // s6-envuidgid(8): `s6-envuidgid [-u|-g|-B] [-n] [-i|-D uid:gid:gidlist] account prog...`
        ("s6-envuidgid root rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-envuidgid -n -B -D 1000:1000:10,20 nobody chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-envuidgid -nD1000:1000: root:42 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-envuidgid -u -i -- -weird-user sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        ("s6-envuidgid -g '' rm -rf /tmp/foo", "recursive_delete"),
        // s6-fghack(8): `s6-fghack prog...`
        ("s6-fghack rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-fghack chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("s6-fghack git reset --hard", "git_reset_hard"),
        (
            "s6-fghack sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6 wrapper chain
        (
            "s6-envdir -I -c : /etc/app/env s6-envuidgid -nB -D 0:0: root s6-fghack rm -rf /tmp/foo",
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
        "s6-envdir",
        "s6-envdir -c",
        "s6-envdir -c :",
        "s6-envdir /etc/app/env",
        "s6-envdir -I -n -f -L /etc/app/env ls -la",
        "s6-envuidgid",
        "s6-envuidgid -D",
        "s6-envuidgid -D 1000:1000:",
        "s6-envuidgid root",
        "s6-envuidgid -nB root:42 ls -la",
        "s6-fghack",
        "s6-fghack ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
