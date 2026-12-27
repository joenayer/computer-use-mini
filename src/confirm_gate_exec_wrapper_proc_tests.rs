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
        (
            "s6-envdir -c -- /etc/app/env rm -rf /tmp/foo",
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
        (
            "s6-envuidgid -D -- root rm -rf /tmp/foo",
            "recursive_delete",
        ),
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

#[test]
fn guardrail_120_s6_ipcclient_sudod_and_notifyoncheck_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-ipcclient(8): `s6-ipcclient [-q|-Q|-v] [-p localpath] [-l localname] path prog...`
        (
            "s6-ipcclient /run/app.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-ipcclient -q -p /tmp/local.sock -l localname /run/app.sock chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ipcclient -vp/tmp/local.sock -lmyname /run/app.sock git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ipcclient -Q -- -weird.sock sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-sudod(8): `s6-sudod [-0] [-1] [-2] [-d] [-t timeout] [sargv...]`
        ("s6-sudod rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-sudod -0 -1 -2 -d -t 5000 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        ("s6-sudod -012dt5000 git reset --hard", "git_reset_hard"),
        (
            "s6-sudod -d -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-notifyoncheck(8): `s6-notifyoncheck [-d] [-3 fd] [-s ms] [-T ms] [-t ms] [-w ms] [-n n] [-c checkprog] prog...`
        ("s6-notifyoncheck rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-notifyoncheck -d -3 4 -s 50 -T 5000 -t 1000 -w 500 -n 5 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-notifyoncheck -d34 -n3 -w250 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-notifyoncheck -d -c 'git reset --hard' /usr/bin/my-daemon",
            "git_reset_hard",
        ),
        (
            "s6-notifyoncheck -dc'git push --force origin main' /usr/bin/my-daemon",
            "git_force_push",
        ),
        (
            "s6-notifyoncheck -d -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6 wrapper chain
        (
            "s6-ipcclient -q /run/app.sock s6-sudod -012d -t 1000 s6-notifyoncheck -d -n 3 rm -rf /tmp/foo",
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
        "s6-ipcclient",
        "s6-ipcclient -p",
        "s6-ipcclient -p /tmp/local.sock",
        "s6-ipcclient /run/app.sock",
        "s6-ipcclient -q /run/app.sock ls -la",
        "s6-sudod",
        "s6-sudod -t",
        "s6-sudod -t 5000",
        "s6-sudod -0 -1 -2 -d ls -la",
        "s6-notifyoncheck",
        "s6-notifyoncheck -c",
        "s6-notifyoncheck -n",
        "s6-notifyoncheck -d -3 4 -n 3 -c true /usr/bin/my-daemon",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
