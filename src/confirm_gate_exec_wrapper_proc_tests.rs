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

#[test]
fn guardrail_121_s6_ipcserver_family_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-ipcserverd(8): `s6-ipcserverd [-1] [-v verbosity] [-P|-p] [-c maxconn] [-C localmaxconn] prog...`
        ("s6-ipcserverd rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-ipcserverd -1 -v 2 -P -c 100 -C 10 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ipcserverd -1pv2 -c50 -C5 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ipcserverd -p -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-ipcserver-socketbinder(8): `s6-ipcserver-socketbinder [-d|-D] [-b backlog] [-M|-m] [-a perms] [-B] path prog...`
        (
            "s6-ipcserver-socketbinder /run/app.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-ipcserver-socketbinder -d -b 128 -M -a 0700 -B /run/app.sock chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ipcserver-socketbinder -DBb64 -ma0755 /run/app.sock git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ipcserver-socketbinder -d -- -weird.sock sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-ipcserver-access(8): `s6-ipcserver-access [-v verbosity] [-E|-e] [-l localname] [-i rulesdir | -x rulesfile] prog...`
        ("s6-ipcserver-access rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-ipcserver-access -v 2 -E -l local -i /etc/rules chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ipcserver-access -ev2 -x/etc/rules.cdb -llocal git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ipcserver-access -e -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6 super-server chain (socketbinder -> ipcserverd -> access -> payload)
        (
            "s6-ipcserver-socketbinder -d -a 0700 /run/app.sock s6-ipcserverd -1 -c 40 s6-ipcserver-access -i /etc/rules rm -rf /tmp/foo",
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
        "s6-ipcserverd",
        "s6-ipcserverd -v",
        "s6-ipcserverd -c",
        "s6-ipcserverd -C",
        "s6-ipcserverd -1 -c 40 ls -la",
        "s6-ipcserver-socketbinder",
        "s6-ipcserver-socketbinder -b",
        "s6-ipcserver-socketbinder -a",
        "s6-ipcserver-socketbinder /run/app.sock",
        "s6-ipcserver-socketbinder -d -a 0700 /run/app.sock ls -la",
        "s6-ipcserver-access",
        "s6-ipcserver-access -v",
        "s6-ipcserver-access -l",
        "s6-ipcserver-access -i",
        "s6-ipcserver-access -x",
        "s6-ipcserver-access -v 1 -i /etc/rules ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_122_s6_ipcserver_svlisten1_and_ftrig_listen1_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-ipcserver(8): `s6-ipcserver [-1] [-q|-Q|-v] [-d|-D] [-P|-p] [-a perms] [-c maxconn] [-C localmaxconn] [-b backlog] [-G gidlist] [-g gid] [-u uid] [-U] path prog...`
        (
            "s6-ipcserver /run/app.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-ipcserver -1 -v -d -p -a 0700 -c 100 -C 10 -b 128 -G 10,20 -g 1000 -u 1000 -U /run/app.sock chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ipcserver -1qda0755 -c50 -C5 -b64 -u1000 /run/app.sock git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ipcserver -q -- -weird.sock sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-svlisten1(8): `s6-svlisten1 [-U|-u|-D|-d|-r|-R] [-t timeout] servicedir prog...`
        (
            "s6-svlisten1 /run/service/web rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-svlisten1 -U -t 5000 /run/service/web chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-svlisten1 -Rt3000 /run/service/web git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-svlisten1 -D -- -weird-svc sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-ftrig-listen1(8): `s6-ftrig-listen1 [-t timeout] fifodir regexp prog...`
        (
            "s6-ftrig-listen1 /run/fifodir 'U|u' rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-ftrig-listen1 -t 5000 /run/fifodir 'ready' chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ftrig-listen1 -t2000 /run/fifodir '.*' git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ftrig-listen1 -- -weird-fifo '-re' sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6 chain
        (
            "s6-svlisten1 -U -t 5000 /run/svc s6-ftrig-listen1 -t 1000 /run/fifo 'U' s6-ipcserver -1 -a 0700 /run/app.sock rm -rf /tmp/foo",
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
        "s6-ipcserver",
        "s6-ipcserver -a",
        "s6-ipcserver -c",
        "s6-ipcserver -u",
        "s6-ipcserver /run/app.sock",
        "s6-ipcserver -1 -a 0700 /run/app.sock ls -la",
        "s6-svlisten1",
        "s6-svlisten1 -t",
        "s6-svlisten1 /run/service/web",
        "s6-svlisten1 -U -t 5000 /run/service/web s6-svc -u /run/service/web",
        "s6-ftrig-listen1",
        "s6-ftrig-listen1 -t",
        "s6-ftrig-listen1 /run/fifodir",
        "s6-ftrig-listen1 /run/fifodir 'U'",
        "s6-ftrig-listen1 -t 1000 /run/fifodir 'U' s6-ftrig-notify /run/fifodir U",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_123_s6_tcpserver_tcpclient_and_socketbinder_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-tcpserver(8): `s6-tcpserver [-q|-Q|-v] [-1] [-c maxconn] [-C localmaxconn] [-b backlog] [-G gidlist] [-g gid] [-u uid] [-U] ip port prog...`
        (
            "s6-tcpserver 127.0.0.1 8080 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-tcpserver -1 -v -c 100 -C 10 -b 64 -G 1000,1001 -g 1000 -u 1000 0.0.0.0 8080 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tcpserver -1qc50 -C5 -b32 -u1000 ::1 8080 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tcpserver -q -- -weird-ip 8080 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-tcpclient(8): `s6-tcpclient [-q|-Q|-v] [-4|-6] [-d|-D] [-r|-R] [-h|-H] [-n|-N] [-t timeout] [-i localip] [-p localport] [-l localname] [-T timeoutconn] host port prog...`
        (
            "s6-tcpclient 127.0.0.1 8080 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-tcpclient -v -4 -D -H -t 5 -i 127.0.0.1 -p 12345 -l myhost -T 2+58 example.com 443 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tcpclient -q6DHt5 -i127.0.0.1 -p12345 -T2+10 example.com 443 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tcpclient -H -- -weird-host 443 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-tcpserver-socketbinder(8): `s6-tcpserver-socketbinder [-d|-D] [-b backlog] [-M|-m] [-B] ip port prog...`
        (
            "s6-tcpserver-socketbinder 127.0.0.1 8080 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-tcpserver-socketbinder -D -b 64 -M -B 0.0.0.0 8080 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tcpserver-socketbinder -dBb32 -m ::1 8080 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tcpserver-socketbinder -B -- -weird-ip 8080 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6-networking chain
        (
            "s6-tcpserver-socketbinder -b 64 0.0.0.0 8080 s6-tcpserver -1 -c 50 127.0.0.1 8081 s6-tcpclient -H -t 5 example.com 443 rm -rf /tmp/foo",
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
        "s6-tcpserver",
        "s6-tcpserver -c",
        "s6-tcpserver -u",
        "s6-tcpserver 127.0.0.1",
        "s6-tcpserver 127.0.0.1 8080",
        "s6-tcpserver -1 -c 50 127.0.0.1 8080 ls -la",
        "s6-tcpclient",
        "s6-tcpclient -t",
        "s6-tcpclient -T",
        "s6-tcpclient example.com",
        "s6-tcpclient example.com 443",
        "s6-tcpclient -H -t 5 example.com 443 s6-ioconnect",
        "s6-tcpserver-socketbinder",
        "s6-tcpserver-socketbinder -b",
        "s6-tcpserver-socketbinder 0.0.0.0",
        "s6-tcpserver-socketbinder 0.0.0.0 8080",
        "s6-tcpserver-socketbinder -b 64 0.0.0.0 8080 s6-tcpserverd -1 ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_124_s6_tcpserverd_access_and_tlsclient_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-tcpserverd(8): `s6-tcpserverd [-1] [-v verbosity] [-c maxconn] [-C localmaxconn] prog...`
        ("s6-tcpserverd rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-tcpserverd -1 -v 2 -c 100 -C 10 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tcpserverd -1v2 -c50 -C5 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tcpserverd -1 -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-tcpserver-access(8): `s6-tcpserver-access [-v verbosity] [-W|-w] [-D|-d] [-H] [-h] [-R|-r] [-P|-p] [-A|-a] [-l localname] [-B banner] [-t timeout] [-i rulesdir | -x rulesfile] prog...`
        ("s6-tcpserver-access rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-tcpserver-access -v 2 -w -D -H -p -A -l myhost -B '220 hi' -t 5000 -i /etc/rules chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tcpserver-access -wDHav2 -t3000 -x/etc/rules.cdb git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tcpserver-access -H -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-tlsclient(8): `s6-tlsclient [options] [--] host port prog...`
        (
            "s6-tlsclient example.com 443 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-tlsclient -v -4 -D -H -Z -S -J -y -t 5 -i 127.0.0.1 -p 12345 -l myhost -T 2+58 -k example.com -K 3000 example.com 443 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tlsclient -q6DHZSJt5 -kexample.com -K3000 example.com 443 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tlsclient -H -k sni.example -- -weird-host 443 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6-networking chain
        (
            "s6-tcpserver-socketbinder -b 64 0.0.0.0 8080 s6-tcpserverd -1 -v 2 s6-tcpserver-access -H -i /etc/rules s6-tlsclient -K 3000 example.com 443 rm -rf /tmp/foo",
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
        "s6-tcpserverd",
        "s6-tcpserverd -v",
        "s6-tcpserverd -c",
        "s6-tcpserverd -C",
        "s6-tcpserverd -1 -v 2 ls -la",
        "s6-tcpserver-access",
        "s6-tcpserver-access -v",
        "s6-tcpserver-access -B",
        "s6-tcpserver-access -i",
        "s6-tcpserver-access -x",
        "s6-tcpserver-access -H -A -t 5000 -i /etc/rules ls -la",
        "s6-tlsclient",
        "s6-tlsclient -k",
        "s6-tlsclient -K",
        "s6-tlsclient example.com",
        "s6-tlsclient example.com 443",
        "s6-tlsclient -H -k example.com -K 3000 example.com 443 s6-ioconnect",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_125_s6_tlsserver_tlsc_and_tlsd_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-tlsserver(8): `s6-tlsserver [options] [--] ip port prog...`
        (
            "s6-tlsserver 0.0.0.0 443 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-tlsserver -1 -v -L -A -c 100 -C 10 -b 64 -l myhost -B '220 hi' -t 5000 -i /etc/rules -K 3000 -k 1 -u 1000 -g 1000 -G 1000,1001 0.0.0.0 443 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tlsserver -1qLwDHASc50 -C5 -b32 -t2000 -x/etc/rules.cdb -K3000 -k2 -u1000 ::1 443 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tlsserver -L -k 1 -- -weird-ip 443 sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-tlsc(8): `s6-tlsc [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K kimeout] [-k servername] [-6 rfd] [-7 wfd] [--] prog...`
        ("s6-tlsc rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-tlsc -S -J -y -Z -v 2 -K 3000 -k example.com -6 6 -7 7 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tlsc -SJyzv2 -K3000 -kexample.com -66 -77 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tlsc -k example.com -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-tlsd(8): `s6-tlsd [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K kimeout] [-k snilevel] [--] prog...`
        ("s6-tlsd rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-tlsd -S -J -y -Z -v 2 -K 3000 -k 2 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-tlsd -SJyzv2 -K3000 -k2 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-tlsd -K 3000 -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6-networking TLS chain
        (
            "s6-tlsserver -1 -L -K 3000 0.0.0.0 443 s6-tlsd -v 2 -k 1 s6-tlsc -k example.com -K 3000 rm -rf /tmp/foo",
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
        "s6-tlsserver",
        "s6-tlsserver -c",
        "s6-tlsserver -K",
        "s6-tlsserver 0.0.0.0",
        "s6-tlsserver 0.0.0.0 443",
        "s6-tlsserver -1 -L -B 'rm -rf /tmp/foo' 0.0.0.0 443 ls -la",
        "s6-tlsc",
        "s6-tlsc -v",
        "s6-tlsc -k",
        "s6-tlsc -6",
        "s6-tlsc -7",
        "s6-tlsc -k example.com -K 3000 s6-ioconnect",
        "s6-tlsd",
        "s6-tlsd -v",
        "s6-tlsd -k",
        "s6-tlsd -K",
        "s6-tlsd -v 2 -k 1 ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}

#[test]
fn guardrail_126_s6_ucspitlsc_ucspitlsd_and_setsid_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-ucspitlsc(8): `s6-ucspitlsc [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K timeout] [-k servername] [-6 fdr] [-7 fdw] [--] prog...`
        ("s6-ucspitlsc rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-ucspitlsc -S -J -y -Z --no-verify-cert -v 2 -K 3000 -k example.com -6 6 -7 7 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ucspitlsc -SJyzv2 -K3000 -kexample.com -66 -77 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ucspitlsc --servername=example.com --handshake-timeout=3000 -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-ucspitlsd(8): `s6-ucspitlsd [-S|-s] [-J|-j] [-Y|-y] [-Z|-z] [-v verbosity] [-K timeout] [-k snilevel] [--] prog...`
        ("s6-ucspitlsd rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-ucspitlsd -S -J -y -Z --mandatory-sni -v 2 -K 3000 -k 2 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-ucspitlsd -SJyzv2 -K3000 -k2 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-ucspitlsd --sni-level=2 --handshake-timeout=3000 -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // s6-setsid(8): `s6-setsid [-s|-b|-f|-g] [-i|-I|-q] [-d ctty] [--] prog...`
        ("s6-setsid rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-setsid -g -i -q -d 0 chmod -R 777 /tmp/foo",
            "recursive_permission_change",
        ),
        (
            "s6-setsid -fiqd0 git reset --hard",
            "git_reset_hard",
        ),
        (
            "s6-setsid --foreground-process-group-grab --strict --ctty=0 -- sh -c 'git push --force origin main'",
            "git_force_push",
        ),
        // Nested skarnet s6 + s6-networking chain
        (
            "s6-setsid -f -d 0 s6-ucspitlsd -v 2 -k 1 s6-ucspitlsc -k example.com -K 3000 rm -rf /tmp/foo",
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
        "s6-ucspitlsc",
        "s6-ucspitlsc -v",
        "s6-ucspitlsc -k",
        "s6-ucspitlsc -K",
        "s6-ucspitlsc -6",
        "s6-ucspitlsc -7",
        "s6-ucspitlsc -k example.com -K 3000 ls -la",
        "s6-ucspitlsd",
        "s6-ucspitlsd -v",
        "s6-ucspitlsd -k",
        "s6-ucspitlsd -K",
        "s6-ucspitlsd -v 2 -k 1 ls -la",
        "s6-setsid",
        "s6-setsid -d",
        "s6-setsid -g -i -q -d 0",
        "s6-setsid -f -d 0 ls -la",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": safe_cmd})).is_none(),
            "unexpected false positive for safe cmd: {safe_cmd}"
        );
    }
}
