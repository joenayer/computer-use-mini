use serde_json::json;

use super::classify_scoped_high_risk;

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

#[test]
fn guardrail_127_s6_env_nice_and_chroot_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-env(1): `s6-env [-i] [name=value...] prog...`
        ("s6-env rm -rf /tmp/foo", "recursive_delete"),
        ("s6-env -i rm -rf /tmp/foo", "recursive_delete"),
        ("s6-env FOO=bar BAZ=1 rm -rf /tmp/foo", "recursive_delete"),
        (
            "s6-env -i -- PATH=/usr/bin rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-env -i A=1 B=2 git push --force origin main",
            "git_force_push",
        ),
        // s6-nice(1): `s6-nice [-I|-i] [-n value] prog...`
        ("s6-nice rm -rf /tmp/foo", "recursive_delete"),
        ("s6-nice -n 10 rm -rf /tmp/foo", "recursive_delete"),
        ("s6-nice -n10 rm -rf /tmp/foo", "recursive_delete"),
        ("s6-nice -in 5 rm -rf /tmp/foo", "recursive_delete"),
        ("s6-nice -In-5 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-nice -i -- git push --force origin main",
            "git_force_push",
        ),
        // s6-chroot(8): `s6-chroot dir prog...`
        ("s6-chroot /mnt/root rm -rf /tmp/foo", "recursive_delete"),
        ("s6-chroot -dir rm -rf /tmp/foo", "recursive_delete"),
        ("s6-chroot -- rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-chroot /srv/jail git push --force origin main",
            "git_force_push",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert_eq!(
            hit.map(|h| h.category),
            Some(expected_cat),
            "expected `{cmd}` to be classified as {expected_cat}"
        );
    }

    for safe_cmd in [
        // Safe invocations of s6-env, s6-nice, and s6-chroot.
        "s6-env",
        "s6-env -i",
        "s6-env -i FOO=bar",
        "s6-env FOO='rm -rf /tmp/foo' echo ok",
        "s6-env -i PATH=/usr/bin echo ok",
        "s6-env -- -i rm -rf /tmp/foo",
        "s6-nice -n 10 echo ok",
        "s6-nice -in 5 ls -la /tmp",
        "s6-nice -n 'rm -rf /tmp/foo'",
        "s6-nice -- echo ok",
        "s6-chroot /mnt/root echo ok",
        "s6-chroot /mnt/root ls -la /tmp",
        "s6-chroot 'rm -rf /tmp/foo'",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe_cmd }));
        assert!(
            hit.is_none(),
            "expected safe command `{safe_cmd}` to remain unblocked, got {hit:?}"
        );
    }
}

#[test]
fn guardrail_128_s6_maximumtime_permafailon_and_sudo_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-maximumtime(1): `s6-maximumtime [-0|-a|-b|-i|-k|-q|-t|-x|-1|-2] milliseconds prog...`
        ("s6-maximumtime 5000 rm -rf /tmp/foo", "recursive_delete"),
        ("s6-maximumtime -k 5000 rm -rf /tmp/foo", "recursive_delete"),
        (
            "s6-maximumtime -tk -- 5000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-maximumtime -1 1000 git push --force origin main",
            "git_force_push",
        ),
        // s6-permafailon(8): `s6-permafailon seconds deathcount statuslist prog...`
        (
            "s6-permafailon 60 3 1-255 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-permafailon 60 3 SIGTERM,SIGKILL rm -rf /tmp/foo",
            "recursive_delete",
        ),
        ("s6-permafailon 60 3 -1 rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-permafailon 10 2 1 git push --force origin main",
            "git_force_push",
        ),
        // s6-sudo(8): `s6-sudo [-q|-Q|-v] [-p bindpath] [-l localname] [-e] [-t timeout] [-T timeoutrun] path [args...]`
        (
            "s6-sudo /run/s6-sudo.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-sudo -p /tmp/c.sock -l local -t 5000 -T 10000 /run/s6-sudo.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-sudo -qep/tmp/c.sock -t1000 -T2000 /run/s6-sudo.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-sudo -v -- -weird.sock rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-sudo -e /run/s6-sudo.sock git push --force origin main",
            "git_force_push",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert_eq!(
            hit.map(|h| h.category),
            Some(expected_cat),
            "expected `{cmd}` to be classified as {expected_cat}"
        );
    }

    for safe_cmd in [
        // Safe invocations of s6-maximumtime, s6-permafailon, and s6-sudo.
        "s6-maximumtime",
        "s6-maximumtime 5000",
        "s6-maximumtime -k 5000 echo ok",
        "s6-maximumtime 'rm -rf /tmp/foo'",
        "s6-permafailon",
        "s6-permafailon 60 3 1",
        "s6-permafailon 60 3 1 echo ok",
        "s6-permafailon 60 3 'rm -rf /tmp/foo'",
        "s6-sudo",
        "s6-sudo /run/s6-sudo.sock",
        "s6-sudo -p /tmp/c.sock /run/s6-sudo.sock echo ok",
        "s6-sudo -p 'rm -rf /tmp/foo' /run/s6-sudo.sock echo ok",
        "s6-sudo -t 5000 'rm -rf /tmp/foo'",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe_cmd }));
        assert!(
            hit.is_none(),
            "expected safe command `{safe_cmd}` to remain unblocked, got {hit:?}"
        );
    }
}

#[test]
fn guardrail_129_s6_pivotchroot_connlimit_and_background_watch_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-pivotchroot(8): `s6-pivotchroot old-place-for-new-root new-place-for-old-root prog...`
        (
            "s6-pivotchroot /mnt/newroot oldroot rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-pivotchroot /mnt/newroot oldroot git push --force origin main",
            "git_force_push",
        ),
        (
            "s6-pivotchroot -newroot -oldroot rm -rf /tmp/foo",
            "recursive_delete",
        ),
        // s6-connlimit(8): `s6-connlimit prog...` (no options)
        ("s6-connlimit rm -rf /tmp/foo", "recursive_delete"),
        (
            "/usr/bin/s6-connlimit git push --force origin main",
            "git_force_push",
        ),
        // s6-background-watch(8): `s6-background-watch [-t|--timeout-ready ms] [-d|--notification-fd fd] pidfile prog...`
        (
            "s6-background-watch /run/app.pid rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-background-watch -t 5000 -d 3 /run/app.pid rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-background-watch -t5000 -d3 /run/app.pid rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-background-watch --timeout-ready 5000 --notification-fd 3 /run/app.pid rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-background-watch --timeout-ready=5000 --notification-fd=3 /run/app.pid rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-background-watch -t 5000 -- -weird.pid rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-background-watch --timeout-ready=1000 /run/app.pid git push --force origin main",
            "git_force_push",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert_eq!(
            hit.map(|h| h.category),
            Some(expected_cat),
            "expected `{cmd}` to be classified as {expected_cat}"
        );
    }

    for safe_cmd in [
        // Safe invocations of s6-pivotchroot, s6-connlimit, and s6-background-watch.
        "s6-pivotchroot",
        "s6-pivotchroot /mnt/newroot",
        "s6-pivotchroot /mnt/newroot oldroot",
        "s6-pivotchroot /mnt/newroot oldroot echo ok",
        "s6-pivotchroot /mnt/newroot 'rm -rf /tmp/foo'",
        "s6-connlimit",
        "s6-connlimit echo ok",
        "s6-background-watch",
        "s6-background-watch /run/app.pid",
        "s6-background-watch -t 5000 /run/app.pid echo ok",
        "s6-background-watch --timeout-ready 5000 /run/app.pid echo ok",
        "s6-background-watch --timeout-ready 'rm -rf /tmp/foo' /run/app.pid echo ok",
        "s6-background-watch -t 5000 'rm -rf /tmp/foo'",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe_cmd }));
        assert!(
            hit.is_none(),
            "expected safe command `{safe_cmd}` to remain unblocked, got {hit:?}"
        );
    }
}

#[test]
fn guardrail_130_s6_notify_and_el_block_listen_wrappers_classified() {
    for (cmd, expected_cat) in [
        // s6-notify-fd-from-socket(8): `s6-notify-fd-from-socket [-f|--no-doublefork|--doublefork] [-3|--notification-fd fd] [-t|--timeout ms] prog...`
        (
            "s6-notify-fd-from-socket rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-notify-fd-from-socket -f -3 4 -t 5000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-notify-fd-from-socket -f3 4 -t5000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-notify-fd-from-socket --no-doublefork --notification-fd 4 --timeout=5000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-notify-fd-from-socket --doublefork -- git push --force origin main",
            "git_force_push",
        ),
        // s6-notify-socket-from-fd(8): `s6-notify-socket-from-fd [-d|--notification-fd fd] [-f|--no-doublefork|--doublefork] [-t|--timeout ms] [-k|--keep-environment] prog...`
        (
            "s6-notify-socket-from-fd rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-notify-socket-from-fd -fk -d 3 -t 5000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "s6-notify-socket-from-fd --keep-environment --notification-fd=3 --timeout 5000 rm -rf /tmp/foo",
            "recursive_delete",
        ),
        (
            "/usr/bin/s6-notify-socket-from-fd -d3 -- git push --force origin main",
            "git_force_push",
        ),
        // s6-svlisten(8): `s6-svlisten [-U|-u|-d|-D|-r|-R] [-a|-o] [-t timeout] servicedir... "" prog...`
        (
            r#"s6-svlisten /sv/a /sv/b "" rm -rf /tmp/foo"#,
            "recursive_delete",
        ),
        (
            r#"s6-svlisten -U -a -t 5000 /sv/a "" rm -rf /tmp/foo"#,
            "recursive_delete",
        ),
        (
            r#"s6-svlisten -Uat5000 -- -sv "" rm -rf /tmp/foo"#,
            "recursive_delete",
        ),
        (
            r#"/usr/bin/s6-svlisten -u /sv/a "" git push --force origin main"#,
            "git_force_push",
        ),
        // s6-ftrig-listen(8): `s6-ftrig-listen [-a|--and|-o|--or] [-t|--timeout ms] fifodir1 regexp1 ... "" prog...`
        (
            r#"s6-ftrig-listen /run/fifo u "" rm -rf /tmp/foo"#,
            "recursive_delete",
        ),
        (
            r#"s6-ftrig-listen -o -t 5000 /run/fifo1 u /run/fifo2 U "" rm -rf /tmp/foo"#,
            "recursive_delete",
        ),
        (
            r#"s6-ftrig-listen --or --timeout 5000 /run/fifo u "" rm -rf /tmp/foo"#,
            "recursive_delete",
        ),
        (
            r#"/usr/bin/s6-ftrig-listen --and --timeout=1000 /run/fifo u "" git push --force origin main"#,
            "git_force_push",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert_eq!(
            hit.map(|h| h.category),
            Some(expected_cat),
            "expected `{cmd}` to be classified as {expected_cat}"
        );
    }

    for safe_cmd in [
        // Safe invocations of s6-notify-fd-from-socket, s6-notify-socket-from-fd, s6-svlisten, and s6-ftrig-listen.
        "s6-notify-fd-from-socket",
        "s6-notify-fd-from-socket -3 4",
        "s6-notify-fd-from-socket --notification-fd 'rm -rf /tmp/foo' echo ok",
        "s6-notify-fd-from-socket -f -t 5000 echo ok",
        "s6-notify-socket-from-fd",
        "s6-notify-socket-from-fd -d 3",
        "s6-notify-socket-from-fd --timeout 'rm -rf /tmp/foo' echo ok",
        "s6-notify-socket-from-fd -k -d 3 echo ok",
        "s6-svlisten",
        "s6-svlisten /sv/a /sv/b",
        r#"s6-svlisten /sv/a """#,
        r#"s6-svlisten -U -t 5000 /sv/a "" echo ok"#,
        r#"s6-svlisten 'rm -rf /tmp/foo' "" echo ok"#,
        "s6-ftrig-listen",
        "s6-ftrig-listen /run/fifo u",
        r#"s6-ftrig-listen /run/fifo u """#,
        r#"s6-ftrig-listen --timeout 5000 /run/fifo u "" echo ok"#,
        r#"s6-ftrig-listen /run/fifo 'rm -rf /tmp/foo' "" echo ok"#,
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe_cmd }));
        assert!(
            hit.is_none(),
            "expected safe command `{safe_cmd}` to remain unblocked, got {hit:?}"
        );
    }
}
