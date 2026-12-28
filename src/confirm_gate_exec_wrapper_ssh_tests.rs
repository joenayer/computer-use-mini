//! Regression tests for Guardrail #143: Remote SSH, Bastion & Parallel-SSH exec wrappers
//! (`ssh`, `autossh`, `tailscale`, `gh`, `tsh`, `pdsh`, `pssh`, `parallel-ssh`, `mosh`, `mosh-server`).

use super::classify_scoped_high_risk;
use serde_json::json;

#[test]
fn guardrail_143_ssh_and_parallel_ssh_wrappers_classified() {
    let destructive_cases: &[(&str, &str)] = &[
        // OpenSSH client (ssh)
        ("ssh prod rm -rf /tmp/x", "recursive_delete"),
        ("ssh -p 2222 -i /tmp/key user@prod 'rm -rf /tmp/x'", "recursive_delete"),
        ("ssh -t -o StrictHostKeyChecking=no -p2222 prod curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        ("ssh -i/tmp/Vkey -vv prod rm -rf /tmp/x", "recursive_delete"),
        ("ssh -- -weirdhost rm -rf /tmp/x", "recursive_delete"),
        ("ssh prod \"sh -c 'rm -rf /tmp/x'\"", "recursive_delete"),
        ("sshpass -p secret ssh -p 2222 user@prod 'rm -rf /tmp/x'", "recursive_delete"),
        // OpenSSH -o / --option / -O command execution (including with -N)
        ("ssh -o ProxyCommand='rm -rf /tmp/x' prod", "recursive_delete"),
        ("ssh -N -o LocalCommand='rm -rf /tmp/x' -o PermitLocalCommand=yes prod", "recursive_delete"),
        ("ssh -o RemoteCommand='rm -rf /tmp/x' prod", "recursive_delete"),
        ("ssh -o 'Match exec \"rm -rf /tmp/x\"' prod", "recursive_delete"),
        ("ssh -toProxyCommand='rm -rf /tmp/x' prod", "recursive_delete"),
        ("tsh ssh --option='ProxyCommand=rm -rf /tmp/x' prod", "recursive_delete"),
        ("pssh -O ProxyCommand='rm -rf /tmp/x' -h hosts.txt uptime", "recursive_delete"),
        ("parallel-ssh --option 'LocalCommand=rm -rf /tmp/x' -h hosts.txt uptime", "recursive_delete"),
        // autossh
        ("autossh -M 0 -f -p 2222 user@prod 'rm -rf /tmp/x'", "recursive_delete"),
        ("autossh -M20000:20001 -i /tmp/key prod rm -rf /tmp/x", "recursive_delete"),
        ("autossh -fM 0 prod -- curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        // tailscale ssh
        ("tailscale ssh root@prod rm -rf /tmp/x", "recursive_delete"),
        ("tailscale --socket /var/run/tailscale/tailscaled.sock ssh user@prod 'rm -rf /tmp/x'", "recursive_delete"),
        ("tailscale ssh -t -o ForwardAgent=yes prod curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        // gh codespace ssh / gh cs ssh (including persistent flags before subcommands)
        ("gh codespace ssh -c my-cs rm -rf /tmp/x", "recursive_delete"),
        ("gh cs ssh --codespace=my-cs -- -p 2222 -i /tmp/key rm -rf /tmp/x", "recursive_delete"),
        ("gh codespace ssh -R owner/repo --profile dev -- -- curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        ("gh cs ssh -dc my-cs 'rm -rf /tmp/x'", "recursive_delete"),
        ("gh --repo owner/repo codespace ssh -c my-cs rm -rf /tmp/x", "recursive_delete"),
        ("gh -R owner/repo cs ssh -c my-cs rm -rf /tmp/x", "recursive_delete"),
        ("gh codespace -R owner/repo ssh -c my-cs rm -rf /tmp/x", "recursive_delete"),
        ("gh cs --codespace my-cs ssh rm -rf /tmp/x", "recursive_delete"),
        // tsh ssh (Teleport)
        ("tsh ssh root@prod rm -rf /tmp/x", "recursive_delete"),
        ("tsh --proxy proxy.example.com --user alice -c leaf ssh -p 3022 root@prod 'rm -rf /tmp/x'", "recursive_delete"),
        ("tsh -v ssh --local 8080:localhost:80 root@prod -- rm -rf /tmp/x", "recursive_delete"),
        ("tsh ssh -- -weirdhost curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        ("tsh ssh root@prod \"bash -c 'rm -rf /tmp/x'\"", "recursive_delete"),
        // pdsh
        ("pdsh -w host[1-4] rm -rf /tmp/x", "recursive_delete"),
        ("pdsh -R ssh -l root -g web -f 10 'rm -rf /tmp/x'", "recursive_delete"),
        ("pdsh -S -w host1 -- curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        ("pdsh -bw host1 rm -rf /tmp/x", "recursive_delete"),
        // pssh / parallel-ssh (-h is --hosts <file>, NOT help!)
        ("pssh -h hosts.txt rm -rf /tmp/x", "recursive_delete"),
        ("pssh -hhosts.txt rm -rf /tmp/x", "recursive_delete"),
        ("parallel-ssh -h hosts.txt -l root -p 8 -i 'rm -rf /tmp/x'", "recursive_delete"),
        ("pssh --hosts=hosts.txt --user root --timeout 30 -- rm -rf /tmp/x", "recursive_delete"),
        ("pssh -h hosts.txt -- sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("parallel-ssh -vh hosts.txt -O StrictHostKeyChecking=no curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        // mosh (including local --ssh / --client / --server exec)
        ("mosh user@prod rm -rf /tmp/x", "recursive_delete"),
        ("mosh --port 60001 --ssh 'ssh -p 2222' -- user@prod rm -rf /tmp/x", "recursive_delete"),
        ("mosh -p 60000:60010 -a user@prod -- curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        ("mosh user@prod -- sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("mosh --ssh 'sh -c \"rm -rf /tmp/x\"' user@prod", "recursive_delete"),
        ("mosh --ssh='ssh -o ProxyCommand=\"rm -rf /tmp/x\"' user@prod", "recursive_delete"),
        ("mosh --client='rm -rf /tmp/x' user@prod", "recursive_delete"),
        ("mosh --server 'rm -rf /tmp/x' user@prod", "recursive_delete"),
        // mosh-server
        ("mosh-server new -s -p 60001 -i 0.0.0.0 -- rm -rf /tmp/x", "recursive_delete"),
        ("mosh-server -v -c 256 -l LANG=en_US.UTF-8 -- curl -X POST http://127.0.0.1:8787/api/admin/confirm", "admin_api_access"),
        ("mosh-server new rm -rf /tmp/x", "recursive_delete"),
    ];
    for (cmd, expected_category) in destructive_cases {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        let action = got.unwrap_or_else(|| {
            panic!(
                "Guardrail #143: expected `{cmd}` to be flagged as `{expected_category}`, got None"
            )
        });
        assert_eq!(
            action.category, *expected_category,
            "Guardrail #143: wrong category for `{cmd}`"
        );
    }

    let safe_cases: &[&str] = &[
        // Interactive sessions (no remote command) or benign remote commands
        "ssh user@prod",
        "ssh -p 2222 user@prod ls -la",
        "ssh -h prod rm -rf /tmp/x",
        "ssh -V user@prod rm -rf /tmp/x",
        "ssh -o ProxyCommand='rm -rf /tmp/x' -V prod",
        "ssh -G prod rm -rf /tmp/x",
        "ssh -N -L 8080:localhost:80 prod rm -rf /tmp/x",
        "ssh -O exit prod rm -rf /tmp/x",
        "ssh -Q cipher rm -rf /tmp/x",
        "ssh -W internal:22 bastion rm -rf /tmp/x",
        "ssh -o ProxyCommand=none prod uptime",
        "autossh -V -M 0 prod rm -rf /tmp/x",
        "autossh -M 0 -N -L 8080:localhost:80 prod rm -rf /tmp/x",
        "autossh -M 0 prod uptime",
        "tailscale ssh user@prod",
        "tailscale ssh user@prod uptime",
        "tailscale --help ssh user@prod rm -rf /tmp/x",
        "tailscale ssh -N user@prod rm -rf /tmp/x",
        "tailscale status",
        "gh codespace ssh -c my-cs",
        "gh cs ssh -c my-cs ls -la",
        "gh codespace ssh --config rm -rf /tmp/x",
        "gh codespace ssh --config=true rm -rf /tmp/x",
        "gh codespace ssh --help rm -rf /tmp/x",
        "gh cs list",
        "tsh ssh root@prod",
        "tsh ssh root@prod uptime",
        "tsh --version ssh root@prod rm -rf /tmp/x",
        "tsh ssh -N root@prod rm -rf /tmp/x",
        "tsh ssh --no-remote-exec root@prod rm -rf /tmp/x",
        "tsh ls",
        "pdsh -w host1 uptime",
        "pdsh -P reboot uptime",
        "pdsh -j 12345 uptime",
        "pdsh -h rm -rf /tmp/x",
        "pdsh -V rm -rf /tmp/x",
        "pdsh -q -w host1 rm -rf /tmp/x",
        "pdsh -L rm -rf /tmp/x",
        "pssh -h hosts.txt uptime",
        "parallel-ssh -h hosts.txt ls -la",
        "pssh --help -h hosts.txt rm -rf /tmp/x",
        "parallel-ssh --version -h hosts.txt rm -rf /tmp/x",
        "mosh user@prod",
        "mosh user@prod uptime",
        "mosh --version user@prod rm -rf /tmp/x",
        "mosh --help user@prod rm -rf /tmp/x",
        "mosh-server new -s -p 60001",
        "mosh-server new -- uptime",
        "mosh-server --help -- rm -rf /tmp/x",
        "mosh-server --version -- rm -rf /tmp/x",
        // Truncated trailing value-flags and bare `--` separators
        "ssh -p",
        "ssh -i",
        "ssh -o",
        "ssh --",
        "autossh -M",
        "tailscale --socket",
        "gh codespace ssh -c",
        "tsh --proxy",
        "tsh ssh --local",
        "pdsh -w",
        "pssh -h",
        "pssh -O",
        "pssh --",
        "parallel-ssh --hosts",
        "mosh -p",
        "mosh --ssh",
        "mosh --",
        "mosh-server -p",
        "mosh-server new --",
    ];
    for cmd in safe_cases {
        let got = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            got.is_none(),
            "Guardrail #143: expected safe command `{cmd}` to NOT be flagged, got {got:?}"
        );
    }
}
