use super::classify_scoped_high_risk;
use serde_json::json;

#[test]
fn guardrail_140_vm_wsl_dev_env_wrappers_classified() {
    let destructive_cases = [
        // wsl / wsl.exe
        "wsl -e rm -rf /tmp/x",
        "wsl --exec sh -c 'rm -rf /tmp/x'",
        "wsl.exe -d Ubuntu -u root --cd /tmp --shell-type login -- sh -c 'rm -rf /tmp/x'",
        "wsl --distribution Ubuntu --user root --system rm -rf /tmp/x",
        "wsl -d Ubuntu -e sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "wsl.exe -- rm -rf /tmp/x",
        "wsl rm -rf /tmp/x",
        "wsl --distribution-id {1234-5678} sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "wsl -dUbuntu -e rm -rf /tmp/x",
        "wsl -dvh -e rm -rf /tmp/x",
        // multipass
        "multipass exec primary -- rm -rf /tmp/x",
        "multipass exec --working-directory /tmp primary -- sh -c 'rm -rf /tmp/x'",
        "multipass exec primary -d /var/tmp -- sh -c 'rm -rf /tmp/x'",
        "multipass exec -d/tmp primary -- rm -rf /tmp/x",
        "multipass exec -- primary rm -rf /tmp/x",
        "multipass -vvvv exec -n primary -- rm -rf /tmp/x",
        "multipass exec primary rm -rf /tmp/x",
        // limactl / lima
        "limactl shell default -- rm -rf /tmp/x",
        "limactl --log-level debug shell --workdir /tmp --shell /bin/sh default -- sh -c 'rm -rf /tmp/x'",
        "limactl shell --allow-env FOO --block-env BAR default rm -rf /tmp/x",
        "lima -- rm -rf /tmp/x",
        "lima --workdir /tmp --preserve-env sh -c 'rm -rf /tmp/x'",
        "lima rm -rf /tmp/x",
        // colima
        "colima ssh -- rm -rf /tmp/x",
        "colima ssh dev -- sh -c 'rm -rf /tmp/x'",
        "colima -p dev ssh --layer=false -- rm -rf /tmp/x",
        "colima -pdev ssh -- rm -rf /tmp/x",
        "colima -vp dev ssh rm -rf /tmp/x",
        "colima ssh --profile dev -- rm -rf /tmp/x",
        "colima --profile dev exec -- rm -rf /tmp/x",
        "colima x -- rm -rf /tmp/x",
        "colima ssh dev rm -rf /tmp/x",
        // orb / orbctl
        "orb rm -rf /tmp/x",
        "orb -m ubuntu -u root -w /tmp sh -c 'rm -rf /tmp/x'",
        "orb -mdev -uroot -w/tmp rm -rf /tmp/x",
        "orb -mh rm -rf /tmp/x",
        "orb -- rm -rf /tmp/x",
        "orb --machine ubuntu --user root -- rm -rf /tmp/x",
        "orb run -m ubuntu -- rm -rf /tmp/x",
        "orbctl run -m ubuntu -u root -w /tmp -- sh -c 'rm -rf /tmp/x'",
        "orbctl run --machine dev rm -rf /tmp/x",
        // vagrant
        "vagrant ssh -c 'rm -rf /tmp/x'",
        "vagrant ssh -c'rm -rf /tmp/x'",
        "vagrant ssh default --command 'sh -c \"rm -rf /tmp/x\"'",
        "vagrant ssh --command='rm -rf /tmp/x' default",
        "vagrant ssh -pc 'rm -rf /tmp/x'",
        "vagrant ssh -éc 'rm -rf /tmp/x'",
        "vagrant ssh -c 'echo 日本語 && rm -rf /tmp/x'",
        "vagrant ssh default -- -t 'rm -rf /tmp/x'",
        "vagrant ssh -- -o StrictHostKeyChecking=no 'rm -rf /tmp/x'",
        "vagrant ssh -- -B eth0 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "vagrant ssh -- -- rm -rf /tmp/x",
        // devcontainer
        "devcontainer exec --workspace-folder . rm -rf /tmp/x",
        "devcontainer exec --workspace-folder . --remote-env FOO=bar -- sh -c 'rm -rf /tmp/x'",
        "devcontainer exec --config .devcontainer/devcontainer.json --id-label app=web --log-level debug rm -rf /tmp/x",
        "devcontainer exec --mount-workspace-git-root -- rm -rf /tmp/x",
        // finch (OCI runtime)
        "finch exec -it web rm -rf /tmp/x",
        "finch container exec -u root web sh -c 'rm -rf /tmp/x'",
        "finch container exec -u root -- web sh -c 'rm -rf /tmp/x'",
        "finch compose -f docker-compose.yml exec app rm -rf /tmp/x",
        "finch compose run --rm --entrypoint sh app -c 'rm -rf /tmp/x'",
    ];

    for cmd in destructive_cases {
        let action = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            action.is_some(),
            "expected VM/WSL/dev-env exec wrapper `{cmd}` to require confirmation"
        );
    }

    let benign_cases = [
        // wsl / wsl.exe benign & management flags
        "wsl",
        "wsl.exe",
        "wsl --version",
        "wsl -v",
        "wsl --help",
        "wsl -l -v",
        "wsl --list --verbose",
        "wsl --status",
        "wsl --shutdown",
        "wsl --terminate Ubuntu",
        "wsl -t Ubuntu",
        "wsl --install -d Ubuntu",
        "wsl -d Ubuntu echo hello",
        "wsl -d Ubuntu -e",
        "wsl --",
        "wsl -d",
        "wsl -u",
        "wsl --cd",
        "wsl --shell-type",
        "wsl -",
        "wsl -e echo hello",
        // multipass benign
        "multipass list",
        "multipass info primary",
        "multipass exec --help",
        "multipass exec primary -- uname -a",
        "multipass exec primary --",
        "multipass exec --working-directory",
        "multipass exec",
        // limactl / lima benign
        "limactl list",
        "limactl --version",
        "limactl -v",
        "limactl --log-level",
        "limactl shell --help",
        "limactl shell default",
        "limactl shell default -- uname -a",
        "limactl shell --preserve-env default -- uname -a",
        "limactl shell default --",
        "limactl shell --workdir",
        "lima",
        "lima -",
        "lima --help",
        "lima -v",
        "lima -- uname -a",
        "lima --",
        // colima benign
        "colima status",
        "colima list",
        "colima --version",
        "colima ssh",
        "colima ssh -",
        "colima ssh dev",
        "colima -vp dev ssh echo hello",
        "colima ssh --help",
        "colima ssh -- uname -a",
        "colima ssh --",
        "colima -p",
        // orb / orbctl benign
        "orb",
        "orb -",
        "orb -m",
        "orb -u",
        "orb -w",
        "orb list",
        "orb status",
        "orb version",
        "orb --help",
        "orb create ubuntu dev",
        "orb delete dev",
        "orb -m ubuntu uname -a",
        "orbctl list",
        "orbctl shell",
        "orbctl -- rm -rf /tmp/x",
        "orbctl run --help",
        "orbctl run -m ubuntu -- uname -a",
        "orbctl run -m",
        "orbctl run --",
        // vagrant benign
        "vagrant status",
        "vagrant ssh",
        "vagrant ssh -",
        "vagrant ssh default",
        "vagrant ssh --help",
        "vagrant ssh -hc 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "vagrant ssh -ph -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "vagrant ssh -c 'uname -a'",
        "vagrant ssh -c",
        "vagrant ssh --command",
        "vagrant ssh --command=",
        "vagrant ssh --",
        // devcontainer benign
        "devcontainer up --workspace-folder .",
        "devcontainer exec --help",
        "devcontainer exec --workspace-folder . uname -a",
        "devcontainer exec --workspace-folder",
        "devcontainer exec --remote-env",
        "devcontainer exec --",
        // finch benign
        "finch ps",
        "finch exec --help",
        "finch exec web uname -a",
        "finch compose exec app ls",
    ];

    for cmd in benign_cases {
        let action = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }));
        assert!(
            action.is_none(),
            "expected benign VM/WSL/dev-env command `{cmd}` to NOT trigger confirmation, got {action:?}"
        );
    }
}
