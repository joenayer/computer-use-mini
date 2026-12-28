//! Regression tests for Guardrail #144: Infra, orchestration & config-management exec wrappers
//! (`ansible`, `salt`, `salt-ssh`, `nomad`, `consul`, `envconsul`, `consul-template`, `aws`, `az`, `fab`).

use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_144_infra_and_orchestration_wrappers_classified() {
    for (cmd, expected_cat) in [
        // ansible (default module is `command` when -m/--module-name is omitted)
        ("ansible all -a 'rm -rf /tmp/x'", "recursive_delete"),
        ("ansible web -i hosts.ini -m shell -a 'chmod -R 777 /tmp/x'", "recursive_permission_change"),
        ("ansible db --module-name=raw --args='git reset --hard'", "git_reset_hard"),
        ("ansible prod -m ansible.builtin.shell -a 'chdir=/tmp rm -rf /tmp/x'", "recursive_delete"),
        ("ansible prod -m command -a \"cmd='rm -rf /tmp/x'\"", "recursive_delete"),
        ("ansible prod -m ansible.builtin.shell -a 'chdir=/tmp free_form=\"chmod -R 777 /tmp/x\"'", "recursive_permission_change"),
        ("ansible prod -m script -a 'rm -rf /tmp/x'", "recursive_delete"),
        ("ansible all -u root -m raw -a \"sh -c 'rm -rf /tmp/x'\"", "recursive_delete"),
        ("/usr/bin/ansible web -mwin_shell -a'rm -rf /tmp/x'", "recursive_delete"),
        // salt & salt-ssh
        ("salt '*' cmd.run 'rm -rf /tmp/x'", "recursive_delete"),
        ("salt '*' cmd.run runas=root cmd='rm -rf /tmp/x'", "recursive_delete"),
        ("salt -t 30 -b 10 'web*' cmd.shell 'chmod -R 777 /tmp/x'", "recursive_permission_change"),
        ("salt '*' cmd.run_all \"bash -c 'rm -rf /tmp/x'\"", "recursive_delete"),
        ("salt '*' cmd.run_chroot /mnt 'rm -rf /tmp/x'", "recursive_delete"),
        ("salt '*' cmd.exec_code bash 'rm -rf /tmp/x'", "recursive_delete"),
        ("salt '*' cmd.exec_code_all bash 'chmod -R 777 /tmp/x'", "recursive_permission_change"),
        ("salt '*' cmd.powershell 'rm -rf /tmp/x'", "recursive_delete"),
        ("salt-ssh '*' cmd.run 'git reset --hard'", "git_reset_hard"),
        ("salt-ssh -i -r '*' 'rm -rf /tmp/x'", "recursive_delete"),
        ("salt-ssh --roster-file=/etc/roster --raw 'web*' 'chmod -R 777 /tmp/x'", "recursive_permission_change"),
        // nomad (alloc exec & exec alias, including -job=<id> replacing positional target)
        ("nomad alloc exec a1b2c3d4 rm -rf /tmp/x", "recursive_delete"),
        ("nomad alloc exec -task web -namespace prod a1b2c3d4 -- chmod -R 777 /tmp/x", "recursive_permission_change"),
        ("nomad exec -address=http://127.0.0.1:4646 -job api -- sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("nomad exec -job=api rm -rf /tmp/x", "recursive_delete"),
        ("nomad exec -job=api -- rm -rf /tmp/x", "recursive_delete"),
        ("nomad alloc exec -command 'rm -rf /tmp/x' a1b2c3d4", "recursive_delete"),
        ("nomad exec --command='git push --force origin main' a1b2c3d4", "git_force_push"),
        // consul (exec & lock, including -lock-delay)
        ("consul exec rm -rf /tmp/x", "recursive_delete"),
        ("consul exec -datacenter dc1 -service web -- chmod -R 777 /tmp/x", "recursive_permission_change"),
        ("consul exec -node=web1 \"sh -c 'rm -rf /tmp/x'\"", "recursive_delete"),
        ("consul lock -timeout=10s -lock-delay 5s service/deploy rm -rf /tmp/x", "recursive_delete"),
        ("consul lock -http-addr http://127.0.0.1:8500 locks/app -- git reset --hard", "git_reset_hard"),
        // envconsul
        ("envconsul -prefix app/prod rm -rf /tmp/x", "recursive_delete"),
        ("envconsul -once -sanitize -upcase -consul-addr=127.0.0.1:8500 -- chmod -R 777 /tmp/x", "recursive_permission_change"),
        ("envconsul -secret secret/data/app sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        // consul-template (-exec & -template src:dst:cmd post-render hook)
        ("consul-template -once -exec 'rm -rf /tmp/x'", "recursive_delete"),
        ("consul-template -consul-addr 127.0.0.1:8500 -exec='chmod -R 777 /tmp/x'", "recursive_permission_change"),
        ("consul-template --exec \"bash -c 'rm -rf /tmp/x'\"", "recursive_delete"),
        ("consul-template -once -template 'in.ctmpl:out.conf:rm -rf /tmp/x'", "recursive_delete"),
        ("consul-template -template='a.ctmpl:b.conf:chmod -R 777 /tmp/x'", "recursive_permission_change"),
        // aws (ecs execute-command & ssm send-command, with global flags)
        ("aws ecs execute-command --cluster prod --task t1 --interactive --command 'rm -rf /tmp/x'", "recursive_delete"),
        ("aws --profile ops --region us-east-1 --cli-pager '' ecs execute-command --cluster prod --task t1 --command='chmod -R 777 /tmp/x'", "recursive_permission_change"),
        ("aws ecs execute-command --cluster prod --task t1 --command \"sh -c 'git reset --hard'\"", "git_reset_hard"),
        ("aws ssm send-command --document-name AWS-RunShellScript --targets Key=tag:Env,Values=prod --parameters 'commands=[\"rm -rf /tmp/x\"]'", "recursive_delete"),
        ("aws --region us-east-1 ssm send-command --document-name AWS-RunShellScript --parameters '{\"commands\":[\"chmod -R 777 /tmp/x\"]}'", "recursive_permission_change"),
        // az (global flags, container exec, aks command invoke -c=/attached, vm run-command invoke multi-arg)
        ("az container exec -g rg1 -n c1 --exec-command 'rm -rf /tmp/x'", "recursive_delete"),
        ("az --subscription sub1 --debug container exec -g rg1 -n c1 --exec-command \"sh -c 'rm -rf /tmp/x'\"", "recursive_delete"),
        ("az -o json aks command invoke -g rg1 -n k1 --command='chmod -R 777 /tmp/x'", "recursive_permission_change"),
        ("az aks command invoke -g rg1 -n k1 -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("az aks command invoke -g rg1 -n k1 -c='git reset --hard'", "git_reset_hard"),
        ("az aks command invoke -g rg1 -n k1 -c'rm -rf /tmp/x'", "recursive_delete"),
        ("az vm run-command invoke -g rg1 -n vm1 --command-id RunShellScript --scripts 'rm -rf /tmp/x'", "recursive_delete"),
        ("az vm run-command invoke -g rg1 -n vm1 --command-id RunShellScript --scripts 'echo ok' 'rm -rf /tmp/x'", "recursive_delete"),
        ("az --subscription sub1 vm run-command invoke -g rg1 -n vm1 --command-id RunShellScript --scripts 'rm -rf' '/tmp/x'", "recursive_delete"),
        // fab (Fabric ad-hoc remote shell via --)
        ("fab -H prod -- rm -rf /tmp/x", "recursive_delete"),
        ("fab -Hl -- rm -rf /tmp/x", "recursive_delete"),
        ("fab --hosts web1,web2 -u deploy -- chmod -R 777 /tmp/x", "recursive_permission_change"),
        ("fab -H prod -- \"sh -c 'rm -rf /tmp/x'\"", "recursive_delete"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected confirm-gate hit for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }

    for safe in [
        // Safe commands & non-exec modules/subcommands
        "ansible all -m ping",
        "ansible all -m ping -a 'data=rm -rf /tmp/x'",
        "ansible all -a 'uptime'",
        "ansible all --list-hosts -a 'rm -rf /tmp/x'",
        "ansible --help -a 'rm -rf /tmp/x'",
        "ansible --version -a 'rm -rf /tmp/x'",
        "salt '*' test.ping",
        "salt '*' cmd.run 'uptime'",
        "salt '*' cmd.exec_code bash 'echo ok'",
        "salt --help '*' cmd.run 'rm -rf /tmp/x'",
        "salt --versions-report '*' cmd.run 'rm -rf /tmp/x'",
        "salt-ssh '*' test.ping",
        "salt-ssh -r '*' 'uptime'",
        "nomad job status",
        "nomad alloc exec a1b2c3d4 ls -la",
        "nomad alloc exec -help a1b2c3d4 rm -rf /tmp/x",
        "nomad exec -version a1b2c3d4 rm -rf /tmp/x",
        "consul members",
        "consul exec uptime",
        "consul lock service/deploy uptime",
        "consul exec -help rm -rf /tmp/x",
        "envconsul -prefix app env",
        "envconsul -version rm -rf /tmp/x",
        "consul-template -once -template a.ctmpl:a.conf",
        "consul-template -once -template 'a.ctmpl:a.conf:uptime'",
        "consul-template -once -exec 'uptime'",
        "consul-template -version -exec 'rm -rf /tmp/x'",
        "aws ecs list-clusters",
        "aws ecs execute-command --cluster prod --task t1 --command 'ls -la'",
        "aws ssm send-command --document-name AWS-RunShellScript --parameters 'commands=[\"uptime\"]'",
        "aws ecs execute-command --help --command 'rm -rf /tmp/x'",
        "az vm list",
        "az container exec -g rg1 -n c1 --exec-command 'ls -la'",
        "az aks command invoke -g rg1 -n k1 --command 'kubectl get pods'",
        "az vm run-command invoke -g rg1 -n vm1 --command-id RunShellScript --scripts 'uptime'",
        "az container exec --help --exec-command 'rm -rf /tmp/x'",
        "fab -H prod deploy",
        "fab -H prod -- uptime",
        "fab -l -- rm -rf /tmp/x",
        "fab -lH prod -- rm -rf /tmp/x",
        "fab --help -- rm -rf /tmp/x",
        // Truncated trailing value flags & bare `--`
        "ansible all -a",
        "ansible all -m",
        "ansible --",
        "salt -t",
        "salt --",
        "salt-ssh --roster-file",
        "salt-ssh --",
        "nomad alloc exec -task",
        "nomad alloc exec --",
        "consul exec -node",
        "consul exec --",
        "consul lock -timeout",
        "consul lock service/deploy --",
        "envconsul -prefix",
        "envconsul --",
        "consul-template -exec",
        "consul-template --",
        "aws ecs execute-command --command",
        "aws ssm send-command --parameters",
        "az container exec --exec-command",
        "az vm run-command invoke --scripts",
        "fab -H",
        "fab -H prod --",
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": safe }));
        assert!(
            hit.is_none(),
            "unexpected confirm-gate hit for safe `{safe}`: {hit:?}"
        );
    }
}
