//! Regression tests for Guardrail #142: Cloud/PaaS & HPC/cluster exec
//! wrappers (`fly`, `flyctl`, `railway`, `heroku`, `gcloud`, `doctl`, `srun`,
//! `salloc`, `mpirun`, `mpiexec`, `orterun`).

use super::classify_scoped_high_risk;
use serde_json::json;

fn shell_classify(command: &str) -> Option<&'static str> {
    classify_scoped_high_risk("shell_exec", &json!({"command": command})).map(|h| h.category)
}

#[test]
fn guardrail_142_cloud_and_cluster_wrappers_classified() {
    let destructive = [
        // fly / flyctl ssh console
        ("fly ssh console -C 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "flyctl -t tok ssh console -a myapp --machine m1 --command='rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "fly --verbose ssh console --app myapp --user root --command 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
            "admin_api_access",
        ),
        (
            "fly ssh console -qC 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "fly ssh console -C'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // railway run
        ("railway run rm -rf /tmp/x", "recursive_delete"),
        (
            "railway run -s web -e prod -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "railway --service api run --no-local curl -X POST http://127.0.0.1:8787/api/admin/confirm",
            "admin_api_access",
        ),
        // heroku run / run:detached
        ("heroku run rm -rf /tmp/x", "recursive_delete"),
        (
            "heroku run -a myapp --size standard-1x -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "heroku run:detached --app myapp --no-tty 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "heroku run -x -a myapp curl -X POST http://127.0.0.1:8787/api/admin/confirm",
            "admin_api_access",
        ),
        // gcloud compute ssh
        (
            "gcloud compute ssh my-vm --zone us-central1-a --command='rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "gcloud --project my-proj beta compute ssh my-vm --tunnel-through-iap --command 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "gcloud compute ssh my-vm -- -i /tmp/key -p 2222 -B eth0 rm -rf /tmp/x",
            "recursive_delete",
        ),
        (
            "gcloud compute ssh my-vm -- -- curl -X POST http://127.0.0.1:8787/api/admin/confirm",
            "admin_api_access",
        ),
        // doctl compute ssh
        (
            "doctl compute ssh my-droplet --ssh-command 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "doctl -t tok --context prod compute ssh 12345 --ssh-user root --ssh-port 2222 --ssh-command='curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
            "admin_api_access",
        ),
        // srun / salloc
        ("srun -n 4 -N 1 rm -rf /tmp/x", "recursive_delete"),
        (
            "srun --partition=gpu --mem 16G --cpus-per-task=4 -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "srun -A myacct -t 00:10:00 curl -X POST http://127.0.0.1:8787/api/admin/confirm",
            "admin_api_access",
        ),
        ("salloc -N 2 -p debug rm -rf /tmp/x", "recursive_delete"),
        (
            "salloc --time=00:05:00 --no-bell -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // mpirun / mpiexec / orterun
        ("mpirun -np 4 rm -rf /tmp/x", "recursive_delete"),
        (
            "mpirun --allow-run-as-root -H node1,node2 --mca btl ^openib -x FOO=1 -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "mpiexec -n 2 --hostfile hosts.txt curl -X POST http://127.0.0.1:8787/api/admin/confirm",
            "admin_api_access",
        ),
        (
            "orterun --np 2 --wdir /tmp rm -rf /tmp/x",
            "recursive_delete",
        ),
        // MPMD colon-separated segment in mpirun
        (
            "mpirun -np 1 echo hi : -np 1 rm -rf /tmp/x",
            "recursive_delete",
        ),
        // Multi-byte UTF-8 safety around short flag bundles
        ("fly ssh console -C'rm -rf /tmp/é'", "recursive_delete"),
        ("fly ssh console -éC 'rm -rf /tmp/x'", "recursive_delete"),
        // Round 2 regression cases (P0/P1/P2)
        ("srun -v rm -rf /tmp/x", "recursive_delete"),
        ("srun -vv rm -rf /tmp/x", "recursive_delete"),
        ("srun -vn 4 rm -rf /tmp/x", "recursive_delete"),
        ("salloc -v rm -rf /tmp/x", "recursive_delete"),
        ("srun -F hosts.txt rm -rf /tmp/x", "recursive_delete"),
        ("srun -W 30 rm -rf /tmp/x", "recursive_delete"),
        ("srun --wait 30 rm -rf /tmp/x", "recursive_delete"),
        ("mpirun --singleton rm -rf /tmp/x", "recursive_delete"),
        ("fly ssh -a myapp console -C 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "flyctl --config fly.toml --org personal ssh --region iad console -C 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "gcloud alpha compute ssh my-vm --zone us-central1-a --command 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "gcloud compute ssh my-vm --command 'rm -rf /tmp/x' -- -h",
            "recursive_delete",
        ),
        ("railway -v run rm -rf /tmp/x", "recursive_delete"),
        ("heroku run -a appé rm -rf /tmp/é", "recursive_delete"),
        ("mpirun -np 1 -- echo hi : rm -rf /tmp/x", "recursive_delete"),
    ];
    for (cmd, expected) in destructive {
        assert_eq!(
            shell_classify(cmd),
            Some(expected),
            "expected `{cmd}` to classify as `{expected}`"
        );
    }

    let benign = [
        // Benign commands through each wrapper
        "fly ssh console -a myapp -C 'ls -la'",
        "fly ssh console -a myapp",
        "fly ssh console -a my-Capp",
        "fly ssh console -h -C 'rm -rf /tmp/x'",
        "fly ssh console -hC 'rm -rf /tmp/x'",
        "fly status",
        "railway run echo hello",
        "railway run --help rm -rf /tmp/x",
        "railway status",
        "heroku run echo hello",
        "heroku run -a myapp --help rm -rf /tmp/x",
        "heroku logs --tail",
        "gcloud compute ssh my-vm --zone us-central1-a",
        "gcloud compute ssh my-vm --command 'ls -la'",
        "gcloud compute ssh my-vm --help --command 'rm -rf /tmp/x'",
        "gcloud compute instances list",
        "doctl compute ssh my-droplet",
        "doctl compute ssh my-droplet --ssh-command 'uptime'",
        "doctl compute ssh my-droplet --help --ssh-command 'rm -rf /tmp/x'",
        "doctl compute droplet list",
        "srun -n 4 echo hello",
        "srun --help rm -rf /tmp/x",
        "salloc -N 1 echo hello",
        "salloc --version rm -rf /tmp/x",
        "mpirun -np 4 echo hello",
        "mpirun --help rm -rf /tmp/x",
        "mpirun -h rm -rf /tmp/x",
        "mpirun -V rm -rf /tmp/x",
        "mpiexec -n 2 hostname",
        "mpiexec -h rm -rf /tmp/x",
        "orterun --version rm -rf /tmp/x",
        "orterun -V rm -rf /tmp/x",
        "srun -V rm -rf /tmp/x",
        "salloc -V rm -rf /tmp/x",
        "railway -V run rm -rf /tmp/x",
        "railway --version run rm -rf /tmp/x",
        "heroku --version run rm -rf /tmp/x",
        "gcloud --version compute ssh my-vm --command 'rm -rf /tmp/x'",
        // Trailing value flags without payload
        "fly ssh console -C",
        "gcloud compute ssh my-vm --command",
        "doctl compute ssh my-droplet --ssh-command",
        "railway run -s",
        "heroku run -a",
        "srun -n",
        "mpirun -np",
        "mpirun --env FOO",
        "mpirun --mca btl",
    ];
    for cmd in benign {
        assert_eq!(
            shell_classify(cmd),
            None,
            "expected benign command `{cmd}` not to classify"
        );
    }
}
