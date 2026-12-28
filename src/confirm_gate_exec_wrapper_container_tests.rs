//! Tests for Guardrail #139 container, Kubernetes & VM exec wrapper payload
//! extraction (`docker`, `podman`, `nerdctl`, `docker-compose`, `podman-compose`,
//! `kubectl`, `oc`, `incus`, `lxc`, `distrobox`, `distrobox-enter`, `toolbox`).

use super::*;
use serde_json::json;

#[test]
fn guardrail_139_container_k8s_vm_wrappers_classified() {
    let destructive = [
        // docker / podman / nerdctl (`exec` & `container exec`)
        "docker exec my-app rm -rf /tmp/x",
        "docker exec -it -u root -w /app -e FOO=1 my-app sh -c 'rm -rf /tmp/x'",
        "docker -H unix:///var/run/docker.sock -c prod -l debug container exec -i --env-file .env web rm -rf /tmp/x",
        "docker exec -- my-app sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "podman --connection prod exec -it --preserve-fds 2 web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "nerdctl -n k8s.io exec -u 0 api sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        // docker compose / docker-compose / podman-compose (`exec` & `run`)
        "docker compose exec web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker compose -f compose.yml -p prod exec -T -u root --index 1 web sh -c 'rm -rf /tmp/x'",
        "docker compose run --rm -v /tmp:/mnt -e A=1 web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker-compose -f compose.yml exec -T api rm -rf /tmp/x",
        "docker-compose run --rm -v /data:/data --entrypoint /bin/sh api -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "podman-compose exec web sudo rm -rf /tmp/x",
        // kubectl / oc (`exec`)
        "kubectl exec my-pod -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "kubectl -n prod --context gke -v 4 exec -it -c app deploy/web -- sh -c 'rm -rf /tmp/x'",
        "kubectl exec -f pod.yaml -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "kubectl exec my-pod sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "oc -n staging exec pod/api -c main -- sudo dd if=/dev/zero of=/dev/sda",
        // incus / lxc (`exec`)
        "incus exec my-vm -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "incus --project prod -v exec my-vm --cwd /tmp --user 0 --env FOO=1 -- sh -c 'rm -rf /tmp/x'",
        "incus exec c1 sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "lxc exec my-ct -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        // distrobox / distrobox-enter
        "distrobox enter dev -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "distrobox enter -n dev -a '--env A=1' -- sh -c 'rm -rf /tmp/x'",
        "distrobox-enter -n dev -e sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "distrobox -v enter --name fedora -- sudo rm -rf /tmp/x",
        // toolbox (`run`)
        "toolbox run sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "toolbox -v --log-level debug run -c dev -d fedora -r 41 -- sh -c 'rm -rf /tmp/x'",
        "toolbox run --preserve-fds 2 --container work sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        // Nested & path-prefixed
        "/usr/bin/docker exec app kubectl exec pod/db -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "env KUBECONFIG=/tmp/k kubectl exec -it pod/web -- rm -rf /tmp/x",
        // Multibyte UTF-8 flags
        "docker exec -é my-app sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "kubectl exec -é my-pod -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        // Round 2 regressions: podman --cidfile/-l/--latest, persistent globals, --platform, --entrypoint=, kubectl/oc flags, bundled -e, toolbox globals
        "podman exec -l sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "podman exec --latest -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "podman exec --cidfile /tmp/c.cid sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "podman exec --cidfile=/tmp/c.cid sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "podman exec -lt sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker container -H unix:///var/run/docker.sock exec web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker exec --context prod web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker compose exec -f compose.yml web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker compose run --platform linux/amd64 web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker compose run --entrypoint=/bin/sh web -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker compose run --entrypoint /bin/sh -- web -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "kubectl --proxy-url http://127.0.0.1:8080 --kuberc /tmp/rc exec my-pod -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "kubectl exec -itf pod.yaml sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "kubectl exec -cf my-pod sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "oc --loglevel 4 exec pod/web -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "distrobox-enter -n dev -Te sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "toolbox run --log-level debug --log-file /tmp/tb.log -c dev sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
    ];

    for cmd in destructive {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": cmd})).is_some(),
            "expected Guardrail #139 container/k8s/vm wrapper to be classified high-risk: {cmd}"
        );
    }

    let benign = [
        // docker / podman / nerdctl
        "docker ps",
        "docker images",
        "docker exec my-app ls -la",
        "docker exec -it my-app bash",
        "docker exec --help",
        "docker -v exec my-app sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "docker compose ps",
        "docker compose exec web pytest -q",
        "docker compose run --rm -v /tmp:/mnt web",
        "docker compose run --rm --entrypoint /bin/sh web",
        "docker compose run --rm web pytest",
        "docker compose exec --help",
        "docker-compose up -d",
        "docker-compose -v exec web sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "podman ps",
        "nerdctl ps",
        // kubectl / oc
        "kubectl get pods",
        "kubectl exec my-pod -- ls -la",
        "kubectl exec --help",
        "kubectl exec my-pod",
        "oc status",
        // incus / lxc
        "incus list",
        "incus exec my-vm -- uptime",
        "incus exec --help",
        "lxc list",
        // distrobox / toolbox
        "distrobox list",
        "distrobox enter dev",
        "distrobox enter dev -- ls -la",
        "distrobox enter --help",
        "distrobox -V enter dev -- rm -rf /tmp/x",
        "toolbox list",
        "toolbox enter dev",
        "toolbox run -c dev uptime",
        "toolbox run --help",
        // Boundary & malformed edge cases (bare commands, trailing flags / `--`, `-`)
        "docker",
        "podman",
        "kubectl",
        "incus",
        "distrobox",
        "toolbox",
        "docker exec -u",
        "docker exec --",
        "docker exec - ls",
        "podman exec -l ls",
        "docker compose run --entrypoint",
        "docker compose run --entrypoint /bin/sh",
        "kubectl exec -c",
        "kubectl exec --",
        "distrobox-enter -n",
        "distrobox-enter --",
        "toolbox run -c",
        "toolbox run --",
    ];

    for cmd in benign {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": cmd})).is_none(),
            "expected benign container/k8s/vm command to NOT trigger high-risk: {cmd}"
        );
    }
}
