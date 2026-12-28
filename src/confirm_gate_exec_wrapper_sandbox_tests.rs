//! Regression tests for Guardrail #146: Sandbox, multiplexer, task-queue & moreutils exec wrappers
//! (`systemd-nspawn`, `machinectl`, `jexec`, `flatpak`, `zellij`, `byobu`,
//! `pueue`, `ts`, `tsp`, `nq`, `mispipe`, `pee`, `expect`).

use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_146_sandbox_mux_queue_and_moreutils_wrappers_classified() {
    for (cmd, expected_cat) in [
        // systemd-nspawn
        (
            "systemd-nspawn -D /srv/ch rm -rf /tmp/x",
            "recursive_delete",
        ),
        (
            "systemd-nspawn --directory=/srv/ch -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        (
            "/usr/bin/systemd-nspawn -M box sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // jexec (FreeBSD jail exec)
        ("jexec webjail rm -rf /tmp/x", "recursive_delete"),
        (
            "jexec -u root webjail chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        ("jexec -- webjail git reset --hard", "git_reset_hard"),
        (
            "jexec -d /tmp webjail -- rm -rf /tmp/x",
            "recursive_delete",
        ),
        // machinectl shell
        (
            "machinectl shell root@box rm -rf /tmp/x",
            "recursive_delete",
        ),
        (
            "machinectl -E FOO=1 shell .host -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        (
            "machinectl --uid=root shell box sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // flatpak run --command
        (
            "flatpak run --command=sh org.example.App -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "flatpak --user run --command='rm -rf /tmp/x' org.example.App",
            "recursive_delete",
        ),
        (
            "flatpak -v run --command chmod org.example.App -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        (
            "flatpak run --parent-expose-pids --command=sh org.example.App -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "flatpak run --parent-share-pids --nosocket x11 --command=sh org.example.App -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // zellij run / r
        ("zellij run -- rm -rf /tmp/x", "recursive_delete"),
        ("zellij -d run -- rm -rf /tmp/x", "recursive_delete"),
        (
            "zellij -s dev run -f --cwd /tmp -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        ("zellij r -- sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        // byobu / byobu-tmux / byobu-screen
        ("byobu new-session -d 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "byobu-tmux split-window -v -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        ("byobu-screen -- rm -rf /tmp/x", "recursive_delete"),
        (
            "byobu-tmux -v new-session -d 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "byobu run-shell 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "byobu-tmux respawn-pane -k 'chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        // pueue add
        ("pueue add -- rm -rf /tmp/x", "recursive_delete"),
        (
            "pueue -v add -w /tmp -g default -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        ("pueue add 'rm -rf /tmp/x'", "recursive_delete"),
        // ts / tsp (Task Spooler)
        ("ts rm -rf /tmp/x", "recursive_delete"),
        (
            "tsp -L build -n -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        ("ts -f sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        // nq (command queue)
        ("nq rm -rf /tmp/x", "recursive_delete"),
        (
            "nq -c -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        // mispipe (moreutils)
        ("mispipe 'echo ok' 'rm -rf /tmp/x'", "recursive_delete"),
        ("mispipe 'rm -rf /tmp/x' 'cat'", "recursive_delete"),
        // pee (moreutils)
        ("pee 'cat >/dev/null' 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "pee --ignore-sigpipe -- 'chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        // expect -c
        ("expect -c 'spawn rm -rf /tmp/x'", "recursive_delete"),
        (
            "expect -c 'set a 1; exec chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        ("expect -d -c 'system git reset --hard'", "git_reset_hard"),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected confirm-gate hit for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }

    for safe in [
        // Safe commands, non-exec modes, help/version
        "systemd-nspawn -D /srv/ch echo ok",
        "systemd-nspawn --help rm -rf /tmp/x",
        "systemd-nspawn --version rm -rf /tmp/x",
        "systemd-nspawn --",
        "jexec webjail echo ok",
        "jexec webjail",
        "jexec --help webjail rm -rf /tmp/x",
        "jexec --version webjail rm -rf /tmp/x",
        "jexec --",
        "machinectl list",
        "machinectl shell root@box echo ok",
        "machinectl --help shell root@box rm -rf /tmp/x",
        "machinectl --version shell root@box rm -rf /tmp/x",
        "machinectl shell --",
        "flatpak list",
        "flatpak run org.example.App --help",
        "flatpak run --command=echo org.example.App 'rm -rf /tmp/x'",
        "flatpak --version run --command=sh org.example.App -c 'rm -rf /tmp/x'",
        "flatpak --help run --command=sh org.example.App -c 'rm -rf /tmp/x'",
        "flatpak run --",
        "zellij list-sessions",
        "zellij run -- echo ok",
        "zellij -V run -- rm -rf /tmp/x",
        "zellij --help run -- rm -rf /tmp/x",
        "zellij run --",
        "byobu attach -t work",
        "byobu ls",
        "byobu new-session -d 'echo ok'",
        "byobu -V new-session -d 'rm -rf /tmp/x'",
        "byobu-screen -v new-session -d 'rm -rf /tmp/x'",
        "byobu --help new-session -d 'rm -rf /tmp/x'",
        "byobu --",
        "pueue status",
        "pueue add -- echo ok",
        "pueue -V add -- rm -rf /tmp/x",
        "pueue --help add -- rm -rf /tmp/x",
        "pueue add --",
        "ts -l",
        "ts -V rm -rf /tmp/x",
        "ts -h rm -rf /tmp/x",
        "ts echo ok",
        "tsp --",
        "nq -q",
        "nq echo ok",
        "nq --help rm -rf /tmp/x",
        "nq --version rm -rf /tmp/x",
        "nq --",
        "mispipe 'echo ok' 'cat'",
        "mispipe --help 'rm -rf /tmp/x' 'cat'",
        "mispipe --",
        "pee 'cat' 'wc -l'",
        "pee --help 'rm -rf /tmp/x'",
        "pee --version 'rm -rf /tmp/x'",
        "pee --",
        "expect -c 'send \"hello\\r\"'",
        "expect -v -c 'spawn rm -rf /tmp/x'",
        "expect --help -c 'spawn rm -rf /tmp/x'",
        "expect --",
        // Truncated trailing value flags
        "systemd-nspawn -D",
        "jexec -u",
        "machinectl -E",
        "flatpak run --command",
        "zellij run --cwd",
        "byobu new-session -s",
        "pueue add -w",
        "ts -L",
        "nq -f",
        "expect -c",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({ "command": safe })).is_none(),
            "unexpected confirm-gate hit for safe command `{safe}`"
        );
    }
}
