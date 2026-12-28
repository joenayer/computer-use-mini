//! Regression tests for Guardrail #145: Parallel, watcher, benchmark & Procfile exec wrappers
//! (`parallel`, `fd`, `fdfind`, `hyperfine`, `nodemon`, `reflex`, `cargo-watch`,
//! `concurrently`, `chokidar`, `foreman`, `overmind`, `honcho`).

use serde_json::json;

use super::classify_scoped_high_risk;

#[test]
fn guardrail_145_parallel_watcher_benchmark_and_runner_wrappers_classified() {
    for (cmd, expected_cat) in [
        // GNU parallel
        ("parallel 'rm -rf {}' ::: /tmp/x", "recursive_delete"),
        ("parallel -v 'rm -rf {}' ::: /tmp/x", "recursive_delete"),
        ("parallel ::: 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "parallel -j 4 ::: 'echo ok' 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "parallel sh -c ::: 'echo ok' 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "parallel sh -c '{}' ::: 'echo ok' 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        ("parallel -- ::: 'rm -rf /tmp/x'", "recursive_delete"),
        ("parallel -j 4 rm -rf ::: /tmp/x /tmp/y", "recursive_delete"),
        (
            "parallel --jobs=2 --tagstring '[{}]' -- chmod -R 777 /tmp/x ::: 1",
            "recursive_permission_change",
        ),
        (
            "parallel --nonall -S host1,host2 'git reset --hard'",
            "git_reset_hard",
        ),
        (
            "/usr/bin/parallel -j 2 \"sh -c 'rm -rf /tmp/x'\" ::: 1",
            "recursive_delete",
        ),
        // fd / fdfind (-x/--exec and -X/--exec-batch, value flags & bundled short flags)
        ("fd -e log -x rm -rf {}", "recursive_delete"),
        ("fd -E -V -x rm -rf {}", "recursive_delete"),
        ("fd -o -V -x rm -rf {}", "recursive_delete"),
        ("fd -Hx rm -rf {}", "recursive_delete"),
        (
            "fd --hidden --exec chmod -R 777 {} ';'",
            "recursive_permission_change",
        ),
        ("fdfind -t d -X rm -rf", "recursive_delete"),
        (
            "fd . /tmp --exec-batch sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // hyperfine (positional cmds + --prepare/-p/--cleanup/-c/--setup/-s/--conclude)
        ("hyperfine 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "hyperfine -w 3 --runs 5 'echo ok' 'chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "hyperfine --prepare 'rm -rf /tmp/x' 'echo ok'",
            "recursive_delete",
        ),
        (
            "hyperfine -p 'git reset --hard' 'echo ok'",
            "git_reset_hard",
        ),
        (
            "hyperfine --cleanup='rm -rf /tmp/x' 'echo ok'",
            "recursive_delete",
        ),
        (
            "hyperfine --setup \"sh -c 'rm -rf /tmp/x'\" 'echo ok'",
            "recursive_delete",
        ),
        (
            "hyperfine --conclude 'chmod -R 777 /tmp/x' 'echo ok'",
            "recursive_permission_change",
        ),
        // nodemon (-x/--exec)
        ("nodemon -w src -x 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "nodemon --watch src --exec='chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "nodemon --exec \"bash -c 'rm -rf /tmp/x'\"",
            "recursive_delete",
        ),
        // reflex (Go flags + -- <cmd...> or positional <cmd...>)
        ("reflex -r '\\.rs$' -- rm -rf /tmp/x", "recursive_delete"),
        (
            "reflex -g '*.txt' -d none chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        (
            "reflex --regex='.*' -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // cargo-watch (-s/--shell and -- <cmd...>, including -v verbose)
        ("cargo-watch -s 'rm -rf /tmp/x'", "recursive_delete"),
        ("cargo-watch -v -s 'rm -rf /tmp/x'", "recursive_delete"),
        ("cargo-watch -v -- rm -rf /tmp/x", "recursive_delete"),
        (
            "cargo-watch -w src --shell='chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "cargo-watch -q -c -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        ("cargo-watch -- rm -rf /tmp/x", "recursive_delete"),
        // concurrently (positional shell cmds)
        ("concurrently 'echo ok' 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "concurrently -n a,b -c red,blue 'echo 1' 'chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "concurrently --kill-others -- \"sh -c 'git reset --hard'\"",
            "git_reset_hard",
        ),
        // chokidar (-c/--command)
        (
            "chokidar 'src/**/*.ts' -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "chokidar 'src/**' --command='chmod -R 777 /tmp/x'",
            "recursive_permission_change",
        ),
        (
            "chokidar '.' -c \"bash -c 'rm -rf /tmp/x'\"",
            "recursive_delete",
        ),
        // foreman / overmind / honcho (run subcommand)
        ("foreman run rm -rf /tmp/x", "recursive_delete"),
        (
            "foreman run -e .env.prod -- chmod -R 777 /tmp/x",
            "recursive_permission_change",
        ),
        ("overmind run -- sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("honcho -e .env run rm -rf /tmp/x", "recursive_delete"),
        (
            "honcho run --env=.env.local git reset --hard",
            "git_reset_hard",
        ),
    ] {
        let hit = classify_scoped_high_risk("shell_exec", &json!({ "command": cmd }))
            .unwrap_or_else(|| panic!("expected confirm-gate hit for `{cmd}`"));
        assert_eq!(hit.category, expected_cat, "wrong category for `{cmd}`");
    }

    for safe in [
        // Safe commands, non-exec modes, help/version/dry-run
        "parallel 'echo {}' ::: a b c",
        "parallel echo {} ::: 'rm -rf /tmp/x'",
        "parallel --dry-run 'rm -rf {}' ::: /tmp/x",
        "parallel --help 'rm -rf /tmp/x'",
        "parallel -V 'rm -rf {}' ::: /tmp/x",
        "parallel --version 'rm -rf /tmp/x'",
        "parallel --",
        "fd 'rm -rf /tmp/x' /tmp",
        "fd -e rs -x echo {}",
        "fd -h -x rm -rf {}",
        "fd --help -x rm -rf {}",
        "fd --",
        "fdfind -h -X rm -rf",
        "fdfind --",
        "fdfind --version -X rm -rf",
        "hyperfine 'echo ok' 'true'",
        "hyperfine --parameter-list=x a,b 'echo {x}'",
        "hyperfine --parameter-scan=x 1 3 'echo {x}'",
        "hyperfine --help 'rm -rf /tmp/x'",
        "hyperfine -V 'rm -rf /tmp/x'",
        "hyperfine --version 'rm -rf /tmp/x'",
        "hyperfine --",
        "nodemon index.js",
        "nodemon -x 'npm test'",
        "nodemon -v -x 'rm -rf /tmp/x'",
        "nodemon --help -x 'rm -rf /tmp/x'",
        "nodemon --version -x 'rm -rf /tmp/x'",
        "nodemon --",
        "reflex -r '\\.rs$' -- cargo test",
        "reflex -h -- rm -rf /tmp/x",
        "reflex --",
        "cargo-watch -x test",
        "cargo-watch -s 'cargo check'",
        "cargo-watch -V -s 'rm -rf /tmp/x'",
        "cargo-watch --help -s 'rm -rf /tmp/x'",
        "cargo-watch --version -- rm -rf /tmp/x",
        "cargo-watch --",
        "concurrently 'npm run dev' 'npm run watch'",
        "concurrently -v 'rm -rf /tmp/x'",
        "concurrently --help 'rm -rf /tmp/x'",
        "concurrently --version 'rm -rf /tmp/x'",
        "concurrently --",
        "chokidar 'src/**' -c 'npm test'",
        "chokidar -v -c 'rm -rf /tmp/x'",
        "chokidar --help -c 'rm -rf /tmp/x'",
        "chokidar --version -c 'rm -rf /tmp/x'",
        "chokidar --",
        "foreman start",
        "foreman check",
        "foreman run echo ok",
        "foreman run --",
        "foreman --help run rm -rf /tmp/x",
        "overmind start",
        "overmind status",
        "overmind run -- echo ok",
        "overmind run --",
        "overmind --help run rm -rf /tmp/x",
        "honcho start",
        "honcho run echo ok",
        "honcho run --",
        "honcho --help run rm -rf /tmp/x",
        // Truncated trailing value flags
        "parallel -j",
        "fd -x",
        "fdfind -X",
        "nodemon -x",
        "chokidar 'src/**' -c",
        "cargo-watch -s",
        "hyperfine --prepare",
        "hyperfine --parameter-list",
        "hyperfine --parameter-scan",
        "reflex -r",
        "concurrently -n",
        "foreman run -e",
        "overmind run -s",
        "honcho -e",
    ] {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({ "command": safe })).is_none(),
            "unexpected confirm-gate hit for safe command `{safe}`"
        );
    }
}
