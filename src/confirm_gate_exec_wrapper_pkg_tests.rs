//! Guardrail #141 tests: JS/TS package-runner & toolchain version-manager exec
//! wrappers (`volta`, `fnm`, `nvm`, `pyenv`, `rbenv`, `proto`, `npm`, `npx`,
//! `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`).

use super::classify_scoped_high_risk;
use serde_json::json;

fn shell_classify(command: &str) -> Option<&'static str> {
    classify_scoped_high_risk("shell_exec", &json!({"command": command})).map(|h| h.category)
}

#[test]
fn guardrail_141_pkg_and_version_manager_wrappers_classified() {
    let destructive = [
        // volta run
        ("volta run rm -rf /tmp/x", "recursive_delete"),
        (
            "volta --verbose run --node 20 --npm 10 --env FOO=bar -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "volta run --node=20 --bundled-npm --no-yarn curl -X POST http://127.0.0.1:8787/api/admin/confirm",
            "admin_api_access",
        ),
        // fnm exec
        ("fnm exec --using=20 -- rm -rf /tmp/x", "recursive_delete"),
        (
            "fnm --fnm-dir /opt/fnm --arch x64 exec --using 22 --version-file-strategy recursive sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "fnm exec --resolve-engines=false --corepack-enabled curl -X POST http://127.0.0.1:8787/api/admin/confirm",
            "admin_api_access",
        ),
        // nvm exec
        ("nvm exec 20 rm -rf /tmp/x", "recursive_delete"),
        ("nvm exec --silent v20.11.0 sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("nvm exec --lts=iron rm -rf /tmp/x", "recursive_delete"),
        ("nvm exec --lts -- rm -rf /tmp/x", "recursive_delete"),
        ("nvm exec rm -rf /tmp/x", "recursive_delete"),
        // pyenv exec & rbenv exec
        ("pyenv exec rm -rf /tmp/x", "recursive_delete"),
        (
            "pyenv exec sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
            "admin_api_access",
        ),
        ("rbenv exec rm -rf /tmp/x", "recursive_delete"),
        ("rbenv exec -- rm -rf /tmp/x", "recursive_delete"),
        // proto exec & proto run
        ("proto exec -- rm -rf /tmp/x", "recursive_delete"),
        (
            "proto --log debug exec --tools-from-config --on-missing auto -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "proto run node 20 -- -e \"fetch('http://127.0.0.1:8787/api/admin/confirm')\"",
            "admin_api_access",
        ),
        (
            "proto run sh -- -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        // npm exec / npm x
        ("npm exec -- rm -rf /tmp/x", "recursive_delete"),
        ("npm x -y -- rm -rf /tmp/x", "recursive_delete"),
        (
            "npm --prefix /tmp exec --package foo -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "npm exec --yes --call='curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
            "admin_api_access",
        ),
        // npm exec -p is boolean --parseable (NOT --package), so next arg is the command
        ("npm exec -p rm -rf /tmp/x", "recursive_delete"),
        ("npm -L project exec -- rm -rf /tmp/x", "recursive_delete"),
        (
            "npm --proxy http://127.0.0.1:8080 --node-options --max-old-space-size=4096 exec -- rm -rf /tmp/x",
            "recursive_delete",
        ),
        // npx
        ("npx -y rm -rf /tmp/x", "recursive_delete"),
        ("npx --yes -p typescript -- sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("npx -yp typescript rm -rf /tmp/x", "recursive_delete"),
        ("npx -L project rm -rf /tmp/x", "recursive_delete"),
        ("npx -ptypescript rm -rf /tmp/x", "recursive_delete"),
        ("npx -C/tmp rm -rf /tmp/x", "recursive_delete"),
        ("npx -c'rm -rf /tmp/x'", "recursive_delete"),
        ("npx -éc 'rm -rf /tmp/x'", "recursive_delete"),
        ("npx -c'rm -rf /tmp/é'", "recursive_delete"),
        ("npx -c 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "npx -y --call 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
            "admin_api_access",
        ),
        // pnpm exec / pnpm dlx / pnpx
        ("pnpm exec rm -rf /tmp/x", "recursive_delete"),
        ("pnpm -r exec rm -rf /tmp/x", "recursive_delete"),
        ("pnpm -C /tmp --filter app -rc exec 'rm -rf /tmp/x'", "recursive_delete"),
        ("pnpm exec -c 'rm -rf /tmp/x'", "recursive_delete"),
        ("pnpm exec --shell-mode 'rm -rf /tmp/x'", "recursive_delete"),
        ("pnpm exec -r --filter app rm -rf /tmp/x", "recursive_delete"),
        (
            "pnpm --package cowsay -c dlx 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "pnpm dlx --package typescript -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        ("pnpx --package typescript rm -rf /tmp/x", "recursive_delete"),
        ("pnpx -c 'rm -rf /tmp/x'", "recursive_delete"),
        // yarn exec / yarn dlx
        ("yarn exec rm -rf /tmp/x", "recursive_delete"),
        ("yarn --cwd /tmp exec -- sh -c 'rm -rf /tmp/x'", "recursive_delete"),
        (
            "yarn dlx -q -p typescript -- sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        (
            "yarn dlx --package=typescript rm -rf /tmp/x",
            "recursive_delete",
        ),
        // bun x / bunx
        ("bun x --bun rm -rf /tmp/x", "recursive_delete"),
        ("bun --require ./x.js x rm -rf /tmp/x", "recursive_delete"),
        ("bun -p 3000 --console-depth 4 x rm -rf /tmp/x", "recursive_delete"),
        (
            "bun --cwd /tmp x -p typescript sh -c 'rm -rf /tmp/x'",
            "recursive_delete",
        ),
        ("bunx --bun -p typescript rm -rf /tmp/x", "recursive_delete"),
        ("bunx --minimum-release-age 86400 rm -rf /tmp/x", "recursive_delete"),
        (
            "bunx --no-install -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
            "admin_api_access",
        ),
    ];

    for (cmd, expected) in destructive {
        assert_eq!(
            shell_classify(cmd),
            Some(expected),
            "expected `{cmd}` to classify as {expected}"
        );
    }

    let benign = [
        "volta run node --version",
        "volta install node@20",
        "volta run --help rm -rf /tmp/x",
        "volta --version",
        "fnm exec --using=20 -- node -v",
        "fnm use 20",
        "fnm exec -h rm -rf /tmp/x",
        "fnm -V",
        "nvm exec 20 node -v",
        "nvm use 20",
        "nvm exec --help rm -rf /tmp/x",
        "pyenv exec python --version",
        "pyenv versions",
        "pyenv exec --help rm -rf /tmp/x",
        "rbenv exec ruby --version",
        "rbenv versions",
        "rbenv exec -h rm -rf /tmp/x",
        "proto exec -- node -v",
        "proto install node 20",
        "proto exec --help rm -rf /tmp/x",
        "npm exec -- tsc --version",
        "npm install lodash",
        "npm exec -h rm -rf /tmp/x",
        "npm exec -yv rm -rf /tmp/x",
        "npx -y cowsay hello",
        "npx -p rm echo safe",
        "npx --help rm -rf /tmp/x",
        "npx -yh rm -rf /tmp/x",
        "pnpm exec jest --version",
        "pnpm install",
        "pnpm -h exec rm -rf /tmp/x",
        "pnpm exec --help rm -rf /tmp/x",
        "pnpm -- exec rm -rf /tmp/x",
        "pnpx cowsay hello",
        "yarn exec jest --version",
        "yarn dlx -q -p rm echo safe",
        "yarn install",
        "bun x cowsay hello",
        "bunx -p rm echo safe",
        "bunx --help rm -rf /tmp/x",
        // Degenerate / boundary forms (must never panic)
        "volta run",
        "volta run -",
        "fnm exec --using",
        "nvm exec",
        "nvm exec -- 20 rm -rf /tmp/x",
        "pyenv exec",
        "rbenv exec",
        "proto exec",
        "proto run",
        "npm exec -c",
        "npx -p",
        "npx -",
        "pnpm exec",
        "pnpm exec -",
        "pnpx --package",
        "yarn dlx -p",
        "bunx -p",
        "bunx -c",
        "bun x",
    ];

    for cmd in benign {
        assert_eq!(
            shell_classify(cmd),
            None,
            "expected benign command `{cmd}` not to be flagged"
        );
    }
}
