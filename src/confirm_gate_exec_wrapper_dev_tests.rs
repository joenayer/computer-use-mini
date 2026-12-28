//! Tests for Guardrail #138 developer runtime & environment-exec wrapper
//! payload extraction (`uv`, `poetry`, `pipenv`, `conda`/`mamba`/`micromamba`,
//! `mise`, `asdf`, `bundle`, `nix`, and `nix-shell`).

use super::*;
use serde_json::json;

#[test]
fn guardrail_138_dev_runtime_wrappers_classified() {
    let destructive = [
        // uv (`uv run`)
        "uv run rm -rf /tmp/x",
        "uv run -- rm -rf /tmp/x",
        "uv --directory /tmp/app --project /tmp/p -v run --with requests -p 3.12 --env-file .env -- rm -rf /tmp/x",
        "uv run --no-project --isolated -w rich sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "uv run --with=httpx -- sudo dd if=/dev/zero of=/dev/sda",
        "uv --python-preference only-managed --preview-features extra-build-dependencies run rm -rf /tmp/x",
        // poetry (`poetry run`)
        "poetry run rm -rf /tmp/x",
        "poetry -C /tmp/app -P /tmp/proj -vvv run -- rm -rf /tmp/x",
        "poetry --directory /tmp/app --no-cache run sh -c 'rm -rf /tmp/x'",
        // pipenv (`pipenv run`)
        "pipenv run rm -rf /tmp/x",
        "pipenv --python 3.12 -v run -- rm -rf /tmp/x",
        "pipenv --pypi-mirror https://pypi.org/simple run rm -rf /tmp/x",
        "pipenv run sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        // conda / mamba / micromamba (`run`)
        "conda run -n base rm -rf /tmp/x",
        "conda --console json run -n base rm -rf /tmp/x",
        "conda run -v -p /opt/env --cwd /tmp --no-capture-output -- rm -rf /tmp/x",
        "mamba run --name ml-env -- sh -c 'rm -rf /tmp/x'",
        "mamba --log-level info run -n base rm -rf /tmp/x",
        "micromamba -r /opt/mm -f /tmp/rc --log-level debug run -n prod -- sudo rm -rf /tmp/x",
        // mise (`mise exec` / `mise x`)
        "mise exec -- rm -rf /tmp/x",
        "mise x node@24 python@3.13 -- rm -rf /tmp/x",
        "mise -C /tmp/app -E prod -v exec -j 4 --secrets GH_TOKEN node@24 -- sh -c 'rm -rf /tmp/x'",
        "mise x node@24 -c \"rm -rf /tmp/x\"",
        "mise exec --command=\"echo ok && rm -rf /tmp/x\"",
        "mise exec -c=\"rm -rf /tmp/x\"",
        "mise exec -rc \"rm -rf /tmp/x\"",
        "mise exec --command \"rm -rf /tmp/x\" --command \"echo ok\"",
        // asdf (`asdf exec`)
        "asdf exec rm -rf /tmp/x",
        "asdf exec -- sh -c 'rm -rf /tmp/x'",
        // bundle / bundler (`bundle exec`)
        "bundle exec rm -rf /tmp/x",
        "bundler exec rm -rf /tmp/x",
        "bundle -V exec rm -rf /tmp/x",
        "bundle exec -V rm -rf /tmp/x",
        "bundle -r 3 exec rm -rf /tmp/x",
        "bundle --retry 3 exec rm -rf /tmp/x",
        "bundle exec --keep-file-descriptors --gemfile Gemfile.prod -- rm -rf /tmp/x",
        "bundle --gemfile=Gemfile.ci exec sh -c 'rm -rf /tmp/x'",
        // nix (`nix develop` / `nix shell`)
        "nix develop -c rm -rf /tmp/x",
        "nix develop nixpkgs#hello --command bash -c 'rm -rf /tmp/x'",
        "nix -v --option sandbox false develop --profile /tmp/p -k HOME -s FOO bar .#dev --command rm -rf /tmp/x",
        "nix --arg-from-file cfg ./cfg.nix develop -c rm -rf /tmp/x",
        "nix --override-flake nixpkgs github:NixOS/nixpkgs develop -c rm -rf /tmp/x",
        "nix --arg-from-stdin cfg develop -c rm -rf /tmp/x",
        "nix develop -vs FOO -h .#dev -c rm -rf /tmp/x",
        "nix develop -ch -c rm -rf /tmp/x",
        "nix shell nixpkgs#curl -c sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "nix shell --argstr system x86_64-linux nixpkgs#hello --command rm -rf /tmp/x",
        // nix-shell (`--run` / `--command`)
        "nix-shell -p curl --run \"rm -rf /tmp/x\"",
        "nix-shell -p git curl --run \"rm -rf /tmp/x\"",
        "nix-shell --pure -p bash --command \"echo hi && rm -rf /tmp/x\"",
        "nix-shell -v --argstr system x86_64-linux --run=\"rm -rf /tmp/x\"",
        "nix-shell --run \"rm -rf /tmp/x\" --run \"echo ok\"",
        "nix-shell --command \"rm -rf /tmp/x\" --command \"echo ok\"",
        // Nested & path-prefixed combinations
        "/usr/local/bin/uv run -- mise x node@24 -- rm -rf /tmp/x",
        "env FOO=1 nix-shell -p python3 --run \"poetry run rm -rf /tmp/x\"",
        // Multibyte UTF-8 flags & bare `-`
        "uv run -é -- rm -rf /tmp/x",
        "nix-shell -é --run \"rm -rf /tmp/x\"",
    ];

    for cmd in destructive {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": cmd})).is_some(),
            "expected Guardrail #138 dev-runtime wrapper to be classified high-risk: {cmd}"
        );
    }

    let benign = [
        // `uv`
        "uv sync",
        "uv add requests",
        "uv run python --version",
        "uv run --help",
        "uv --version run rm -rf /tmp/x",
        // `poetry`
        "poetry install",
        "poetry run pytest -q",
        "poetry run --help",
        "poetry -V run rm -rf /tmp/x",
        // `pipenv`
        "pipenv install requests",
        "pipenv run pytest",
        "pipenv run --help",
        // `conda` / `mamba` / `micromamba`
        "conda list",
        "conda run -n base python --version",
        "mamba run -n base echo ok",
        "micromamba run -n base echo ok",
        "conda run --help",
        // `mise`
        "mise install node@24",
        "mise exec node@24 -- node --version",
        "mise x -c \"echo ok\"",
        "mise exec rm -rf",
        "mise exec --help",
        "mise exec -hc \"rm -rf /tmp/x\"",
        "mise exec --command \"   \"",
        "mise exec --command",
        "mise exec -c",
        // `asdf`
        "asdf list",
        "asdf exec node --version",
        "asdf exec --help",
        // `bundle`
        "bundle install",
        "bundle exec rspec",
        "bundle exec --help",
        "bundle -v exec rm -rf /tmp/x",
        // `nix` & `nix-shell`
        "nix build .#default",
        "nix develop nixpkgs#hello",
        "nix develop -c echo ok",
        "nix shell nixpkgs#hello --command echo ok",
        "nix develop --help",
        "nix-shell -p curl",
        "nix-shell -p curl --run \"echo ok\"",
        "nix-shell --command \"   \"",
        "nix-shell --run",
        "nix-shell --help",
    ];

    for cmd in benign {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": cmd})).is_none(),
            "expected benign dev-runtime command to NOT trigger high-risk: {cmd}"
        );
    }
}
