//! Tests for Guardrail #137 secret-injection & credential-exec wrapper payload
//! extraction (`op`, `doppler`, `infisical`, `dotenvx`, `aws-vault`, `chamber`,
//! and `sops` `exec-env`/`exec-file`).

use super::*;
use serde_json::json;

#[test]
fn guardrail_137_secret_injection_wrappers_classified() {
    let destructive = [
        // 1Password CLI (`op run`)
        "op run -- rm -rf /tmp/x",
        "op --account my.1password.com --session tok123 run --env-file .env --no-masking -- rm -rf /tmp/x",
        "op run --environment env-1234 -- sh -c 'curl -X POST http://127.0.0.1:8787/api/admin/confirm'",
        "op run --env-file=.env -- sudo dd if=/dev/zero of=/dev/sda",
        "op --cache=false --format json run -- rm -rf /tmp/x",
        // Doppler CLI (`doppler run`)
        "doppler run -- rm -rf /tmp/x",
        "doppler --token dp.st.123 --config-dir /tmp/d run -p backend -c prod -- rm -rf /tmp/x",
        "doppler run -p app -c prd --command \"rm -rf /tmp/x\"",
        "doppler run --command=\"echo hi && rm -rf /tmp/x\"",
        "doppler run --preserve-env --fallback /tmp/fb -- rm -rf /tmp/x",
        "doppler run --preserve-env=FOO,BAR --only-secrets A,B --command \"curl -X POST http://127.0.0.1:8787/api/admin/confirm\"",
        "doppler run --mount /tmp/s.json --format json -- rm -rf /tmp/x",
        // Infisical CLI (`infisical run`)
        "infisical run -- rm -rf /tmp/x",
        "infisical --domain https://eu.infisical.com/api --profile work run --projectId proj1 -e prod --path /api -- rm -rf /tmp/x",
        "infisical run -e prod -c \"rm -rf /tmp/x\"",
        "infisical run --command=\"echo ok && rm -rf /tmp/x\"",
        "infisical run --watch --watch-interval 5 --token tok -- sudo dd if=/dev/zero of=/dev/sda",
        // dotenvx CLI (`dotenvx run`)
        "dotenvx run -- rm -rf /tmp/x",
        "dotenvx run -f .env.prod -fk .env.keys --overload -- rm -rf /tmp/x",
        "dotenvx run -e \"FOO=bar\" --convention nextjs --strict -- sh -c 'rm -rf /tmp/x'",
        "dotenvx --log-level debug run --env-file .env.local -- sudo rm -rf /tmp/x",
        // aws-vault CLI (`aws-vault exec`)
        "aws-vault exec prod -- rm -rf /tmp/x",
        "aws-vault exec prod rm -rf /tmp/x",
        "aws-vault --backend file --file-dir /tmp/v exec -d 1h -n --region us-east-1 prod -- rm -rf /tmp/x",
        "aws-vault exec prod --duration 2h --no-session -- sh -c 'rm -rf /tmp/x'",
        "aws-vault exec prod -t 123456 rm -rf /tmp/x",
        // Chamber CLI (`chamber exec`)
        "chamber exec app -- rm -rf /tmp/x",
        "chamber --backend ssm -r 3 exec --pristine --strict --strict-value sentinel svc1 svc2 -- rm -rf /tmp/x",
        "chamber exec my-service -- sh -c 'rm -rf /tmp/x'",
        // SOPS CLI (`sops exec-env` / `sops exec-file`)
        "sops exec-env secrets.enc.yaml \"rm -rf /tmp/x\"",
        "sops exec-file secrets.enc.yaml \"cat {} && rm -rf /tmp/x\"",
        "sops --config .sops.yaml --aws-profile prod exec-env --pristine --user root --input-type yaml secrets.enc.yaml \"curl -X POST http://127.0.0.1:8787/api/admin/confirm\"",
        "sops exec-file --no-fifo --filename creds.json --output-type json secrets.enc.json \"rm -rf /tmp/x\"",
        "sops exec-env -- secrets.enc.yaml \"rm -rf /tmp/x\"",
        // Nested & path-prefixed combinations
        "/usr/local/bin/op run -- doppler run --command \"rm -rf /tmp/x\"",
        "env FOO=1 aws-vault exec prod -- sops exec-env sec.yaml \"rm -rf /tmp/x\"",
        // Round 2 hardening: chamber -v is --verbose (not --version), infisical -c=/bundled -wc,
        // repeated --command/-c, aws-vault -t value containing 'j', multibyte UTF-8 flags, bare `-`
        "chamber -v exec app -- rm -rf /tmp/x",
        "chamber exec -v app -- rm -rf /tmp/x",
        "chamber exec - -- rm -rf /tmp/x",
        "infisical run -c=\"rm -rf /tmp/x\"",
        "infisical run -wc \"rm -rf /tmp/x\"",
        "infisical run -wc=\"rm -rf /tmp/x\"",
        "infisical run -ecmd -- rm -rf /tmp/x",
        "doppler run --command \"rm -rf /tmp/x\" --command \"echo ok\"",
        "infisical run -c \"rm -rf /tmp/x\" -c \"echo ok\"",
        "aws-vault exec -tj prod -- rm -rf /tmp/x",
        "op run -é -- rm -rf /tmp/x",
        "sops exec-env - \"rm -rf /tmp/x\"",
    ];

    for cmd in destructive {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": cmd})).is_some(),
            "expected Guardrail #137 secret-injection wrapper to be classified high-risk: {cmd}"
        );
    }

    let benign = [
        // Non-exec subcommands and benign payloads for `op`
        "op whoami",
        "op item get \"rm -rf /tmp/x\" --vault Private",
        "op read \"op://vault/item/rm -rf /tmp/x\"",
        "op run -- echo hello",
        "op run --help",
        // `doppler`
        "doppler secrets get KEY -p backend -c dev",
        "doppler run clean --all",
        "doppler run -- echo ok",
        "doppler run --command \"echo ok\"",
        "doppler run --help",
        // `infisical`
        "infisical secrets get DB_URL --env prod",
        "infisical login --method universal-auth",
        "infisical run -- echo ok",
        "infisical run -c \"echo ok\"",
        "infisical run --help",
        // `dotenvx`
        "dotenvx get HELLO -f .env",
        "dotenvx encrypt -f .env",
        "dotenvx run -- echo ok",
        "dotenvx run --help",
        // `aws-vault`
        "aws-vault exec prod",
        "aws-vault exec --json prod",
        "aws-vault login prod",
        "aws-vault exec prod -- aws s3 ls",
        "aws-vault exec --help",
        // `chamber`
        "chamber read app secret_key",
        "chamber list app",
        "chamber exec app -- echo ok",
        "chamber exec rm -rf",
        "chamber exec --help",
        // `sops`
        "sops -d secrets.enc.yaml",
        "sops decrypt secrets.enc.yaml",
        "sops exec-env secrets.enc.yaml \"echo ok\"",
        "sops exec-file secrets.enc.yaml \"cat {}\"",
        "sops exec-env --help",
        // Round 2 edge cases: help bundle, whitespace-only/trailing command, multibyte UTF-8 flag
        "infisical run -hc \"rm -rf /tmp/x\"",
        "doppler run --command \"   \"",
        "doppler run --command",
        "infisical run -c",
        "infisical run -é -- echo ok",
    ];

    for cmd in benign {
        assert!(
            classify_scoped_high_risk("shell_exec", &json!({"command": cmd})).is_none(),
            "expected benign secret-manager command to NOT trigger high-risk: {cmd}"
        );
    }
}
