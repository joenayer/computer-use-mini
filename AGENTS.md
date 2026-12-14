# AGENTS.md — computer-use-mini (`mini-mcpd` v0.10.18)

## Architecture
- Single native Rust binary (`src/main.rs`, `src/cli.rs`, `src/cli_doctor.rs`) serving Streamable HTTP MCP (`2025-06-18`) over an auto-persisted constant-time secret path while optionally proxying `/mcp` + OAuth endpoints to `OAUTH_UPSTREAM`.
- 21 strict-schema annotated tools across modular subsystems:
  - System (`src/sysinfo_mod.rs`), Shell/PTY (`src/shell/`)
  - Modular Filesystem (`src/fs_ops/{mod,read,edit,search}.rs`)
  - Modular Extension-First + Dual-Profile CDP Browser (`src/browser/{mod,tabs,snapshot,autowait,act,act_steps,inspect,transport,cdp,dom_js,fetch}.rs`, `src/ext_bridge.rs`, `extension/background.js` + `extension/lib/*.js`)
  - Modular Desktop (`src/desktop/`), Modular SaaS Control Center Web UI (`src/admin_ui/`), TUI (`src/tui.rs`)
  - Compound `batch` with `${{steps.<id>.<field>}}` chaining, per-step retries & image hoisting (`src/mcp.rs`, `src/mcp/tool_defs.rs`, `src/mcp_activity.rs`)
- Guardrails, audit log, policy, and telemetry in `src/guard.rs`, `src/guard_audit.rs`, `src/policy/`, and `src/metrics.rs`. Zero `unsafe` code (`unsafe_code = "forbid"`).

## Mandatory Verification Before Committing
```bash
bash scripts/check_guardrails.sh
make verify
make verify-win
```

`make verify` runs `scripts/check_guardrails.sh` first, followed by `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `server.json` & `extension/manifest.json` JSON validation, `bash -n scripts/*.sh`, and `make bench-check`.

## Non-Negotiable Engineering Invariants (Enforced by `scripts/check_guardrails.sh`)
1. **Woodpecker CI Only**: CI lives exclusively in `.woodpecker/ci.yml`. NEVER create `.github/workflows/`.
2. **Zero `unsafe` Rust**: `Cargo.toml` MUST declare `[lints.rust] unsafe_code = "forbid"` and `src/` MUST contain zero raw `unsafe` blocks or items.
3. **Single Version Source of Truth**: All 11 versioned files (`Cargo.toml`, `server.json`, `extension/manifest.json`, docs, and benchmarks) MUST stay synchronized via `scripts/bump_version.sh --check` (enforced by Guardrail #3 and `version_parity_across_manifests`). Never hardcode version strings in `src/admin_ui/` (`/ui`) or CLI output — always use `env!("CARGO_PKG_VERSION")`.
4. **Windows Headless `CREATE_NO_WINDOW` Invariant**: Every Windows-reachable `Command::new(...)` call in `src/` MUST set `CREATE_NO_WINDOW` (`0x0800_0000` / `0x08000000`) via `CommandExt::creation_flags` so Windows background execution and `--gui` never flash a console window. Scheduled Task launchers MUST use `wscript.exe //B //NoLogo` with `SW_HIDE`.
5. **Zero Tracked Build/Log/Secret Clutter**: Never track `dist/`, `logs/`, `target/`, `secrets/`, `policy.json`, `*.pyc`, `*.zip`, `*.tar.gz`, or `*.exe`.
6. **Zero Private Data in Git**: Never commit secret URLs, tokens (`MINI_MCP_SECRET_PATH`, `mcp-url.txt`, `cua.env`), personal home paths, private hostnames, or personal domains. Maintainers may optionally add a gitignored `.guardrails.local.regex` file (or `MINI_MCP_PRIVATE_DENY_REGEX` env var) for private host/domain checks.
7. **Script & Benchmark Hygiene**: All `scripts/*.sh` must pass `bash -n`, `scripts/install.sh` must stay executable, and all `benchmarks/*.py` and `tests/*.py` must pass `python3 -m py_compile`.
8. **`src/` File-Size Ratchet**: All new and split Rust modules (`src/admin_ui/*`, `src/browser/{mod,tabs,snapshot,autowait,act,inspect}.rs`, `src/desktop/*`, `src/main.rs`, `src/cli.rs`, `src/fs_ops/*`) MUST stay `<= 1,000` lines (`src/desktop/mod.rs <= 1,050`), with strict explicit ceilings on remaining pre-split files (`src/policy/`, `src/mcp.rs`, `src/shell/`, `src/browser/cdp.rs`, `src/guard.rs`).
9. **Schema & Browser Discipline**:
   - Keep the tool surface at 21 tools; extend existing tools with additive optional fields and explicit `"type"` on every JSON Schema property.
   - Chrome MV3 `chrome.scripting.executeScript` cannot script `data:` or `about:blank` URLs — always scope `data:` tests to `profile="agent"` (CDP).
   - Headless Linux Chrome launches MUST pass `--password-store=basic` and `--use-mock-keychain` to prevent 25 s KWallet/Keyring D-Bus hangs on `Network.getCookies`.
10. **Live Deployment Safety**: Test live changes against an isolated staging port or run `make e2e-live` immediately after atomic binary swap (`install -m 0755 ... .new && mv -f .new ...`), and reload the unpacked MV3 extension via `mini-mcpd --reload-extension` after bumping `extension/manifest.json`.
11. **Canonical Release Asset Parity & Extension Hygiene**: Release archive names across `scripts/install.sh`, `scripts/install.ps1`, `Makefile`, and `.woodpecker/ci.yml` MUST stay synchronized (Guardrail #11), and `extension/` MUST never hardcode stale version literals (Guardrail #12).
12. **Public OSS Community Standards**: Required community docs (`README.md`, `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `AGENTS.md`, `CLAUDE.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `docs/PRIVACY.md`, issue/PR templates) and `extension/manifest.json` `homepage_url` must remain present with zero private legacy ops scripts tracked (Guardrail #13).
13. **Panic-Free Production Rust**: Zero non-regex production `.unwrap()`/`.expect()` calls (Guardrail #14) and zero production `panic!`/`todo!`/`unimplemented!`/`dbg!` macros (Guardrail #15) across all non-test `src/**/*.rs`.
14. **Chrome Extension JS, Manifest & DOM Safety**: All `extension/**/*.js` and `src/admin_ui/*.js` files must pass `node --check`, every asset referenced in `extension/manifest.json` must exist on disk (Guardrail #16), and `extension/**/*.js` + `src/admin_ui/*.js` must contain zero DOM HTML injection sinks (`innerHTML`, `outerHTML`, `document.write`, Guardrail #17).
