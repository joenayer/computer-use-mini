# AGENTS.md — computer-use-mini (`mini-mcpd` v0.10.27)

## Mandatory Pre-Work Read
Before starting any task, read `AGENTS.md`, [`CONSTRAINTS.md`](CONSTRAINTS.md), and [`ENDSTATE.md`](ENDSTATE.md) (ordered strictly by priority—tackle the highest-priority unchecked `- [ ]` item in `ENDSTATE.md` first).

## Architecture
- **Granular GTM Checklist**: See [docs/GTM_ENDSTATE.md](docs/GTM_ENDSTATE.md) for the full ROI-ordered distribution, registry, awesome-list, community, and newsletter checklist.
- **GTM End-State & Quality Contract**: See [ENDSTATE.md](ENDSTATE.md) for the prioritized 10,000-star distribution roadmap and [CONSTRAINTS.md](CONSTRAINTS.md) for the codified quality contract.
- Single native Rust binary (`src/main.rs`, `src/cli.rs`, `src/cli_doctor.rs`) serving Streamable HTTP MCP (`2025-06-18`) over an auto-persisted constant-time secret path while optionally proxying `/mcp` + OAuth endpoints to `OAUTH_UPSTREAM`.
- 21 strict-schema annotated tools across modular subsystems:
  - System (`src/sysinfo_mod.rs`), Shell/PTY (`src/shell/`)
  - Modular Filesystem (`src/fs_ops/{mod,read,edit,search}.rs`)
  - Modular Extension-First + Dual-Profile CDP Browser (`src/browser/{mod,tabs,snapshot,autowait,autowait_settle,act,act_steps,act_cdp_ops,inspect,transport,cdp,dom_js,fetch}.rs`, `src/ext_bridge.rs`, `extension/background.js` + `extension/lib/*.js`): single-source DOM walker (`dom_walker.js` via `include_str!`), cross-origin `<iframe>` piercing (`[f<id>:<N>]` refs in both MV3 extension and CDP fallback), stale-ref structural fingerprint auto-recovery (`re_resolved: true` / fail-closed `stale_ref: true`), click hit-test occlusion guard (`occluded_by` / `force: true`), `wait_for` (`url_not_contains`, `blocker_cleared`), and `browser_inspect` `downloads`/`wait_download` watcher.
  - Modular Desktop (`src/desktop/`, including fail-closed `expected_title` window verification on `desktop_act`), Modular SaaS Control Center Web UI (`src/admin_ui/`), TUI (`src/tui.rs`), Self-Updater (`src/updater/{apply,extract}.rs`)
  - Compound `batch` with `${{steps.<id>.<field>}}` chaining, per-step retries & image hoisting (`src/mcp.rs`, `src/mcp/tool_defs.rs`, `src/mcp_activity.rs`)
- Guardrails, audit log, policy, and telemetry in `src/guard.rs`, `src/guard_audit.rs`, `src/policy/`, and `src/metrics.rs`. Zero `unsafe` code (`unsafe_code = "forbid"`).

## Mandatory Verification Before Committing
```bash
bash scripts/check_guardrails.sh
make verify
make verify-win
make test-ext
make test-hostile-dom
```

`bash scripts/check_guardrails.sh` enforces all **37** repository guardrails (including `tests/ext_unit_tests.mjs`, `< 5,000` MCP schema tokens, `ENDSTATE.md` parity, Woodpecker YAML / `flake.nix` / `docs/guides/` integrity, and AUR `PKGBUILD`/`.SRCINFO` + `tests/e2e_self_update.py` parity). `make verify` runs `scripts/check_guardrails.sh` first, followed by `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `server.json` & `extension/manifest.json` JSON validation, `bash -n scripts/*.sh`, and `make bench-check`. Run `make test-ext` (`tests/ext_unit_tests.mjs`) for zero-dependency extension JS unit tests and `make test-hostile-dom` (`tests/hostile_dom_e2e.mjs`) for headless Chrome hostile-DOM E2E regressions.

## Non-Negotiable Engineering Invariants (Enforced by `scripts/check_guardrails.sh` — 37 Guardrails)
1. **Woodpecker CI Only**: CI lives exclusively in `.woodpecker/ci.yml`. NEVER create `.github/workflows/`.
2. **Zero `unsafe` Rust**: `Cargo.toml` MUST declare `[lints.rust] unsafe_code = "forbid"` and `src/` MUST contain zero raw `unsafe` blocks or items.
3. **Single Version Source of Truth**: All 18 versioned files (`Cargo.toml`, `server.json`, `extension/manifest.json`, plugin manifests, docs, and benchmarks) MUST stay synchronized via `scripts/bump_version.sh --check` (enforced by Guardrail #3 and `version_parity_across_manifests`). Never hardcode version strings in `src/admin_ui/` (`/ui`) or CLI output — always use `env!("CARGO_PKG_VERSION")`.
4. **Windows Headless `CREATE_NO_WINDOW` Invariant**: Every Windows-reachable `Command::new(...)` call in `src/` MUST set `CREATE_NO_WINDOW` (`0x0800_0000` / `0x08000000`) via `CommandExt::creation_flags` so Windows background execution and `--gui` never flash a console window. Scheduled Task launchers MUST use `wscript.exe //B //NoLogo` with `SW_HIDE`.
5. **Zero Tracked Build/Log/Secret Clutter**: Never track `dist/`, `logs/`, `target/`, `secrets/`, `policy.json`, `*.pyc`, `*.zip`, `*.tar.gz`, or `*.exe`.
6. **Zero Private Data in Git**: Never commit secret URLs, tokens (`MINI_MCP_SECRET_PATH`, `mcp-url.txt`, `cua.env`), personal home paths, private hostnames, or personal domains. Maintainers may optionally add a gitignored `.guardrails.local.regex` file (or `MINI_MCP_PRIVATE_DENY_REGEX` env var) for private host/domain checks.
7. **Script & Benchmark Hygiene**: All `scripts/*.sh` must pass `bash -n`, `scripts/install.sh` must stay executable, and all `benchmarks/*.py` and `tests/*.py` must pass `python3 -m py_compile`.
8. **`src/` File-Size Ratchet**: All `src/**/*.rs` modules MUST stay `<= 1,000` lines, with tighter `<= 900`-line ceilings on `src/mcp.rs` and `src/guard.rs` (Guardrail #8).
9. **Schema & Browser Discipline**:
   - Keep the tool surface at 21 tools; extend existing tools with additive optional fields and explicit `"type"` on every JSON Schema property.
   - Chrome MV3 `chrome.scripting.executeScript` cannot script `data:` or `about:blank` URLs — always scope `data:` tests to `profile="agent"` (CDP).
   - Headless Linux Chrome launches MUST pass `--password-store=basic` and `--use-mock-keychain` to prevent 25 s KWallet/Keyring D-Bus hangs on `Network.getCookies`.
10. **Live Deployment Safety**: Test live changes against an isolated staging port or run `make e2e-live` immediately after atomic binary swap (`install -m 0755 ... .new && mv -f .new ...`), and reload the unpacked MV3 extension via `mini-mcpd --reload-extension` after bumping `extension/manifest.json`.
11. **Canonical Release Asset Parity & Extension Hygiene**: Release archive names across `scripts/install.sh`, `scripts/install.ps1`, `Makefile`, and `.woodpecker/ci.yml` MUST stay synchronized (Guardrail #11), and `extension/` MUST never hardcode stale version literals (Guardrail #12).
12. **Public OSS Community Standards**: Required community docs (`README.md`, `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `AGENTS.md`, `CLAUDE.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `docs/PRIVACY.md`, issue/PR templates) and `extension/manifest.json` `homepage_url` must remain present with zero private legacy ops scripts tracked (Guardrail #13).
13. **Panic-Free Production Rust**: Zero non-regex production `.unwrap()`/`.expect()` calls (Guardrail #14) and zero production `panic!`/`todo!`/`unimplemented!`/`dbg!` macros (Guardrail #15) across all non-test `src/**/*.rs`.
14. **Chrome Extension JS, Manifest & DOM Safety**: All `extension/**/*.js` and `src/admin_ui/*.js` files must pass `node --check`, every asset referenced in `extension/manifest.json` must exist on disk (Guardrail #16), and `extension/**/*.js` + `src/admin_ui/*.js` must contain zero raw DOM HTML injection sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, Guardrail #17).
15. **Single-Source SSRF Guard & Extension Budgets**: `is_blocked_ip()` must live only in `src/net_guard.rs` with lowercase `PROTECTED_SERVICES` (Guardrail #18); `extension/manifest.json` stays `<= 8` permissions (Guardrail #19); `extension/lib/visuals.js <= 550` LOC and all `extension/lib/*.js <= 850` LOC with zero bare `catch (_) {}` or `eval(` (Guardrails #20, #23, #24).
16. **Single-Source DOM Walker & Browser Test Suites**: `extension/lib/dom_walker.js` is embedded into `src/browser/dom_js.rs` via `include_str!` with sensitive-field redaction, `WeakMap` refs, and time/node budgets (Guardrail #21); `tests/hostile_dom_e2e.mjs` (`make test-hostile-dom`) and `tests/ext_unit_tests.mjs` (`make test-ext`) must stay valid and green (Guardrails #22, #25).
17. **Schema Token Budget & Full JS/Rust Hygiene**: The 21-tool MCP `tools/list` schema must stay `< 5,000` estimated tokens (Guardrail #26), and all `extension/*.js`, `extension/lib/*.js`, and `tests/*.mjs` must pass `node --check` with zero stray `dbg!(` macros anywhere in `src/` (production or test, Guardrail #27).
18. **Speed, CSP, Release CI & Rollback Parity**: `extension/lib/dom_walker.js` must avoid `.innerText` layout thrashing and HTML files must contain zero inline `on*=` handlers (Guardrail #28); `README.md` must document binary rollback (`mini-mcpd.bak` and `--update --version`), `.woodpecker/ci.yml` must enforce `--deny warnings` on `cargo audit` and Windows `x86_64-pc-windows-gnu` clippy, and `AGENTS.md` must match the current guardrail total (`37`, Guardrail #29).
19. **Zero Suppressors, Live Demo, Multi-Text Coalescing, Plugin Manifests & End-State Parity**: Production `src/**/*.rs` must contain zero `#[allow(...)]` or `#![allow(...)]` suppressions (Guardrail #30), `scripts/portal_demo.cjs` must cleanly render all 5 offline demo views with zero `/api/admin` or `navigator.clipboard` leaks (Guardrail #31), `src/mcp.rs` must define and invoke `coalesce_text_content_blocks` so proxied MCP results never drop earlier text blocks (Guardrail #32), all plugin/extension manifests must parse cleanly with verified on-disk icon/logo asset paths (Guardrail #33), and `ENDSTATE.md` + `CONSTRAINTS.md` must stay linked in `AGENTS.md` with priority-ordered sections and verified `- [x]` items (Guardrail #34).
20. **Woodpecker YAML `${VAR}` Safety, Nix `flake.nix` & Guides Index Integrity**: `.woodpecker/*.yml` must not contain unescaped non-Woodpecker `${VAR}` shell substitutions (Woodpecker expands `${VAR}` at YAML parse time into an empty string), `flake.nix` must read `Cargo.toml` dynamically, and `docs/guides/README.md` must stay in bidirectional sync with every `docs/guides/[0-9][0-9]-*.md` guide (Guardrail #35).
21. **AUR Packaging Parity & Self-Update E2E Hygiene**: `packaging/aur/PKGBUILD` (passing `bash -n`) and `packaging/aur/.SRCINFO` must stay version-synced with `Cargo.toml`, and `tests/e2e_self_update.py` must compile cleanly (Guardrail #36).
22. **`crates.io` Packaging & Official MCP Registry Parity**: `Cargo.toml` must maintain an explicit `package.include` covering all `include_bytes!`/`include_str!` assets (`docs/assets/icon.png`, `extension/lib/dom_walker.js`, `extension/lib/extract_text.js`), keep every keyword `<= 20` characters (max 5), and keep `server.json` (`io.github.joenayer/computer-use-mini`) version-synced with `Cargo.toml` (Guardrail #37).
