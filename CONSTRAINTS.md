# CONSTRAINTS.md — `computer-use-mini` Quality Contract

All invariants below are enforced automatically by `scripts/check_guardrails.sh` (42 guardrails) and `.woodpecker/ci.yml` on every commit and PR.

| Dimension | Enforced Threshold / Invariant | Verification Gate |
| :--- | :--- | :--- |
| **CI Platform** | Woodpecker CI only (`.woodpecker/ci.yml`); zero `.github/workflows/` | Guardrail #1, #29 |
| **Rust Safety** | `unsafe_code = "forbid"` in `Cargo.toml`; zero `unsafe` in `src/` | Guardrail #2, `cargo clippy` |
| **Panic & Suppressor Hygiene** | Zero non-regex prod `.unwrap()`/`.expect()`, `panic!`/`todo!`/`dbg!`, and `#[allow(...)]` in prod `src/` | Guardrails #14, #15, #27, #30 |
| **Cross-Platform Parity** | Windows `x86_64-pc-windows-gnu` clippy clean; `CREATE_NO_WINDOW` on all Windows `Command::new` calls; live E2E parity on Linux + Windows 11 | Guardrail #4, `.woodpecker/ci.yml`, `tests/e2e_suite.py` |
| **Module Size Ceilings** | `src/**/*.rs <= 1,000` LOC (`src/mcp.rs`, `src/guard.rs <= 900` LOC); `extension/lib/visuals.js <= 550` LOC; `extension/lib/*.js <= 850` LOC | Guardrails #8, #20, #24 |
| **MCP Schema Budget** | 21 strict-schema tools, `< 5,000` estimated tokens in `tools/list` | Guardrails #9, #26 |
| **Daemon Footprint & Latency** | Idle RSS `< 20 MB` on Linux & Windows; warm `system_info` `< 50 ms`; 20-request concurrent burst 0% error | `tests/e2e_suite.py` |
| **Version Parity** | All 26 versioned manifests/docs synced via `scripts/bump_version.sh --check` | Guardrail #3, #10, #11, #12 |
| **Browser & UI Security** | Zero raw DOM HTML sinks (`innerHTML`, etc.), zero `eval()`, zero inline `on*=` handlers, `extension/manifest.json <= 8` permissions, SSRF guard single-sourced in `src/net_guard.rs` | Guardrails #16–#19, #23, #28 |
| **Repo Contract Parity** | `AGENTS.md` links `CONSTRAINTS.md` & `ENDSTATE.md`; `ENDSTATE.md` ordered `P0`..`P4`; checked-off (`- [x]`) items carry verification evidence | Guardrail #34 |
| **CI YAML & Docs/Nix Integrity** | Zero unescaped non-Woodpecker `${VAR}` YAML substitutions in `.woodpecker/*.yml`; `flake.nix` reads `Cargo.toml` dynamically; `docs/guides/` index matches all numbered guides | Guardrail #35 |
| **Security Audit** | `cargo audit --file Cargo.lock --deny warnings` (0 known CVEs) | `.woodpecker/ci.yml` |
