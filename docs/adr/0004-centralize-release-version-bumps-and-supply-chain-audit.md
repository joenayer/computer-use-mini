# ADR 0004: Centralize Release Version Bumps and Supply-Chain Audit

- **Status**: Accepted
- **Date**: 2026-12-10
- **Scope**: `scripts/bump_version.sh`, `scripts/check_guardrails.sh`, `.woodpecker/ci.yml`

## Context

`computer-use-mini` pins its release version across 11 files spanning Rust packaging, MCP registry metadata, the Chrome MV3 extension, citation metadata, installers, and documentation headers:

- `Cargo.toml` (`[package].version` — canonical source of truth)
- `Cargo.lock` (`mini-mcpd` package entry)
- `server.json`
- `extension/manifest.json`
- `CITATION.cff`
- `README.md` (release badge URL, badge `alt`, and `MINI_MCP_VERSION` pin)
- `scripts/install.sh` (`MINI_MCP_VERSION` example pin)
- `scripts/install.ps1` (`MINI_MCP_VERSION` example pin)
- `AGENTS.md` (header)
- `ARCHITECTURE.md` (header)
- `benchmarks/RESULTS.md` (header)

Previously, release bumps required manual edits across these files. `scripts/check_guardrails.sh` only verified 3-way manifest parity in Guardrail #3 and `MINI_MCP_VERSION` pins in Guardrail #10, leaving `Cargo.lock`, `CITATION.cff`, `README.md` badge, `AGENTS.md`, `ARCHITECTURE.md`, and `benchmarks/RESULTS.md` susceptible to silent drift.

Separately, `.woodpecker/ci.yml` verified formatting, Clippy, tests, extension JS syntax, and release packaging, but did not run an automated supply-chain vulnerability audit against `Cargo.lock`.

## Decision

1. **Single Version Module (`scripts/bump_version.sh`)**:
   - Provide `--check` to verify all 11 version-pinned files against `Cargo.toml` and exit non-zero with a clear diff table on any drift.
   - Provide `<X.Y.Z>` to validate strict semver, prepare all updates in memory, write changed files atomically (idempotent when already at target version), and re-verify with `--check`.
   - Leave `CHANGELOG.md` intentionally unmanaged by automatic replacement so historical release notes are never overwritten.
2. **Guardrail Integration (`scripts/check_guardrails.sh`)**:
   - Wire `bash scripts/bump_version.sh --check` directly into Guardrail #3 alongside the compile-time `env!("CARGO_PKG_VERSION")` check in `src/admin_ui/`.
3. **Woodpecker CI Supply-Chain Gate (`.woodpecker/ci.yml`)**:
   - Add a `security-audit` step using `rust:1.98-bookworm` that installs `cargo-audit` (`--locked`) and runs `cargo audit --file Cargo.lock` on every push, pull request, and tag.
   - Strictly preserve Guardrail #1 (Woodpecker CI only; zero `.github/workflows/`).

## Consequences

- **Positive**: Version drift across manifests, lockfile, installers, and docs is structurally impossible once Guardrail #3 runs locally and in CI.
- **Positive**: Release cuts become a single idempotent command (`bash scripts/bump_version.sh <X.Y.Z>`) plus a `CHANGELOG.md` entry.
- **Positive**: Known RustSec vulnerabilities in `Cargo.lock` fail CI automatically before release builds ship.
- **Trade-off**: Installing `cargo-audit` in CI adds build time to the `security-audit` step unless cached or pre-baked in a custom runner image; keeping `rust:1.98-bookworm` avoids introducing an external third-party container image dependency.
