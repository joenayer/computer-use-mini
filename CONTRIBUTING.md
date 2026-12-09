# Contributing

## Prerequisites

- Rust 1.85+ (`rustup` with `rustfmt` and `clippy`; optional `x86_64-pc-windows-gnu` target for cross-platform Windows checks)
- Python 3.10+ (for live E2E and reproducible benchmark scripts)
- Node.js 22+ (for `extension/*.js` syntax checks)

## Local Verification Gate

Run the local verification gate (mirrors `.woodpecker/ci.yml`) before opening a PR:

```bash
make verify
make verify-win
make release
```

`make verify` runs `scripts/check_guardrails.sh` first, followed by `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, JSON validation for `server.json` and `extension/manifest.json`, `bash -n scripts/*.sh`, and `make bench-check`.

For end-to-end verification and reproducible benchmarks:

```bash
make e2e-live
make bench-transport
python3 benchmarks/run_mcp_bench.py --help
```

## PR Checklist

- [ ] `bash scripts/check_guardrails.sh`, `make verify`, and `make verify-win` pass with zero warnings.
- [ ] All 3 manifests (`Cargo.toml`, `server.json`, `extension/manifest.json`) share the exact same version, and `src/admin_ui/` uses `env!("CARGO_PKG_VERSION")`.
- [ ] Keep the tool surface at **21 tools**; add capabilities as optional parameters or modes on existing tools rather than adding single-purpose tools.
- [ ] Maintain strict JSON Schema compliance (every property must declare an explicit `"type"`).
- [ ] Never introduce `unsafe` blocks (`unsafe_code = "forbid"` is enforced in `Cargo.toml` and `scripts/check_guardrails.sh`).
- [ ] Every Windows-reachable `Command::new(...)` call sets `CREATE_NO_WINDOW` (`0x0800_0000`) to preserve 100% headless execution on Windows.
- [ ] Keep new/split Rust modules under 1,000 lines (enforced by the `scripts/check_guardrails.sh` file-size ratchet).
- [ ] CI lives exclusively in `.woodpecker/ci.yml` — never add `.github/workflows/`.
- [ ] Never commit secrets, `policy.json`, `.env` files, build artifacts, or hardcoded personal paths/domains.
- [ ] Contributions are dual-licensed under `MIT OR Apache-2.0` (`LICENSE` and `LICENSE-APACHE`).
