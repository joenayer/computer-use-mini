# Contributing

## Prerequisites

- Rust 1.85+ (`rustup` with `rustfmt` and `clippy`)
- Python 3.10+ (for live E2E and reproducible benchmark scripts)

## Local Verification Gate

Run the local verification gate (mirrors `.woodpecker/ci.yml`) before opening a PR:

```bash
make verify
make release
```

For end-to-end verification and reproducible benchmarks:

```bash
python3 tests/e2e_suite.py
python3 benchmarks/run_mcp_bench.py --help
```

## PR Checklist

- [ ] `make verify` passes with zero warnings (`rustfmt`, `clippy -D warnings`, `cargo test --locked`, `server.json`, `bench-check`).
- [ ] Keep the tool surface at **21 tools**; add capabilities as optional parameters or modes on existing tools rather than adding single-purpose tools.
- [ ] Maintain strict JSON Schema compliance (every property must declare an explicit `"type"`).
- [ ] Never introduce `unsafe` blocks (`unsafe_code = "forbid"` is enforced in `Cargo.toml`).
- [ ] Never commit secrets, `.env` files, or hardcoded personal paths.
