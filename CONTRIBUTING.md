# Contributing

## Prerequisites

- Rust 1.85+ (`rustup` with `rustfmt` and `clippy`)
- Python 3.10+ (for live E2E and benchmark scripts)

## Local Verification Gate

Run all four checks before opening a PR:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

For end-to-end verification against a running daemon:

```bash
python3 tests/benchmark_vs_legacy.py
```

## Guidelines

- Keep the tool surface at **21 tools**; add new capabilities as optional parameters or modes on existing tools rather than adding single-purpose tools.
- Maintain strict JSON Schema compliance (every property must declare an explicit `"type"`).
- Never introduce `unsafe` blocks (`unsafe_code = "forbid"` is enforced in `Cargo.toml`).
- Never commit secrets, `.env` files, or host-specific credentials.
