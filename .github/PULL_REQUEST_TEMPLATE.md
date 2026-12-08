## Checklist

- [ ] `make verify` passes locally (`rustfmt`, `clippy -D warnings`, `cargo test --locked`, `server.json`, `bench-check`)
- [ ] New or changed behavior includes tests (and benchmark updates if applicable)
- [ ] No `unsafe` code introduced (`unsafe_code = "forbid"`)
- [ ] All tool JSON schemas remain strict (every property declares an explicit `"type"`)
- [ ] No secrets, credentials, or hardcoded personal paths committed
- [ ] Docs (`README.md`, `ARCHITECTURE.md`, `CHANGELOG.md`) updated if user-facing behavior changed
