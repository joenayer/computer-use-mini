# AGENTS.md — computer-use-mini (`mini-mcpd`)

## Architecture
- Single native Rust binary (`src/main.rs`) serving Streamable HTTP MCP (`2025-06-18`) over a constant-time secret path while proxying `/mcp` + OAuth endpoints to `OAUTH_UPSTREAM`.
- 21 strict-schema annotated tools across System (`sysinfo_mod.rs`), Shell/PTY (`shell.rs`), Filesystem (`fs_ops.rs`), Dual-Profile CDP Browser (`browser.rs`), KDE X11 Desktop (`desktop.rs`), and Compound `batch` (`mcp.rs`).
- Guardrails & telemetry in `guard.rs` and `metrics.rs`. Zero `unsafe` code (`unsafe_code = "forbid"`).

## Mandatory Verification Before Committing
```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

## Non-Negotiable Rules
- Never log or print secret URLs or tokens (`MINI_MCP_SECRET_PATH`, `gemini-url.txt`, `cua.env`).
- Never add new top-level tools without strong justification; extend the existing 21 tools with additive optional fields.
- Keep all tool schemas strictly typed (every property has an explicit `"type"`).
- Always test live changes on an isolated staging port before touching production `:8790`.
