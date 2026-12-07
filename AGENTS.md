# AGENTS.md — Mini MCP v2 (`mini-mcpd`)

## Project Layout
- `src/main.rs` — Axum HTTP router, constant-time secret path auth, security headers, OAuth reverse proxy.
- `src/mcp.rs` — MCP 2025-06-18 JSON-RPC dispatcher, 21 strict annotated tool schemas, `batch` engine with `${{steps.<id>.<field>}}` interpolation & parallel fan-out.
- `src/guard.rs` — Symlink-aware Protected Path Guard, normalized Protected Infrastructure Guard, non-blocking JSONL audit logger.
- `src/shell.rs` — Async `shell_exec` (with audited `sudo`) + persistent `portable-pty` session manager.
- `src/fs_ops.rs` — Atomic file I/O, multi-file transactional `fs_edit` with `RollbackStore`, native MCP `image` blocks, PDF/DOCX/XLSX/URL reading, `write_pdf`, ripgrep-speed `fs_search`.
- `src/browser.rs` — Dual-profile (`auto`/`user`/`agent`) persistent CDP WebSocket session pool, console/network/dialog ring buffers, Shadow DOM + same-origin iframe walker.
- `src/desktop.rs` — Async client for local `cua-driver` (`127.0.0.1:8791`).
- `src/sysinfo_mod.rs` — Cached `SysMonitor` + concurrent async infra probes (`ss`, `systemctl`, `docker`, `tailscale`).
- `tests/benchmark_vs_legacy.py` — 32-assertion E2E suite + head-to-head benchmark vs legacy `:8790`.
- `systemd/` & `scripts/` — Staged systemd user units and cutover/rollback scripts.

## Guardrails
1. Never log or print `~/computer-use-mini/secrets/gemini-url.txt` or `~/computer-use-mini/secrets/cua.env`.
2. Always run `cargo clippy --all-targets -- -D warnings` and `python3 tests/benchmark_vs_legacy.py` before proposing a cutover.
3. Never restart production `:8790` or `cloudflared-mini-mcp.service` without explicit owner approval.
