# Mini MCP v2 (`mini-mcpd`)

Unified, single-binary native Rust Computer-Use + Browser-Use MCP server for `user` (HP Z2 Mini G1a, Ryzen AI Max+ 395, 128 GB RAM, Ubuntu 24.04 LTS).

Replaces the 3-runtime legacy stack (Python FastMCP + Node Desktop Commander + disconnected browser extension) with a single `7.3 MB` Rust binary while preserving 100% of capabilities, the one-link secret-URL Gemini connector, post-quantum Cloudflare Tunnel, and the `/mcp` OAuth route for other clients.

## Architecture

- **Transport**: Axum + Tokio Streamable HTTP (MCP `2025-06-18`, `2025-03-26`, `2024-11-05`) with constant-time secret-path routing (`subtle::ConstantTimeEq`), security headers (`nosniff`, `no-store`, `DENY`), and transparent reverse-proxy of `/mcp` + OAuth endpoints to the OAuth upstream.
- **21 Compact Tools** (`15,954 bytes`, ~`3,988 tokens` — **94.4% smaller** than the legacy 92-tool `71,576`-token schema):
  - **System (2)**: `about_this_machine`, `system_info`
  - **Shell & Audited Sudo (4)**: `shell_exec`, `pty_start`, `pty_io`, `pty_manage`
  - **Files & Code (5)**: `fs_read` (text/PDF/DOCX/XLSX/native MCP image blocks/URL), `fs_write` (atomic write/append/mkdir/move/delete/write_pdf), `fs_edit` (atomic single/multi-file edits + unified diff + `rollback_id`), `fs_search` (native `ignore`/regex), `fs_list`
  - **Dual-Profile Browser — Persistent CDP (5)**: `browser_tabs`, `browser_snapshot` (open Shadow DOM + same-origin iframes + diff + native MCP image), `browser_act` (click/double_click/right_click/drag/fill/type/press_key/select/upload/dialog/hover/scroll/wait_ms), `browser_eval`, `browser_inspect` (text/live console/live network/cookies/pdf). Supports `profile: "auto" | "user" | "agent"`.
  - **Desktop GUI — KDE X11 MPX (4)**: `desktop_observe`, `desktop_act`, `desktop_clipboard`, `desktop_advanced` (backed by local `cua-driver` on `:8791` with dedicated background virtual keyboard & mouse).
  - **Compound Orchestration (1)**: `batch` (sequential with `id` + `${{steps.<id>.<field>}}` interpolation, or `parallel: true`, plus `return_mode`).
- **Safety**: Symlink-canonicalized prefix `Protected Path Guard`, wrapper-normalized `Protected Infrastructure Guard`, and non-blocking JSONL audit logger (`logs/audit.jsonl`).

## Verified Benchmarks (`user`, Dec 7, 2026 — v2.2.0)

| Metric | Legacy Stack (`:8790`) | `mini-mcpd` v2.2.0 (`:8795`) | Gain |
| :--- | ---: | ---: | ---: |
| Tools / Schema Tokens | 92 / ~71,576 | **21 / ~4,093** | **17.5× smaller** |
| Server RSS (excl. Cua) | 260.22 MB | **7.77 MB idle / 12.59 MB burst** | **20.7×–33.5× lighter** |
| `initialize` / `tools/list` | 12.98 ms / 94.54 ms | **0.23 ms / 0.72 ms** | **56× / 131× faster** |
| `fs_read` / `fs_write` / `fs_edit` | 5.49 / 6.43 / 4.97 ms | **0.15 / 0.24 / 0.33 ms** | **15×–37× faster** |
| `pty_io(wait_for)` / `fast_fetch` | Fixed sleep / N/A | **27.32 ms / 0.96 ms** | Sub-30ms reactive |
| 20-Req Concurrent Burst p50 / p95 | 78.66 ms / 152.46 ms | **1.46 ms / 3.08 ms** | **53.9× / 49.5× faster** |

## Build & Verify

```bash
cargo clippy --all-targets -- -D warnings
cargo build --release
python3 tests/benchmark_vs_legacy.py
```

## Zero-Downtime Cutover & Rollback

Cutover scripts are staged under `scripts/cutover.sh` and `scripts/rollback.sh` and require explicit approval before running.
