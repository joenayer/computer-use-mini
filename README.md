# computer-use-mini (`mini-mcpd`)

[![CI](https://github.com/joenayer/computer-use-mini/actions/workflows/ci.yml/badge.svg)](https://github.com/joenayer/computer-use-mini/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-2025--06--18-green.svg)](server.json)

A single-binary, zero-`unsafe`, native Rust **Computer-Use + Dual-Profile Browser-Use MCP server** built for maximum agent speed, minimal token overhead, and production safety.

## Why `computer-use-mini`?

Replaces sprawling multi-runtime Python/Node MCP stacks (90+ tools, ~70k schema tokens, 260+ MB RAM) with **one ~7 MB Rust binary** exposing **21 strict-schema tools (~3.8k tokens)** covering shell, persistent PTYs, atomic filesystem operations, dual-profile native CDP browser automation, background KDE/X11 desktop control, and compound `batch` orchestration.

### Reference Benchmarks (Ryzen AI Max+ 395, Ubuntu 24.04)

| Metric | Legacy 92-Tool Stack | `mini-mcpd` | Improvement |
| :--- | :--- | :--- | :--- |
| Tool Count / Schema | 92 tools / 286 KB (~71.6k tok) | 21 tools / ~15.5 KB (~3.9k tok) | **18× smaller** |
| Server RSS Memory | 260.2 MB (Python + Node) | ~7.8 MB idle / 12.6 MB burst | **20–33× lighter** |
| `tools/list` Latency | 94.54 ms | <0.5 ms (cached) | **>180× faster** |
| 20-Req Burst (p50 / p95) | 78.66 ms / 152.46 ms | 1.46 ms / 3.08 ms | **50× faster** |
| File Read / Write / Edit | 5.49 / 6.43 / 4.97 ms | 0.15 / 0.24 / 0.33 ms | **15–37× faster** |

## Quick Start

```bash
# Build release binary
cargo build --release --locked

# Inspect version & schema budget
./target/release/mini-mcpd --version
./target/release/mini-mcpd --check

# Run on loopback
MINI_MCP_HOST=127.0.0.1 \
MINI_MCP_PORT=8790 \
MINI_MCP_SECRET_PATH=/your-random-secret-path \
./target/release/mini-mcpd
```

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `MINI_MCP_HOST` | `127.0.0.1` | Bind address |
| `MINI_MCP_PORT` | `8795` | Listen port |
| `MINI_MCP_SECRET_PATH` | `~/computer-use-mini/secrets/gemini-url.txt` | High-entropy secret path (never logged) |
| `OAUTH_UPSTREAM` | *(unset)* | Optional upstream URL for `/mcp` and OAuth routes |
| `MINI_MCP_BROWSER_BIN` | auto-detect | Custom browser binary for `agent` profile (Chrome/Chromium/Brave/Edge) |
| `CUA_MCP_URL` | `http://127.0.0.1:8791/mcp` | Background X11/AT-SPI2 `cua-driver` endpoint |
| `RUST_LOG` | `mini_mcpd=info` | Tracing filter |

## Tool Surface (21 Tools)

- **System (2)**: `about_this_machine`, `system_info`
- **Shell & PTY (4)**: `shell_exec` (audited `sudo`, process-group timeout), `pty_start`, `pty_io` (monotonic ring buffer + `wait_for`), `pty_manage`
- **Filesystem (5)**: `fs_read` (streaming text/tail, PDF/DOCX/XLSX, native image blocks, SSRF-safe URL), `fs_write` (atomic write/append/mkdir/move/delete/PDF), `fs_edit` (atomic multi-file + `dry_run` + rollback), `fs_search` (ripgrep-speed), `fs_list` (clean tree, skips `.git`/`target`/`node_modules` by default)
- **Dual-Profile Native CDP Browser (5)**: `browser_tabs`, `browser_snapshot` (Shadow DOM + iframe + `since="latest"` diff + native screenshot), `browser_act` (click/drag/fill/upload/dialog/emulate/block_urls/steps), `browser_eval`, `browser_inspect` (single or parallel `fast_fetch`, text, console, network, cookies, PDF)
- **Background Desktop GUI (4)**: `desktop_observe`, `desktop_act`, `desktop_clipboard`, `desktop_advanced`
- **Compound (1)**: `batch` (sequential or parallel fan-out with typed `${{steps.<id>.<field>}}` interpolation)

## Security & Testing

See [SECURITY.md](SECURITY.md) for the threat model (symlink-aware Protected Path Guard, Protected Infrastructure Guard, SSRF blocking, rotating audit log) and [CONTRIBUTING.md](CONTRIBUTING.md) for the test suite.
