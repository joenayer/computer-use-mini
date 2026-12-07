<div align="center">

<img src="docs/assets/hero.svg" alt="computer-use-mini" width="100%" />

<p>
  <a href="https://ci.example.com"><img src="https://img.shields.io/badge/CI-Woodpecker-4EAA25?style=flat-square&logo=woodpeckerci&logoColor=white" alt="Woodpecker CI" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-F74C00?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.85+" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/unsafe__code-forbid-10B981?style=flat-square" alt="unsafe_code = forbid" /></a>
  <a href="server.json"><img src="https://img.shields.io/badge/MCP-2025--06--18-22D3EE?style=flat-square" alt="MCP 2025-06-18" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.2.5-60A5FA?style=flat-square" alt="v0.2.5" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-94A3B8?style=flat-square" alt="MIT License" /></a>
</p>

**Full-stack computer control — Shell, Interactive PTYs, Atomic Filesystem & Docs, Dual-Profile Native CDP Browser, and Non-Focus-Stealing Desktop GUI — compiled into one 6.7 MB zero-`unsafe` Rust binary with 21 strict-schema tools.**

[Benchmarks](#verified-benchmarks) · [Industry Comparison](#how-it-compares) · [Zero-Step Connect](#zero-step-connection) · [Quick Start](#quick-start) · [Tool Surface](#tool-surface-21-tools) · [Security](#security-model)

</div>

---

## Why `computer-use-mini`?

Most AI computer-use stacks glue together 3–5 separate Python and Node.js MCP servers — burning **70,000+ context tokens** just on tool schemas, **260+ MB of RAM** at idle, and hundreds of milliseconds per call.

`computer-use-mini` (`mini-mcpd`) consolidates the entire stack into **one native Rust daemon** with **21 strict-schema tools (~4.3k tokens)**, zero `unsafe` blocks (`unsafe_code = "forbid"`), and a **single zero-step capability URL** that connects any MCP client with no OAuth dance.

<p align="center">
  <img src="docs/assets/architecture.svg" alt="computer-use-mini Architecture" width="100%" />
</p>

## Verified Benchmarks

Measured live on Ubuntu 24.04.5 LTS (HP Z2 Mini G1a, AMD Ryzen AI Max+ 395, 128 GB RAM) against the legacy 92-tool 3-runtime stack:

| Metric | Legacy 92-Tool Stack | `computer-use-mini` (`v0.2.5`) | Delta |
| :--- | :---: | :---: | :---: |
| **Tool Count / Schema Size** | 92 tools / 286 KB (~71.6k tok) | **21 tools / 17.3 KB (~4.3k tok)** | **16.6× smaller** |
| **Server Memory (Live RSS)** | 260.2 MB (Python + Node) | **13.3 MB** post-E2E | **19.5× lighter** |
| **Release Binary Footprint** | Multi-runtime + node_modules | **6.67 MB** single ELF | **Zero runtime deps** |
| **20-Req Burst (p50 / p95)** | 78.66 ms / 152.46 ms | **0.31 ms / 1.17 ms** | **251× faster p50** |
| **File Read / Write / Edit** | 5.49 / 6.43 / 4.97 ms | **0.15 / 0.24 / 0.33 ms** | **15–37× faster** |
| **PTY Idle Early-Exit** | Fixed sleep timers | **157.5 ms** (`wait_idle_ms=150`) | **Zero wasted wait** |

## How It Compares

| Capability | `computer-use-mini` | Anthropic CUA | Playwright / Chrome DevTools MCP | Desktop Commander |
| :--- | :---: | :---: | :---: | :---: |
| **Single Native Rust Binary (Zero `unsafe`)** | **Yes (6.7 MB)** | No (VM loop) | No (Node.js) | No (Node.js) |
| **Shell + Persistent Interactive PTY (`wait_idle_ms`, signals)** | **Yes** | No | No | Partial |
| **Atomic Multi-File Edit + `dry_run` + Rollback Store** | **Yes (64 MB FIFO)** | No | No | No |
| **Outline Mode + PDF / DOCX / XLSX / Native Image Read** | **Yes** | No | No | No |
| **Dual-Profile Native CDP (`user` Chrome + `agent` Chromium)** | **Yes** | No | Single profile | No |
| **Shadow DOM + Iframe + O(N) Diffs + Cookie Sync** | **Yes** | No | Partial | No |
| **Non-Focus-Stealing Background Desktop GUI + AT-SPI2** | **Yes** | Focus-stealing | No | No |
| **Compound `batch` + `${{steps.id.field}}` + Image Hoisting** | **Yes** | No | No | No |
| **Zero-Step Capability URL + Defense-in-Depth Guards** | **Yes** | No | No | No |

## Zero-Step Connection

`mini-mcpd` authenticates requests via a **constant-time high-entropy capability URL** — no OAuth wizard, no custom headers, and no token refresh choreography. Paste one URL into Gemini, Claude, Cursor, Windsurf, VS Code, or Zed and all 21 tools are immediately live.

```bash
# Print your ready-to-paste zero-step capability URL
./target/release/mini-mcpd --print-url

# Print a ready-to-paste mcpServers JSON snippet for any MCP client
./target/release/mini-mcpd --mcp-config
```

## Quick Start

```bash
# 1. Build the release binary (LTO + strip + zero unsafe)
cargo build --release --locked

# 2. Verify schema & token budget
./target/release/mini-mcpd --check

# 3. Run on loopback with a high-entropy secret path
MINI_MCP_HOST=127.0.0.1 MINI_MCP_PORT=8790 MINI_MCP_SECRET_PATH="/mcp-$(openssl rand -hex 32)" ./target/release/mini-mcpd
```

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `MINI_MCP_HOST` | `127.0.0.1` | Bind address |
| `MINI_MCP_PORT` | `8795` | Listen port |
| `MINI_MCP_SECRET_PATH` | `~/computer-use-mini/secrets/gemini-url.txt` | High-entropy secret path (never logged) |
| `MINI_MCP_PUBLIC_URL` | *(optional)* | Base public URL for `--print-url` / `--mcp-config` |
| `OAUTH_UPSTREAM` | *(unset)* | Optional upstream URL for legacy `/mcp` & OAuth routes |
| `MINI_MCP_BROWSER_BIN` | auto-detect | Custom Chromium/Chrome/Brave/Edge binary for `agent` profile |
| `CUA_MCP_URL` | `http://127.0.0.1:8791/mcp` | Background X11/AT-SPI2 `cua-driver` endpoint |
| `RUST_LOG` | `mini_mcpd=info` | Tracing filter |

## Tool Surface (21 Tools)

<details open>
<summary><strong>Click to expand / collapse the complete 21-tool matrix</strong></summary>

| Domain | Tools | Highlights |
| :--- | :--- | :--- |
| **System (2)** | `about_this_machine`, `system_info` | Live CPU, RAM, disks, listening ports, systemd units, Docker containers, Tailscale IP |
| **Shell & PTY (4)** | `shell_exec`, `pty_start`, `pty_io`, `pty_manage` | Audited `sudo --preserve-env`, process-group timeout/reaping, monotonic 512 KB ring buffer, `wait_for`, `wait_idle_ms`, `SIGINT`/`SIGTERM`/`EOF` |
| **Filesystem (5)** | `fs_list`, `fs_read`, `fs_search`, `fs_write`, `fs_edit` | `mode="outline"` symbol extractor, UTF-8-safe `max_chars` + `next_offset`, PDF/DOCX/XLSX/Image native blocks, ripgrep search, atomic multi-file `replace_all` + `dry_run` + 64 MB rollback store |
| **Browser CDP (5)** | `browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect` | Dual-profile (`user` + `agent`), concurrent domain enable, Shadow DOM + iframe coords, O(N) `since="latest"` diff, `viewport_only` / WebP / JPEG screenshots, `set_cookies` / `sync_cookies`, parallel SSRF-safe `fast_fetch` |
| **Desktop GUI (4)** | `desktop_observe`, `desktop_act`, `desktop_clipboard`, `desktop_advanced` | Background X11/AT-SPI2 virtual mouse/keyboard (never steals focus), `apps` filter/limit, 1440px default screenshot cap, zoom crops, KDE clipboard |
| **Orchestration (1)** | `batch` | Sequential or parallel fan-out, typed `${{steps.<id>.<field>}}` interpolation, automatic native MCP image block hoisting |

</details>

## Security Model

- **Zero `unsafe` Rust**: Enforced at compile time via `[lints.rust] unsafe_code = "forbid"`.
- **Symlink-Aware Protected Path Guard**: Lexical `..` normalization + iterative `symlink_metadata`/`read_link` resolution (40-hop cap) prevents dangling-symlink escapes into protected system or credential paths.
- **Hardened Command Guard**: Normalizes quotes, backslashes, line continuations, split flags, and pipe-to-shell/interpreter evasions across `shell_exec`, `pty_io`, `desktop_act(kill_app)`, and `desktop_advanced(run_script)`.
- **SSRF Protection**: Enforces `http`/`https` only and blocks DNS-resolved loopback, private, link-local (`169.254.169.254`), CGNAT, and multicast IPs across every request and redirect hop (max 5).
- **Rotating Audit Log**: Bounded `sync_channel(4096)` writer to `audit.jsonl` with 10 MB rotation and clean-exit flush.

See [SECURITY.md](SECURITY.md) for full threat-model details and [CONTRIBUTING.md](CONTRIBUTING.md) for development and self-hosted Woodpecker CI (`.woodpecker/ci.yml`) guidelines.

## License

MIT — see [LICENSE](LICENSE).
