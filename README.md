<div align="center">

<img src="docs/assets/hero.svg" alt="computer-use-mini" width="100%" />

<p>
  <a href=".woodpecker/ci.yml"><img src="https://img.shields.io/badge/CI-Woodpecker-4EAA25?style=flat-square&logo=woodpeckerci&logoColor=white" alt="Woodpecker CI" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-F74C00?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.85+" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/unsafe__code-forbid-10B981?style=flat-square&logo=rust&logoColor=white" alt="unsafe_code = forbid" /></a>
  <a href="server.json"><img src="https://img.shields.io/badge/MCP-2025--06--18-22D3EE?style=flat-square" alt="MCP 2025-06-18" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.6.0-60A5FA?style=flat-square" alt="v0.6.0" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-818CF8?style=flat-square" alt="Linux | Windows" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-94A3B8?style=flat-square" alt="MIT License" /></a>
</p>

**Full-stack computer control — Shell, Interactive PTYs, Atomic Filesystem & Docs, Dual-Profile Native CDP Browser, and Non-Focus-Stealing Desktop GUI — compiled into one 7.1 MB zero-`unsafe` Rust binary with 21 strict-schema tools.**

[Benchmarks](#verified-benchmarks) · [Industry Comparison](#how-it-compares) · [Zero-Step Connect](#zero-step-connection) · [Quick Start](#quick-start) · [Tool Surface](#tool-surface-21-tools) · [Security](#security-model)

</div>

---

## Why `computer-use-mini`?

Most AI computer-use stacks glue together 3–5 separate Python and Node.js MCP servers — burning **70,000+ context tokens** just on tool schemas, **260+ MB of RAM** at idle, and hundreds of milliseconds per call.

`computer-use-mini` (`mini-mcpd`) consolidates the entire stack into **one native Rust daemon** with **21 strict-schema tools (~4.3k tokens)**, zero `unsafe` blocks (`unsafe_code = "forbid"`), and a **single zero-step capability URL** that connects any MCP client with no OAuth dance.

<p align="center">
  <img src="docs/assets/architecture.svg" alt="computer-use-mini Architecture" width="100%" />
</p>

## Verified Head-to-Head Benchmarks

Measured live on the same host (HP Z2 Mini G1a, AMD Ryzen AI Max+ 395, 128 GB RAM, Ubuntu 24.04.5 LTS) against competing MCP servers:

| Metric | `computer-use-mini` (`v0.3.0`) | `@playwright/mcp` (`0.0.83`) | `chrome-devtools-mcp` (`1.2.0`) | `cua-driver` (`0.73.3`) | Legacy 92-Tool Stack |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Scope** | **Full-stack (Shell/PTY/FS/Browser/GUI/Batch)** | Browser only | Browser only | Desktop GUI only | Full-stack (3 runtimes) |
| **Tools / Schema Tokens** | **21 / ~4,016 tok** (`16.1 KB`) | 25 / ~5,300 tok (`21.2 KB`) | 29 / ~5,823 tok (`23.3 KB`) | 66 / ~56,233 tok (`224.9 KB`) | 92 / ~71,600 tok (`286 KB`) |
| **Server Idle / Warm RSS** | **13.3–18.9 MB** (single Rust bin) | 116.3 MB bin / 325.6 MB `npx` | 387.9 MB (Node) | 229.3 MB (Rust) | 260.2 MB (Python + Node) |
| **HN Snapshot Latency & Size** | **5.21 ms / ~2,533 tok** (**1.58 ms / ~65 tok** diff) | 32.4 ms / ~10,983 tok *(no diff)* | 33.4 ms / ~8,979 tok *(no diff)* | N/A | N/A |
| **HN Screenshot Latency & Size** | **23.32 ms / 66.2 KB** (WebP q=75) | 37.7 ms / 207.9 KB | 38.2 ms / 455.9 KB | N/A | N/A |
| **Static Read (`fast_fetch` ×4)** | **87.4 ms, 0 MB browser RAM** | ~1,005 MB Chromium RAM | ~1,031 MB Chromium RAM | N/A | N/A |
| **20-Req Burst (p50 / p95)** | **0.31 ms / 1.17 ms** | stdio | stdio | 1.9 ms (`list_windows`) | 78.66 ms / 152.46 ms |

Full 4-arm execution-verified benchmark report, per-task breakdowns, and reproducibility steps: [benchmarks/RESULTS.md](benchmarks/RESULTS.md). Run the lightweight loopback transport benchmark directly with `make bench-transport`.

## How It Compares

| Capability | `computer-use-mini` | Anthropic CUA | Playwright / Chrome DevTools MCP | Desktop Commander |
| :--- | :---: | :---: | :---: | :---: |
| **Single Native Rust Binary (Zero `unsafe`)** | **Yes (7.1 MB)** | No (VM loop) | No (Node.js) | No (Node.js) |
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

# Print a ready-to-paste MCP config snippet (generic or client-tailored)
./target/release/mini-mcpd --mcp-config
./target/release/mini-mcpd --mcp-config --client <claude|cursor|vscode|gemini>

# Run fast self-diagnostic checks (add --strict to exit 1 if daemon is unreachable)
./target/release/mini-mcpd --doctor
```

## Quick Start

### Quick Install (Prebuilt Binary + SHA256 Verification)

```bash
# Linux (x86_64) -> ~/.local/bin/mini-mcpd
curl -fsSL https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.sh | sh
```

```powershell
# Windows (x86_64) -> %LOCALAPPDATA%\computer-use-mini\bin\mini-mcpd.exe
irm https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.ps1 | iex
```

Pin a specific release or custom install directory with `MINI_MCP_VERSION=v0.6.0` and `MINI_MCP_INSTALL_DIR=...`, then run `mini-mcpd --doctor` and `mini-mcpd --mcp-config --client <claude|cursor|vscode|gemini>`.

### Build from Source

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
| **Browser CDP (5)** | `browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect` | Dual-profile (`user` + `agent`), `wait_for_load` on open/navigate, concurrent domain enable, Shadow DOM + iframe coords, O(N) `since="latest"` diff, `viewport_only` / WebP / JPEG screenshots, `set_cookies` / `sync_cookies`, `mode="perf"` Web Vitals, parallel SSRF-safe `fast_fetch` |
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

## Side-by-Side Benchmark (`gpt-6.2-sol`, Execution-Verified)

Same model (`gpt-6.2-sol`), same 5 browser tasks + 1 hybrid task (`benchmarks/run_mcp_bench.py`), verified strictly against server state:

| MCP Server | Tools / Schema | Server RSS | Browser Pass (`T1–T5`) | Total Tokens (`T1–T5`) | `T3` Shadow DOM + Confirm |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`mini-mcpd` v0.5.0 (browser-5 policy)** | **5 / 5.7k** | **8.9 MB** | **5/5 (100%)** | **64,924** | **12.18 s** |
| **`mini-mcpd` v0.5.0 (full-21 unified)** | 21 / 17.6k | **9.1 MB** | **5/5 (100%)** *(6/6 all)* | 141,290 | 15.87 s |
| **`@playwright/mcp` 0.0.86** | 25 / 22.3k | 124.6 MB | 5/5 (100%) | 156,928 | 12.70 s |
| **`chrome-devtools-mcp` 1.15.0** | 33 / 34.7k | 125.3 MB | 5/5 (100%) | 233,700 | 12.99 s |

## Extension-First Per-Agent Windows & Hybrid Set-of-Mark Grounding

- **MV3 Browser Extension (`extension/`)**: Load `extension/` unpacked (or package a clean bundle with `make ext-zip` → `dist/computer-use-mini-extension.zip`) in Chrome, Chromium, Brave, Helium, or Edge — connects over loopback WebSocket (`ws://127.0.0.1:8790/ws/ext`) with zero `--remote-debugging-port` flags and gives each agent an isolated unfocused browser window. Verified live latencies: **`61.8 ms`** isolated tab open, **`7.4 ms`** semantic snapshot, **`29.3 ms`** Set-of-Mark hybrid JPEG.
- **Hybrid Semantic + Visual (`mode="hybrid"`)**: Returns a compact `[1]..[N]` ARIA/DOM (browser) or AT-SPI2 (desktop) map **plus** a lightweight Set-of-Mark annotated JPEG (`quality=55`) in a single tool call.
- **Control Center (`--gui` / `--tui`)**: Hot-reloaded `policy.json` permissions per tool, directory scopes, and one-click multi-agent provisioning (`/mcp-<48-hex>` + X11 MPX seat + optional `xrandr` virtual monitor).
