<div align="center">

<img src="docs/assets/hero.svg" alt="computer-use-mini" width="100%" />

<p>
  <a href=".woodpecker/ci.yml"><img src="https://img.shields.io/badge/CI-Woodpecker-4EAA25?style=flat-square&logo=woodpeckerci&logoColor=white" alt="Woodpecker CI" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-F74C00?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.85+" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/unsafe__code-forbid-10B981?style=flat-square&logo=rust&logoColor=white" alt="unsafe_code = forbid" /></a>
  <a href="server.json"><img src="https://img.shields.io/badge/MCP-2025--06--18-22D3EE?style=flat-square" alt="MCP 2025-06-18" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.9.6-60A5FA?style=flat-square" alt="v0.9.6" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-818CF8?style=flat-square" alt="Linux | Windows" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-94A3B8?style=flat-square" alt="MIT License" /></a>
</p>

**One 7.7 MB safe Rust binary. ~13 MB idle RAM. 21 unified Computer-Use & Signed-In Chrome MCP tools. Zero Node, zero Docker, zero `unsafe`.**

Full-stack computer control — Shell, Interactive PTYs, Atomic Filesystem & Docs, Dual-Profile Signed-In Chrome MV3 Extension + Native CDP Browser, and Non-Focus-Stealing Desktop GUI (Linux KDE/X11 + Windows UIA) — with a built-in Control Center (`/ui`) and 1-command client setup (`mini-mcpd --mcp-config --client <claude|cursor|vscode|gemini>`).

[Benchmarks](#verified-head-to-head-benchmarks) · [Industry Comparison](#how-it-compares) · [Control Center & Tunnels](#control-center--cloudflare-tunnels) · [Zero-Step Connect](#zero-step-connection) · [Quick Start](#quick-start) · [Tool Surface](#tool-surface-21-tools) · [Security](#security-model)

</div>

---

## Why `computer-use-mini`?

Most AI computer-use stacks glue together 3–5 separate Python and Node.js MCP servers — burning **70,000+ context tokens** just on tool schemas, **176–754 MB of RAM** across multi-process runtimes, and hundreds of milliseconds per call.

`computer-use-mini` (`mini-mcpd`) consolidates the entire stack into **one native Rust daemon** with **21 strict-schema tools (~4.3k tokens)**, zero `unsafe` blocks (`unsafe_code = "forbid"`), a built-in **SaaS-style Control Center (`/ui`)**, and a **single zero-step capability URL** that connects any MCP client with no OAuth dance.

<p align="center">
  <img src="docs/assets/architecture.svg" alt="computer-use-mini Architecture" width="100%" />
</p>

## Verified Head-to-Head Benchmarks

### Live Linux & Windows Footprint & Latency (`v0.9.5`–`v0.9.6`)

Measured live on Ubuntu 24.04 LTS x86_64 and headless Windows 11 x86_64 (`CREATE_NO_WINDOW`) hosts running `mini-mcpd` with zero console flashes (`MainWindowHandle=0`):

| Metric | `computer-use-mini` (`mini-mcpd` `v0.9.5`–`v0.9.6`) | Previous (`v0.9.3`) / Legacy Multi-Process Stacks |
| :--- | :---: | :---: |
| **Windows 11 Headless Footprint** | **1 proc · `MainWindowHandle=0` · 12.7–13.3 MB PrivateMemory** (`19.8–20.8 MB` WorkingSet) | 3–6 procs / **176.8–753.7 MB RAM** |
| **Linux Warm `system_info` (p50)** | **0.22–0.48 ms** | 102.31 ms in `v0.9.3` (**213x–463x faster**) |
| **Windows 11 Warm `system_info` (p50)** | **0.422 ms** | 228.57 ms in `v0.9.3` (**541x faster**) |
| **Windows 11 4-Tool Parallel `batch`** | **29.16 ms** | 224.15 ms in `v0.9.3` (**7.7x faster**) |
| **Live E2E, Rust & CI Guardrail Gate** | **40/40 E2E PASS · 140/140 Rust tests · 13/13 guardrails · 0 warnings** | — |

### Same-Host Competing MCP Server Comparison

Measured live on the same Linux workstation (Ubuntu 24.04.5 LTS x86_64) against competing MCP servers:

| Metric | `computer-use-mini` | `@playwright/mcp` (`0.0.83`) | `chrome-devtools-mcp` (`1.2.0`) | `cua-driver` (`0.73.3`) | Legacy 92-Tool Stack |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Scope** | **Full-stack (Shell/PTY/FS/Browser/GUI/Batch)** | Browser only | Browser only | Desktop GUI only | Full-stack (3 runtimes) |
| **Tools / Schema Tokens** | **21 / ~4,016 tok** (`16.1 KB`) | 25 / ~5,300 tok (`21.2 KB`) | 29 / ~5,823 tok (`23.3 KB`) | 66 / ~56,233 tok (`224.9 KB`) | 92 / ~71,600 tok (`286 KB`) |
| **Server Idle / Warm RSS** | **12.4–18.9 MB** (single Rust bin) | 116.3 MB bin / 325.6 MB `npx` | 387.9 MB (Node) | 229.3 MB (Rust) | 260.2 MB (Python + Node) |
| **HN Snapshot Latency & Size** | **5.21 ms / ~2,533 tok** (**1.58 ms / ~65 tok** diff) | 32.4 ms / ~10,983 tok *(no diff)* | 33.4 ms / ~8,979 tok *(no diff)* | N/A | N/A |
| **HN Screenshot Latency & Size** | **23.32 ms / 66.2 KB** (WebP q=75) | 37.7 ms / 207.9 KB | 38.2 ms / 455.9 KB | N/A | N/A |
| **Static Read (`fast_fetch` ×4)** | **87.4 ms, 0 MB browser RAM** | ~1,005 MB Chromium RAM | ~1,031 MB Chromium RAM | N/A | N/A |
| **20-Req Burst (p50 / p95)** | **0.31 ms / 1.17 ms** | stdio | stdio | 1.9 ms (`list_windows`) | 78.66 ms / 152.46 ms |

### Side-by-Side Execution-Verified Benchmark (`gpt-6.2-sol`)

Same model (`gpt-6.2-sol`), same 5 browser tasks + 1 hybrid task (`benchmarks/run_mcp_bench.py`), verified strictly against server state:

| MCP Server | Tools / Schema | Server RSS | Browser Pass (`T1–T5`) | Total Tokens (`T1–T5`) | `T3` Shadow DOM + Confirm |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`mini-mcpd` (browser-5 policy)** | **5 / 5.7k** | **10.82 MB** | **5/5 (100%)** | **64,924** | **12.18 s** |
| **`mini-mcpd` (full-21 unified)** | 21 / 17.6k | **11.69 MB** | **5/5 (100%)** *(6/6 all)* | 161,290 | 15.87 s |
| **`@playwright/mcp` 0.0.86** | 25 / 22.3k | 124.57 MB | 5/5 (100%) | 156,928 | 12.70 s |
| **`chrome-devtools-mcp` 1.15.0** | 33 / 34.7k | 125.30 MB | 5/5 (100%) | 233,700 | 12.99 s |

Full 4-arm execution-verified benchmark report, live Windows + Linux latency tables, and reproducibility steps: [benchmarks/RESULTS.md](benchmarks/RESULTS.md). Run the lightweight loopback transport benchmark directly with `make bench-transport`.

## How It Compares

| Capability | `computer-use-mini` | Anthropic CUA | Playwright / Chrome DevTools MCP | Desktop Commander |
| :--- | :---: | :---: | :---: | :---: |
| **Single Native Rust Binary (Zero `unsafe`)** | **Yes (~7 MB, 12.4 MB RAM)** | No (VM loop) | No (Node.js) | No (Node.js) |
| **Shell + Persistent Interactive PTY (`wait_idle_ms`, signals)** | **Yes** | No | No | Partial |
| **Atomic Multi-File Edit + `dry_run` + Rollback Store** | **Yes (64 MB FIFO)** | No | No | No |
| **Outline Mode + PDF / DOCX / XLSX / Native Image Read** | **Yes** | No | No | No |
| **MV3 Extension + Dual-Profile CDP (`user` + `agent`)** | **Yes** | No | Single profile | No |
| **Per-Agent Tab Groups, Colors & Animated Cursors** | **Yes** | No | No | No |
| **Non-Focus-Stealing Background Desktop GUI + AT-SPI2** | **Yes** | Focus-stealing | No | No |
| **Built-In SaaS Control Center + 1-Click Cloudflare Tunnel** | **Yes** | No | No | No |
| **Compound `batch` + `${{steps.id.field}}` + Retries + Image Hoisting** | **Yes** | No | No | No |
| **Zero-Step Capability URL + Defense-in-Depth Guards** | **Yes** | No | No | No |

## Control Center & Cloudflare Tunnels

Launch the embedded localhost Control Center anytime with `mini-mcpd --gui` (opens `http://127.0.0.1:8790/ui` in Chrome/Edge `--app=` mode with zero console flash on Windows) or use the terminal interface with `mini-mcpd --tui`:

- **SaaS Control Center (`/ui`)**: Manage multiple provisioned agents with distinct **color swatches**, live full working URLs, 1-click **Copy URL**, live **Test Link** (`POST /api/admin/test-link` running a real MCP `initialize` handshake with latency readout), and instant enable/pause toggles.
- **Per-Agent 21-Tool Toggle Matrix**: Select any agent pill and toggle any of the 21 tools across `Off` / `RO` / `Scoped` / `Full` with category switches and sub-millisecond `policy.json` hot-reload (zero daemon restart).
- **Per-Agent Browser Tab Groups, Colors & Animated Cursors**: The zero-dependency MV3 browser extension (`extension/`) connects over loopback WebSocket (`ws://127.0.0.1:8790/ws/ext`), gives each agent an isolated unfocused browser window with color-coded Chrome Tab Groups (`⚡ <Agent Name>`), optional colored viewport border, and a zero-overhead animated SVG cursor with click ripple ring. Package a clean extension zip with `make ext-zip` → `dist/computer-use-mini-chrome-extension.zip`.
- **Hybrid Semantic + Visual Grounding (`mode="hybrid"`)**: Returns a compact `[1]..[N]` ARIA/DOM (browser) or AT-SPI2 (desktop) map **plus** a lightweight Set-of-Mark annotated JPEG (`quality=55`) in a single tool call.
- **Permanent Cloudflare Tunnel & 1-Click Quick Tunnel**: Configure a permanent named Cloudflare Tunnel via `public_base_url` in `policy.json` (or `MINI_MCP_PUBLIC_URL`), or click **Start Quick Tunnel** in `/ui` to launch an isolated headless `cloudflared tunnel --config "" --url http://127.0.0.1:8790` session (automatically locating `cloudflared.exe` across `PATH`, `%LOCALAPPDATA%`, and `%ProgramFiles%` on Windows).

## Zero-Step Connection

`mini-mcpd` authenticates requests via a **constant-time high-entropy capability URL** — no OAuth wizard, no custom headers, and no token refresh choreography. Paste one URL into Gemini, Claude, Cursor, Windsurf, VS Code, or Zed and all 21 tools are immediately live.

```bash
# Print your ready-to-paste zero-step capability URL
./target/release/mini-mcpd --print-url

# Print a ready-to-paste MCP config snippet (generic or client-tailored)
./target/release/mini-mcpd --mcp-config
./target/release/mini-mcpd --mcp-config --client <claude|cursor|vscode|gemini>

# Check live daemon status, trigger MV3 extension reload, or run diagnostics
./target/release/mini-mcpd --status [--json]
./target/release/mini-mcpd --reload-extension
./target/release/mini-mcpd --doctor [--strict] [--json]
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

Pin a specific release or custom install directory with `MINI_MCP_VERSION=v0.9.6` and `MINI_MCP_INSTALL_DIR=...`, then run `mini-mcpd --doctor` and `mini-mcpd --mcp-config --client <claude|cursor|vscode|gemini>`.

### Headless Windows 11 Deployment

`mini-mcpd.exe` runs 100% headlessly on Windows with zero console flashes:
- Every Windows-reachable subprocess call (`shell_exec`, `taskkill`, `cloudflared.exe`, Chromium, `--gui`, `system_info`) enforces `CREATE_NO_WINDOW` (`0x0800_0000`), verified automatically by `scripts/check_guardrails.sh`.
- For boot-time background startup without terminal flashes, launch via a Scheduled Task using `wscript.exe //B //NoLogo` with an `SW_HIDE` VBS wrapper (or pair with a permanent Cloudflare Tunnel Windows service).

### Build from Source

```bash
# 1. Build the release binary (LTO + strip + zero unsafe)
cargo build --release --locked

# 2. Verify guardrails, schema & token budget
make verify
./target/release/mini-mcpd --check

# 3. Run on loopback with a high-entropy secret path (or let mini-mcpd auto-generate & persist one)
MINI_MCP_HOST=127.0.0.1 MINI_MCP_PORT=8790 MINI_MCP_SECRET_PATH="/mcp-$(openssl rand -hex 32)" ./target/release/mini-mcpd
```

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `MINI_MCP_HOST` | `127.0.0.1` | Bind address |
| `MINI_MCP_PORT` | `8790` | Listen port |
| `MINI_MCP_SECRET_PATH` | auto-generated & persisted | High-entropy secret path (never logged) |
| `MINI_MCP_PUBLIC_URL` | *(optional)* | Base public URL for permanent Cloudflare Tunnel / `--print-url` / `--mcp-config` |
| `OAUTH_UPSTREAM` | *(unset)* | Optional upstream URL for legacy `/mcp` & OAuth routes |
| `MINI_MCP_BROWSER_BIN` | auto-detect | Custom Chromium/Chrome/Brave/Edge binary for `agent` profile |
| `CUA_MCP_URL` | `http://127.0.0.1:8791/mcp` | Background X11/AT-SPI2 `cua-driver` endpoint |
| `RUST_LOG` | `mini_mcpd=info` | Tracing filter |

## Tool Surface (21 Tools)

<details open>
<summary><strong>Click to expand / collapse the complete 21-tool matrix</strong></summary>

| Domain | Tools | Highlights |
| :--- | :--- | :--- |
| **System (2)** | `about_this_machine`, `system_info` | Live CPU, RAM, disks, listening ports, systemd/Windows services, Docker containers, Tailscale IP |
| **Shell & PTY (4)** | `shell_exec`, `pty_start`, `pty_io`, `pty_manage` | Audited `sudo --preserve-env`, child env scrubbing, process-group timeout/reaping, monotonic 512 KB ring buffer, `wait_for`, `wait_idle_ms`, `SIGINT`/`SIGTERM`/`EOF` |
| **Filesystem (5)** | `fs_list`, `fs_read`, `fs_search`, `fs_write`, `fs_edit` | `mode="outline"` symbol extractor, UTF-8-safe `max_chars` + `next_offset`, PDF/DOCX/XLSX/Image native blocks, ripgrep search, atomic multi-file `replace_all` + `dry_run` + 64 MB rollback store |
| **Browser (5)** | `browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect` | Extension-first MV3 bridge + dual-profile (`user` + `agent`) CDP fallback, per-agent tab groups & animated cursors, `navigate` + `wait_for(url_contains=...)` in `steps`, Shadow DOM + iframe coords, O(N) `since="latest"` diff, `mode="hybrid"` Set-of-Mark JPEG, `set_cookies` / `sync_cookies`, `mode="perf"` Web Vitals, parallel SSRF-safe `fast_fetch` |
| **Desktop GUI (4)** | `desktop_observe`, `desktop_act`, `desktop_clipboard`, `desktop_advanced` | Background X11/AT-SPI2 & Windows virtual mouse/keyboard (never steals focus), `wait_ms` step support, `apps` filter/limit, 1440px default screenshot cap, zoom crops, system clipboard |
| **Orchestration (1)** | `batch` | Sequential or parallel fan-out, per-step `retries` + `retry_delay_ms`, typed `${{steps.<id>.<field>}}` interpolation, automatic native MCP image block hoisting |

</details>

## Security Model

- **Zero `unsafe` Rust**: Enforced at compile time via `[lints.rust] unsafe_code = "forbid"` and verified in CI by `scripts/check_guardrails.sh`.
- **Loopback-Only Control Center (`/ui`)**: Enforces TCP loopback peer checks, strict `Host`/proxy-header rejection, CSP headers, and exact-match loopback SSRF protection on `/api/admin/test-link`.
- **Per-Agent `agent_id` & Persisted Secret Paths**: Auto-generates and persists a high-entropy capability URL when unset, scrubs secrets from child shell/PTY environments, and isolates per-agent tool permissions and browser windows.
- **Symlink-Aware Protected Path Guard**: Lexical `..` normalization + iterative `symlink_metadata`/`read_link` resolution (40-hop cap) prevents dangling-symlink escapes into protected system or credential paths.
- **Hardened Command Guard**: Normalizes quotes, backslashes, line continuations, split flags, and pipe-to-shell/interpreter evasions across `shell_exec`, `pty_io`, `desktop_act(kill_app)`, and `desktop_advanced(run_script)`.
- **SSRF Protection**: Enforces `http`/`https` only and blocks DNS-resolved loopback, private, link-local (`169.254.169.254`), CGNAT, and multicast IPs across every request and redirect hop (max 5).
- **Rotating Audit Log**: Bounded `sync_channel(4096)` writer to `audit.jsonl` with 10 MB rotation and clean-exit flush.

See [SECURITY.md](SECURITY.md) for full threat-model details and [CONTRIBUTING.md](CONTRIBUTING.md) for development and self-hosted Woodpecker CI (`.woodpecker/ci.yml`) guidelines.

## License

MIT — see [LICENSE](LICENSE).
