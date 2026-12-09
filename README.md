<div align="center">

<img src="docs/assets/hero.svg" alt="computer-use-mini" width="100%" />

<p>
  <a href=".woodpecker/ci.yml"><img src="https://img.shields.io/badge/CI-Woodpecker-15803D?style=flat-square&logo=woodpeckerci&logoColor=white" alt="Woodpecker CI" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.85%2B-E84A27?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.85+" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/unsafe__code-forbid-15803D?style=flat-square&logo=rust&logoColor=white" alt="unsafe_code = forbid" /></a>
  <a href="server.json"><img src="https://img.shields.io/badge/MCP-2025--06--18-141413?style=flat-square&logoColor=white" alt="MCP 2025-06-18" /></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-v0.9.6-E84A27?style=flat-square" alt="v0.9.6" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-2C2C2A?style=flat-square" alt="Linux | Windows | macOS" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-625F59?style=flat-square" alt="MIT OR Apache-2.0 License" /></a>
</p>

**Give Gemini, ChatGPT, Claude, Cursor, or any MCP agent full Computer Use + Signed-In Chrome via a single HTTPS URL — in one 7.7 MB safe Rust binary (~11–13 MB idle RAM, zero Node, zero Docker, zero `unsafe`).**

Shell · Interactive PTYs · Ripgrep & Atomic Filesystem (with Rollback + PDF/DOCX/XLSX) · Signed-In Chrome MV3 Extension + Native CDP · Non-Focus-Stealing Desktop GUI (Linux KDE/X11 + Windows UIA) · Built-In SaaS Control Center (`/ui`) & 1-Click Cloudflare Tunnel.

[Why This Exists](#why-computer-use-mini) · [Connect Any Client](#connect-any-ai-client-in-1-step) · [Beginner Guides](docs/guides/README.md) · [Use Cases](docs/USE_CASES.md) · [Benchmarks](#verified-head-to-head-benchmarks) · [Brand & Media](docs/BRAND.md) · [Chrome Web Store](docs/CHROME_WEB_STORE.md) · [Quick Start](#quick-start) · [21 Tools](#tool-surface-21-tools) · [Security](#security-model) · [`llms.txt`](llms.txt)

</div>

---

## Why `computer-use-mini`?

Most AI agents — including **Gemini, ChatGPT, Claude.ai, and mobile/web assistants** — have **no built-in computer use** and **only accept a single remote HTTPS MCP URL** (no local `stdio` servers, no 4-step OAuth dance). Meanwhile, local computer-use stacks glue together 3–5 separate Python/Node/Docker MCP servers that burn **500 MB–2 GB RAM**, **70,000+ context tokens**, hijack your mouse, and immediately stall on login/2FA walls because headless browsers start logged out.

`computer-use-mini` (`mini-mcpd`) solves all four problems in **one 7.7 MB safe Rust binary**:

1. **Single-URL Zero-Step Remote MCP (Built for Gemini & Cloud Agents)**: Authenticates via a constant-time high-entropy capability URL + built-in **1-click Cloudflare Quick Tunnel** (or permanent named tunnel). Paste **one URL** into Gemini, Claude.ai, ChatGPT, Cursor, or VS Code — zero OAuth wizard, zero custom headers, zero `stdio` bridge.
2. **Your Real Signed-In Chrome + Human 2FA/CAPTCHA Handoff**: Pairs a zero-dependency Chrome MV3 extension with native CDP fallback (`profile="user"` + `profile="agent"`). Your agent works inside your **real authenticated tabs** in an isolated color-coded Tab Group (`⚡ <Agent>`) with an animated cursor — and if a 2FA code, CAPTCHA, or approval screen appears, `browser_act(action="ask_user", message="...")` sends an OS notification surfaces a live **Needs your help** Control Pill right inside the active Chrome tab (synchronized with `/ui`), and lets you click **Take control** → **Done** (or drag the tab out of the agent's Tab Group) at any time—persisting cleanly across OAuth/SSO redirects with zero snapshot token overhead.
3. **6.2x Faster Snapshots & 59%–94% Fewer Tokens in ~11–13 MB RAM**: Consolidates Shell, Persistent PTYs, Ripgrep/Atomic FS (with 64 MB rollback store), Document/Image Read, Browser, Non-Focus-Stealing Background Desktop GUI (`MainWindowHandle=0` on Windows, X11/AT-SPI2 on Linux), Compound `batch` chaining, and **5 built-in MCP Prompts (`prompts/list`)** into **21 strict-schema tools (~4.0k–4.7k tokens — 94% smaller than legacy 92-tool stacks)**, delivering **5.21 ms** snapshots (**1.58 ms / ~65 tokens** with `since="latest"` diffs) and **59%–72% fewer end-to-end LLM tokens** than Playwright MCP and Chrome DevTools MCP.
4. **Per-Agent RBAC Control Center (`/ui`)**: Mint distinct single-link URLs per agent (*Gemini Research — Read-Only Browser*, *Claude Code — Shell + FS*, *Ops Bot — Full*), toggle any of the 21 tools (`Off` / `RO` / `Scoped` / `Full`) live with zero restart, and protect your machine with `unsafe_code = "forbid"`, symlink-aware Protected Path Guard, SSRF blocking, and rotating `audit.jsonl`.

<p align="center">
  <img src="docs/assets/architecture.svg" alt="computer-use-mini Architecture" width="100%" />
</p>

## Connect Any AI Client in 1 Step

| AI Client / Platform | How It Connects | Command / Action |
| :--- | :--- | :--- |
| **Gemini (Web / Custom MCP)** | Single HTTPS URL (Zero-Step Remote MCP) | Open `mini-mcpd --gui` → **Start Quick Tunnel** → **Copy URL** → Paste into Gemini |
| **Claude.ai / ChatGPT Connectors** | Single HTTPS URL (Streamable HTTP) | Copy your tunnel capability URL from `/ui` → Paste into Custom MCP Connector |
| **Gemini CLI** | Streamable HTTP (`httpUrl`, not SSE `url`) | `mini-mcpd --mcp-config --client gemini` |
| **Claude Desktop / Claude Code** | Streamable HTTP (`url`) | `mini-mcpd --mcp-config --client claude` |
| **Cursor / Windsurf** | Streamable HTTP (`mcpServers`) | `mini-mcpd --mcp-config --client cursor` |
| **VS Code (Copilot MCP)** | Streamable HTTP (`servers`) | `mini-mcpd --mcp-config --client vscode` |

Full client setup guides (including the Gemini CLI `httpUrl` vs `url` detail and permanent Cloudflare Tunnels): **[docs/CLIENTS.md](docs/CLIENTS.md)**.

## 60-Second Killer Use Cases

- **Give Gemini or ChatGPT full Computer Use in 1 link**: Paste one capability URL and let your cloud AI inspect Docker containers, tail logs, patch files with atomic rollback, and verify health endpoints on your workstation.
- **Automate signed-in SaaS + local terminal together**: Cross-reference open GitHub PRs or Jira tickets in your already-logged-in Chrome tab while running unit tests in a persistent PTY — zero 2FA loops.
- **Run a least-privilege multi-agent fleet**: Give Gemini a read-only browser URL, Claude a Shell + FS URL, and your ops bot a scoped URL — all from one `/ui` Control Center with distinct Chrome Tab Group colors.
- **Control your home Linux or Windows PC from your phone**: Pair a permanent Cloudflare Tunnel with `mini-mcpd` (`MainWindowHandle=0`, ~11–13 MB RAM) and drive builds or read local PDFs/XLSX files from mobile Gemini/Claude.

See all 6 copy-pasteable prompt recipes in **[docs/USE_CASES.md](docs/USE_CASES.md)**.

## Verified Head-to-Head Benchmarks

### Live Linux & Windows Footprint & Latency (`v0.9.5`–`v0.9.6`)

Measured live on Ubuntu 24.04 LTS x86_64 and headless Windows 11 x86_64 (`CREATE_NO_WINDOW`) hosts running `mini-mcpd` with zero console flashes (`MainWindowHandle=0`):

| Metric | `computer-use-mini` (`mini-mcpd` `v0.9.5`–`v0.9.6`) | Previous (`v0.9.3`) / Legacy Multi-Process Stacks |
| :--- | :---: | :---: |
| **Windows 11 Headless Footprint** | **1 proc · `MainWindowHandle=0` · 10.8–13.3 MB PrivateMemory** (`19.8–23.0 MB` WorkingSet) | 3–6 procs / **176.8–753.7 MB RAM** |
| **Linux Warm `system_info` (p50)** | **0.22–0.57 ms** | 102.31 ms in `v0.9.3` (**180x–463x faster**) |
| **Windows 11 Warm `system_info` (p50)** | **0.422 ms** | 228.57 ms in `v0.9.3` (**541x faster**) |
| **Windows 11 4-Tool Parallel `batch`** | **29.16 ms** | 224.15 ms in `v0.9.3` (**7.7x faster**) |
| **Live E2E, Rust & CI Guardrail Gate** | **40/40 E2E PASS · 147/147 Rust tests · 13/13 guardrails · 0 warnings** | — |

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
| **Single-URL Zero-Step Remote MCP (Gemini / Cloud AI)** | **Yes (1 URL + 1-Click Tunnel)** | No | No (`stdio` local) | No (`stdio` local) |
| **Real Signed-In Chrome + `ask_user` 2FA/CAPTCHA Handoff** | **Yes (MV3 + Live `/ui` Banner)** | No | Fresh logged-out profile | No |
| **Built-In MCP Prompts (`prompts/list`) & `--init` Wizard** | **Yes (5 recipes + 30s wizard)** | No | No | No |
| **Single Native Rust Binary (Zero `unsafe`)** | **Yes (~7.7 MB, 11–13 MB RAM)** | No (VM loop) | No (Node.js) | No (Node.js) |
| **Non-Focus-Stealing Background Desktop GUI** | **Yes (Linux X11 + Win UIA)** | Focus-stealing | No | No |
| **Per-Agent RBAC Control Center (`/ui`) & Tab Colors** | **Yes (Live hot-reload)** | No | No | No |
| **Shell + Persistent Interactive PTY (`wait_idle_ms`)** | **Yes** | No | No | Partial |
| **Atomic Multi-File Edit + `dry_run` + Rollback Store** | **Yes (64 MB FIFO)** | No | No | No |
| **Outline Mode + PDF / DOCX / XLSX / Native Image Read** | **Yes** | No | No | No |
| **Compound `batch` + `${{steps.id.field}}` + Retries** | **Yes** | No | No | No |

## Control Center & Cloudflare Tunnels

Launch the embedded localhost Control Center anytime with `mini-mcpd --gui` (opens `http://127.0.0.1:8790/ui` in Chrome/Edge `--app=` mode with zero console flash on Windows) or use the terminal interface with `mini-mcpd --tui`:

- **SaaS Control Center (`/ui`)**: Manage multiple provisioned agents with distinct **color swatches**, live full working URLs, 1-click **Copy URL**, live **Test Link** (`POST /api/admin/test-link` running a real MCP `initialize` handshake with latency readout), and instant enable/pause toggles.
- **Per-Agent 21-Tool Toggle Matrix**: Select any agent pill and toggle any of the 21 tools across `Off` / `RO` / `Scoped` / `Full` with category switches and sub-millisecond `policy.json` hot-reload (zero daemon restart).
- **Per-Agent Browser Tab Groups, Colors & Animated Cursors**: The zero-dependency MV3 browser extension (`extension/`) connects over loopback WebSocket (`ws://127.0.0.1:8790/ws/ext`), gives each agent an isolated unfocused browser window with color-coded Chrome Tab Groups (`⚡ <Agent Name>`), optional colored viewport border, and a zero-overhead animated SVG cursor with click ripple ring. Package a clean extension zip with `make ext-zip` → `dist/computer-use-mini-chrome-extension.zip`.
- **Hybrid Semantic + Visual Grounding (`mode="hybrid"`)**: Returns a compact `[1]..[N]` ARIA/DOM (browser) or AT-SPI2 (desktop) map **plus** a lightweight Set-of-Mark annotated JPEG (`quality=55`) in a single tool call.
- **Permanent Cloudflare Tunnel & 1-Click Quick Tunnel**: Configure a permanent named Cloudflare Tunnel via `public_base_url` in `policy.json` (or `MINI_MCP_PUBLIC_URL`), or click **Start Quick Tunnel** in `/ui` to launch an isolated headless `cloudflared tunnel --config "" --url http://127.0.0.1:8790` session (automatically locating `cloudflared.exe` across `PATH`, `%LOCALAPPDATA%`, and `%ProgramFiles%` on Windows).

## Quick Start

### Quick Install (Prebuilt Binary + SHA256 Verification)

```bash
# Linux (x86_64) or macOS (Apple Silicon / Intel) -> ~/.local/bin/mini-mcpd
curl -fsSL https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.sh | sh
```

```powershell
# Windows (x86_64) -> %LOCALAPPDATA%\computer-use-mini\bin\mini-mcpd.exe
irm https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.ps1 | iex
```

Pin a specific release or custom install directory with `MINI_MCP_VERSION=v0.9.6` and `MINI_MCP_INSTALL_DIR=...`, then run:

```bash
# 30-second interactive setup (provisions a least-privilege profile + prints 1-step URL & config)
mini-mcpd --init --preset gemini-safe --client gemini

# Verify install & host health
mini-mcpd --doctor

# Launch Control Center (/ui) to copy your 1-step URL or start a Quick Tunnel
mini-mcpd --gui

# Or print a ready-to-paste client config snippet anytime
mini-mcpd --print-url
mini-mcpd --mcp-config --client <claude|cursor|vscode|gemini>
```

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
| **Browser (5)** | `browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect` | Extension-first MV3 bridge + dual-profile (`user` + `agent`) CDP fallback, per-agent tab groups & animated cursors, **`action="ask_user"` human 2FA/CAPTCHA handoff** (OS notification + `/ui` banner), `navigate` + `wait_for(url_contains=...)` in `steps`, Shadow DOM + iframe coords, O(N) `since="latest"` diff (`~65 tok`), `mode="hybrid"` Set-of-Mark JPEG, `set_cookies` / `sync_cookies`, `mode="perf"` Web Vitals, parallel SSRF-safe `fast_fetch` |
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

See [SECURITY.md](SECURITY.md) for full threat-model details, [ARCHITECTURE.md](ARCHITECTURE.md) for subsystem design, and [CONTRIBUTING.md](CONTRIBUTING.md) for local verification and self-hosted Woodpecker CI (`.woodpecker/ci.yml`) guidelines.

## License

Dual-licensed under **[MIT](LICENSE)** or **[Apache-2.0](LICENSE-APACHE)** at your option — maximum simplicity for individual developers, with explicit patent protection for organizations. See [CITATION.cff](CITATION.cff) for research citations and [`llms.txt`](llms.txt) for AI-agent indexing.
