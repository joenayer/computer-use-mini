# Architecture (`v0.10.19`)

`computer-use-mini` (`mini-mcpd`) compiles a full-stack computer-use and browser-use MCP server into a single zero-`unsafe` Rust binary (`[lints.rust] unsafe_code = "forbid"`), verified on every commit by `scripts/check_guardrails.sh`, `make verify`, and `make verify-win`.

## Module Map

| Module | Responsibility |
| :--- | :--- |
| `src/main.rs` | Daemon bootstrap, Axum HTTP router, constant-time capability URL dispatch, `/ws/ext`, `/health`, `/metrics`, `/ui`, optional OAuth proxy, TCP loopback peer enforcement |
| `src/cli.rs`, `src/cli_doctor.rs` | CLI subcommands & host/extension diagnostics (`--version`, `--check`, `--doctor`, `--print-url`, `--mcp-config --client`, `--print-tools`, `--tui`, `--gui` with headless Windows `--app=` launch) |
| `src/mcp.rs` | JSON-RPC 2.0 / MCP (`2025-06-18` / `2025-03-26`) protocol handler, tool dispatch with recovery hints, and `batch` orchestration (`${{steps.<id>.<field>}}` interpolation, per-step retries, native image hoisting) |
| `src/mcp/tool_defs.rs` | Static 21-tool strict JSON Schema definitions and MCP annotations |
| `src/mcp_activity.rs` | Lock-free / bounded in-memory ring buffer tracking live MCP tool calls and latency for `/ui` |
| `src/policy/` | `PolicyStore` & `PermissionSet` — global and per-agent capability URLs, per-agent `agent_id`/color/visual indicators, per-tool access levels (`full` / `read_only` / `scoped` / `off`), path allow/deny lists, sudo/destructive/network gates |
| `src/guard.rs`, `src/guard_audit.rs` | Defense-in-depth guards: symlink-aware Protected Path Guard (40-hop cap), hardened command/interpreter Guard, SSRF DNS/IP/redirect filter, rotating JSONL audit log (`sync_channel(4096)` + dropped-event counter) |
| `src/ext_bridge.rs` | Loopback WebSocket bridge (`/ws/ext`) for the MV3 browser extension (`extension/`), routing tab/snapshot/act/hybrid/tab-group/cursor commands to per-agent isolated unfocused windows |
| `src/browser/mod.rs` | Browser tool router (`browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect`), extension-first dispatch with dual-profile (`user` + `agent`) CDP fallback |
| `src/browser/tabs.rs` | Tab lifecycle (`list`, `open`, `navigate`, `focus`, `close`) with `wait_for_load` and per-agent window/tab-group routing |
| `src/browser/snapshot.rs` | Semantic ARIA/DOM snapshotting, Set-of-Mark `mode="hybrid"` JPEG capture, and O(N) `since="latest"` structural diffs |
| `src/browser/autowait.rs` | SPA auto-wait, `wait_for` (`selector`, `text`, `url_contains`), and dialog-aware stabilization |
| `src/browser/act.rs`, `src/browser/act_steps.rs`, `src/browser/transport.rs` | Single and multi-step `browser_act` execution (`click`, `fill`, `type`, `select`, `upload`, `navigate`, `emulate`, `block_urls`, `observe`) over the unified extension/CDP transport seam |
| `src/browser/inspect.rs` | `browser_inspect` modes (`text`, `console`, `network`, `cookies`, `set_cookies`, `sync_cookies`, `perf`, `pdf`, `fast_fetch`) |
| `src/browser/cdp/` | Native Chrome DevTools Protocol WebSocket multiplexer (`tokio-tungstenite`), dialog-aware input/eval racing, and managed headless Chromium lifecycle (`CREATE_NO_WINDOW` on Windows) |
| `src/browser/dom_js.rs` | Shadow DOM + same-origin iframe `[N]` element mapping and Set-of-Mark badge overlay scripts |
| `src/browser/fetch.rs` | Zero-browser SSRF-validated `fast_fetch` (`reqwest`) and cross-profile cookie sync |
| `src/fs_ops/mod.rs` | Filesystem router, `fs_list` (depth/hidden filtering), and atomic `fs_write` (write/append/mkdir/move/delete/PDF) |
| `src/fs_ops/read.rs` | `fs_read` with `mode="outline"`, UTF-8-safe `max_chars` + `next_offset` pagination, PDF/DOCX/XLSX extraction, native image blocks, and SSRF-safe URL fetch |
| `src/fs_ops/edit.rs` | Atomic multi-hunk `fs_edit` (`replace_all`, `dry_run` unified diffs, CRLF checks) backed by a 64 MB FIFO rollback store |
| `src/fs_ops/search.rs` | Gitignore-aware ripgrep-speed filename and content search (`fs_search`) with regex/literal and glob filtering |
| `src/desktop/` | Modular non-focus-stealing background desktop GUI client (`cua-driver` / X11 MPX virtual pointer & keyboard + `xrandr` display isolation + Windows UIA + AT-SPI2 + `mode="hybrid"` capture + `wait_ms` + clipboard) |
| `src/shell/` | Audited `shell_exec` (child env scrubbing, process-group timeouts/reaping, `CREATE_NO_WINDOW` on Windows, `sudo --preserve-env`) and persistent `portable-pty` sessions (512 KB monotonic ring buffer, `wait_for`, `wait_idle_ms`, signals) |
| `src/sysinfo_mod.rs` | Host briefing (`about_this_machine`) and live hardware/disk/port/systemd/Windows service/Docker/Tailscale snapshot (`system_info`) |
| `src/admin_ui/` | Modular loopback Control Center (`/ui`, `/api/admin/*`; `handlers.rs`, `http.rs`, `tunnel.rs`, `present.rs`, and modular vanilla JS `portal.js`, `console.js`, `guide.js`, `activity.js`, `utilities{,_activity,_settings}.js`) using `env!("CARGO_PKG_VERSION")`, hot-reloaded `policy.json`, exact-match `/api/admin/test-link` SSRF guard, and headless `cloudflared` Quick Tunnel (`--config ""`) |
| `src/tui.rs` | Native `crossterm` terminal Control Center (`mini-mcpd --tui`) |
| `src/metrics.rs` | Atomic request, error, latency, and active-session counters exposed on loopback-only `/metrics` |

## Request Pipeline

```
Client (HTTP POST JSON-RPC 2.0)
  -> Axum router_handler (10 MB bounded body, security & CSP headers)
  -> PolicyStore::resolve_for_request (subtle::ConstantTimeEq on global or per-agent secret path)
  -> PermissionSet + agent_id attached to request context
  -> mcp::handle_rpc (initialize / ping / tools/list filtered by policy / tools/call)
  -> Policy & Guard enforcement (tool mode, path allow/deny, symlink guard, command guard, SSRF filter)
  -> Domain engine (shell | fs_ops | ext_bridge -> browser | desktop | sysinfo | batch)
  -> Rotating audit.jsonl + Metrics snapshot -> JSON-RPC 2.0 response
```

- `tools/list` dynamically filters tool schemas by the caller's `PermissionSet`, keeping prompt overhead minimal (e.g., 5 browser tools vs. all 21 unified tools).
- `batch` executes sequential or parallel chains in one round-trip, supporting per-step `retries`/`retry_delay_ms`, `${{steps.<id>.<field>}}` expressions, and automatic hoisting of returned `image` blocks into top-level MCP content.

## Extension Bridge, Native CDP & Hybrid Grounding

- **MV3 Extension Bridge (`/ws/ext`)**: `extension/` connects to `ws://127.0.0.1:8790/ws/ext` (kept alive via `chrome.alarms`) with zero `--remote-debugging-port` flags. Each agent receives its own isolated unfocused window (`chrome.windows.create({ focused: false })`), color-coded Chrome Tab Group (`⚡ <Agent Name>`), and optional zero-overhead animated cursor/viewport frame.
- **Dual-Profile Native CDP Fallback**: When the extension is disconnected or CDP is explicitly requested, `src/browser/` falls back to native WebSocket CDP — auto-launching an isolated headless `agent` Chromium or attaching to a `user` Chrome session.
- **Set-of-Mark `hybrid` Grounding**: `browser_snapshot(mode="hybrid")` overlays zero-layout-impact `[1]..[N]` badges, captures a compact JPEG (`quality=55`), removes the overlay, and returns both the semantic ARIA/DOM map and annotated screenshot in one call; `desktop_observe(mode="hybrid")` pairs the AT-SPI2 semantic map with a 1024 px screenshot.
- **Zero-Browser Static Fetch**: `browser_inspect(fast_fetch)` reads static pages over `reqwest` with full SSRF validation and zero browser RAM.

## Policy, Multi-Agent Isolation, Tunnels & Resilience

- **Loopback Control Center & Tunnel Isolation**: `/ui` and `/api/admin/*` require TCP loopback peers (`127.0.0.1` / `::1`), valid local `Host` headers, and zero proxy-forwarding headers, while `/api/admin/test-link` enforces an exact-match loopback SSRF guard. Permanent Cloudflare Tunnels bind via `public_base_url`; ephemeral Quick Tunnels spawn `cloudflared` with `--config ""` (and `CREATE_NO_WINDOW` on Windows) so local `~/.cloudflared/config.yml` rules are never inherited.
- **Per-Agent Capability URLs & Child Env Scrubbing**: Each agent in `policy.json` gets a high-entropy URL path and scoped `PermissionSet` (`allowed_paths`/`denied_paths`, `max_fs_depth`, `allow_sudo`, `allow_destructive`, `allow_network_fetch`). Child processes launched by `shell_exec` and `pty_start` have sensitive daemon environment variables scrubbed.
- **Windows Headless `CREATE_NO_WINDOW` Invariant**: Every Windows-reachable `Command::new(...)` call sets `0x0800_0000` (`CREATE_NO_WINDOW`), verified automatically by `scripts/check_guardrails.sh` and cross-compiled via `make verify-win`.
- **Systemd Resilience**: Linux user units (`systemd/mini-mcpd.service`) use portable `%h`/`%t` specifiers with `StartLimitIntervalSec=0` and `Restart=always`, ensuring continuous self-healing without restart-burst lockouts.
