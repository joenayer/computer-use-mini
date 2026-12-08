# Architecture

`computer-use-mini` (`mini-mcpd`) compiles a full-stack computer-use and browser-use MCP server into a single zero-`unsafe` Rust binary (`[lints.rust] unsafe_code = "forbid"`).

## Module Map

| Module | Responsibility |
| :--- | :--- |
| `src/main.rs` | CLI (`--check`, `--print-url`, `--mcp-config`, `--print-tools`, `--tui`, `--gui`), Axum HTTP router, constant-time capability URL dispatch, `/ws/ext`, `/health`, `/metrics`, `/ui`, optional OAuth proxy |
| `src/mcp.rs` | JSON-RPC 2.0 / MCP (`2025-06-18` / `2025-03-26`) protocol handler, 21 strict-schema tool definitions, `batch` orchestration (`${{steps.<id>.<field>}}` interpolation + native image hoisting) |
| `src/policy.rs` | `PolicyStore` & `PermissionSet` — global and per-agent capability URLs, per-tool access levels (`full` / `read_only` / `scoped` / `off`), path allow/deny lists, sudo/destructive/network gates |
| `src/guard.rs` | Defense-in-depth guards: symlink-aware Protected Path Guard (40-hop cap), hardened command/interpreter Guard, SSRF DNS/IP/redirect filter, rotating JSONL audit log (`sync_channel(4096)`) |
| `src/ext_bridge.rs` | Loopback WebSocket bridge (`/ws/ext`) for the MV3 browser extension (`extension/`), routing tab/snapshot/act/hybrid commands to per-agent isolated unfocused windows |
| `src/browser/mod.rs` | Browser tool router (`browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect`), extension-first dispatch with dual-profile (`user` + `agent`) CDP fallback |
| `src/browser/cdp.rs` | Native Chrome DevTools Protocol WebSocket multiplexer (`tokio-tungstenite`), dialog-aware input/eval racing, and managed headless Chromium lifecycle |
| `src/browser/dom_js.rs` | Shadow DOM + same-origin iframe `[N]` element mapping, Set-of-Mark `mode="hybrid"` badge overlay/capture, and O(N) `since="latest"` structural diffs |
| `src/browser/fetch.rs` | Zero-browser SSRF-validated `fast_fetch` (`reqwest`) and cross-profile cookie sync (`set_cookies` / `sync_cookies`) |
| `src/fs_ops/mod.rs` | Filesystem router, `fs_list` (depth/hidden filtering), and atomic `fs_write` (write/append/mkdir/move/delete/PDF) |
| `src/fs_ops/read.rs` | `fs_read` with `mode="outline"`, UTF-8-safe `max_chars` + `next_offset` pagination, PDF/DOCX/XLSX extraction, native image blocks, and SSRF-safe URL fetch |
| `src/fs_ops/edit.rs` | Atomic multi-hunk `fs_edit` (`replace_all`, `dry_run` unified diffs, CRLF checks) backed by a 64 MB FIFO rollback store |
| `src/fs_ops/search.rs` | Gitignore-aware ripgrep-speed filename and content search (`fs_search`) with regex/literal and glob filtering |
| `src/desktop.rs` | Non-focus-stealing background desktop GUI client (`cua-driver` / X11 MPX virtual pointer & keyboard + `xrandr` display isolation + AT-SPI2 + `mode="hybrid"` capture + clipboard) |
| `src/shell.rs` | Audited `shell_exec` (process-group timeouts/reaping, `sudo --preserve-env`) and persistent `portable-pty` sessions (512 KB monotonic ring buffer, `wait_for`, `wait_idle_ms`, signals) |
| `src/sysinfo_mod.rs` | Host briefing (`about_this_machine`) and live hardware/disk/port/systemd/Docker/Tailscale snapshot (`system_info`) |
| `src/admin_ui.rs` | Loopback Web Control Center (`/ui`, `/api/admin/*`) for hot-reloaded `policy.json` editing and per-agent provisioning |
| `src/tui.rs` | Native `crossterm` terminal Control Center (`mini-mcpd --tui`) |
| `src/metrics.rs` | Atomic request, error, latency, and active-session counters exposed on `/metrics` |

## Request Pipeline

```
Client (HTTP POST JSON-RPC 2.0)
  -> Axum router_handler (10 MB bounded body, security headers)
  -> PolicyStore::resolve_for_request (subtle::ConstantTimeEq on global or per-agent secret path)
  -> PermissionSet attached to request context
  -> mcp::handle_rpc (initialize / ping / tools/list filtered by policy / tools/call)
  -> Policy & Guard enforcement (tool mode, path allow/deny, symlink guard, command guard, SSRF filter)
  -> Domain engine (shell | fs_ops | ext_bridge -> browser | desktop | sysinfo | batch)
  -> Rotating audit.jsonl + Metrics snapshot -> JSON-RPC 2.0 response
```

- `tools/list` dynamically filters tool schemas by the caller's `PermissionSet`, keeping prompt overhead minimal (e.g., 5 browser tools vs. all 21 unified tools).
- `batch` executes sequential or parallel chains in one round-trip, resolving `${{steps.<id>.<field>}}` expressions and hoisting returned `image` blocks into top-level MCP content.

## Extension Bridge, Native CDP & Hybrid Grounding

- **MV3 Extension Bridge (`/ws/ext`)**: `extension/` connects to `ws://127.0.0.1:8790/ws/ext` (kept alive via `chrome.alarms`) with zero `--remote-debugging-port` flags. Each agent receives its own isolated unfocused window (`chrome.windows.create({ focused: false })`) so concurrent agents browse without stealing user focus.
- **Dual-Profile Native CDP Fallback**: When the extension is disconnected or CDP is explicitly requested, `src/browser/` falls back to native WebSocket CDP — auto-launching an isolated headless `agent` Chromium or attaching to a `user` Chrome session.
- **Set-of-Mark `hybrid` Grounding**: `browser_snapshot(mode="hybrid")` overlays zero-layout-impact `[1]..[N]` badges, captures a compact JPEG (`quality=55`), removes the overlay, and returns both the semantic ARIA/DOM map and annotated screenshot in one call; `desktop_observe(mode="hybrid")` pairs the AT-SPI2 semantic map with a 1024 px screenshot.
- **Zero-Browser Static Fetch**: `browser_inspect(fast_fetch)` reads static pages over `reqwest` with full SSRF validation and zero browser RAM.

## Policy, Multi-Agent Isolation & Systemd Resilience

- **Per-Agent Capability URLs**: Each agent in `policy.json` gets a high-entropy URL path and scoped `PermissionSet` (`allowed_paths`/`denied_paths`, `max_fs_depth`, `allow_sudo`, `allow_destructive`, `allow_network_fetch`). Unknown paths fall through to an optional OAuth upstream or return `401 Unauthorized`.
- **Non-Focus-Stealing Desktop Isolation (X11 MPX + `xrandr`)**: `src/desktop.rs` drives GUI actions via dedicated virtual master pointer/keyboard seats and optional virtual display regions without hijacking the user's cursor or active window.
- **Defense-in-Depth Guards**: `src/guard.rs` blocks destructive system/infrastructure operations unless `confirm_destructive=true` is explicitly passed and streams privileged operations to `logs/audit.jsonl`.
- **Systemd Resilience**: Production services run with `StartLimitIntervalSec=0` and `Restart=always`, ensuring `mini-mcpd` and its companion bridge services recover automatically from transient faults without hitting systemd start-limit lockouts.
