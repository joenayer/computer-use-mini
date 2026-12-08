# Architecture

`computer-use-mini` (`mini-mcpd`) compiles a full-stack computer-use and browser-use MCP server into a single zero-`unsafe` Rust binary (`[lints.rust] unsafe_code = "forbid"`).

## Module Map

| Module | Responsibility |
| :--- | :--- |
| `src/main.rs` | CLI (`--check`, `--print-url`, `--mcp-config`, `--print-tools`, `--tui`, `--gui`), Axum HTTP router, constant-time capability URL dispatch, `/health`, `/metrics`, `/ui`, optional OAuth proxy |
| `src/mcp.rs` | JSON-RPC 2.0 / MCP (`2025-06-18` / `2025-03-26`) protocol handler, 21 strict-schema tool definitions, `batch` orchestration (`${{steps.<id>.<field>}}` interpolation + native image hoisting) |
| `src/policy.rs` | `PolicyStore` & `PermissionSet` — global and per-agent capability URLs, per-tool access levels (`full` / `read_only` / `off`), path allow/deny lists, sudo/destructive/network gates |
| `src/guard.rs` | Defense-in-depth guards: symlink-aware Protected Path Guard (40-hop cap), hardened command/interpreter Guard, SSRF DNS/IP/redirect filter, rotating JSONL audit log (`sync_channel(4096)`) |
| `src/browser.rs` | Dual-profile native CDP engine (`user` + `agent`), WebSocket CDP multiplexer, Shadow DOM + iframe coordinate mapping, O(N) `since="latest"` ARIA/DOM diffs, WebP/JPEG screenshots, cookie sync, Web Vitals, `fast_fetch` |
| `src/desktop.rs` | Non-focus-stealing background desktop GUI client (`cua-driver` / X11 MPX virtual pointer & keyboard + xrandr display isolation + AT-SPI2 accessibility tree + clipboard) |
| `src/shell.rs` | Audited `shell_exec` (process-group timeouts/reaping, `sudo --preserve-env`) and persistent `portable-pty` sessions (512 KB ring buffer, `wait_for`, `wait_idle_ms`, signals) |
| `src/fs_ops.rs` | `fs_list`, `fs_read` (outline mode, UTF-8 chunking, PDF/DOCX/XLSX/native image blocks), `fs_search` (gitignore-aware ripgrep), atomic `fs_write`, multi-hunk `fs_edit` (`dry_run` + 64 MB FIFO rollback store) |
| `src/sysinfo_mod.rs` | Host briefing (`about_this_machine`) and live hardware/disk/port/systemd/Docker/Tailscale snapshot (`system_info`) |
| `src/admin_ui.rs` | Localhost Web Control Center (`/ui`, `/api/admin/*`) for live policy management and per-agent capability URLs |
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
  -> Domain engine (shell | fs_ops | browser | desktop | sysinfo | batch)
  -> Rotating audit.jsonl + Metrics snapshot -> JSON-RPC 2.0 response
```

- `tools/list` dynamically filters tool schemas based on the caller's `PermissionSet`, keeping prompt token overhead minimal (e.g., 5 browser tools for a browser-only agent vs. all 21 tools for full access).
- `batch` executes sequential or parallel tool chains in one round-trip, resolving `${{steps.<id>.<field>}}` expressions and hoisting returned `image` blocks into top-level MCP content.

## Dual-Profile Native CDP

`src/browser.rs` communicates directly with Chromium/Chrome over native Chrome DevTools Protocol WebSockets (`tokio-tungstenite`) with zero Node.js or Playwright middleware:

- **`agent` profile (default)**: Auto-launches an isolated headless Chromium instance with a dedicated `--user-data-dir` and CDP port (`MINI_MCP_CDP_PORT`) for clean, reproducible automation.
- **`user` profile**: Attaches to an existing logged-in browser session over CDP for authenticated workflows, with explicit `set_cookies` / `sync_cookies` support between profiles.
- **Low-token observation**: Enables required CDP domains concurrently, traverses open Shadow DOM and same-origin iframes into compact `[N]` interactive refs, and computes O(N) `since="latest"` structural diffs to avoid resending unchanged trees.
- **Zero-browser static fetch**: `browser_inspect(fast_fetch)` uses `reqwest` with full SSRF validation to read static pages in milliseconds without spawning Chromium.

## Policy & Multi-Agent Isolation

- **Per-Agent Capability URLs**: Each agent entry in `policy.json` receives its own high-entropy URL path and scoped `PermissionSet` (tool toggles, `allowed_paths`/`denied_paths`, `max_fs_depth`, `allow_sudo`, `allow_destructive`, `allow_network_fetch`). Requests to unknown paths fall through to an optional OAuth upstream or return `401 Unauthorized`.
- **Non-Focus-Stealing Desktop Isolation (X11 MPX + `xrandr`)**: `src/desktop.rs` routes GUI actions through the background X11/AT-SPI2 driver using dedicated virtual master pointer/keyboard devices (X11 MPX) and isolated virtual display regions (`xrandr`), allowing agents to inspect and interact with desktop apps without hijacking the user's cursor, keyboard focus, or active window.
- **Defense-in-Depth Guards**: Even when a tool is permitted by policy, `src/guard.rs` blocks destructive system/infrastructure operations unless `confirm_destructive=true` is explicitly passed and records privileged operations to `logs/audit.jsonl`.
