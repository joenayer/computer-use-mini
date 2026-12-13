# Domain Glossary — `computer-use-mini` (`mini-mcpd`)

Canonical domain terminology for `computer-use-mini`. Code, ADRs, guardrails, and user-facing documentation should use these terms consistently.

## Core Architecture & Transport

### `BrowserTransport`
The unified internal abstraction separating MCP browser tool semantics (`browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect`) from the underlying browser control backend. Routes requests to either the **MV3 Extension Adapter** (default for signed-in `profile="user"` sessions) or the **CDP Adapter** (fallback and isolated `profile="agent"` sessions) while enforcing a single response and capability contract.

### `MV3 Extension Adapter`
The browser transport backend powered by the unpacked Chrome Manifest V3 extension (`extension/`) communicating with `mini-mcpd` over the loopback WebSocket bridge `/ws/ext` (`src/ext_bridge.rs`). Operates without `--remote-debugging-port`, keeps its service worker alive via `chrome.alarms`, isolates each agent in an unfocused window and color-coded Chrome Tab Group (`⚡ <Agent>`), and supports interactive 2FA/CAPTCHA handoffs.

### `CDP Adapter`
The native Chrome DevTools Protocol transport backend (`src/browser/cdp/`, built on `tokio-tungstenite`). Provides dual-profile automation: auto-launching an isolated headless `agent` Chromium instance (with `CREATE_NO_WINDOW` on Windows and `--password-store=basic --use-mock-keychain` on Linux) or attaching to a `user` Chrome debugging endpoint when the MV3 extension is unavailable or `profile="agent"` is explicitly requested.

### `Set-of-Mark (Hybrid) Grounding`
A single-call observation mode (`mode="hybrid"`) combining a structured semantic accessibility/DOM tree with a compact annotated screenshot. In `browser_snapshot(mode="hybrid")`, zero-layout-impact `[1]..[N]` badges are temporarily overlaid before capturing a JPEG (`screenshot_quality` configurable); in `desktop_observe(mode="hybrid")`, an AT-SPI2/UIA semantic tree is paired with a 1024 px screenshot.

### `HandoffHub` (`ask_user`)
The human-in-the-loop pause/resume coordinator (`src/handoff.rs`) triggered by `browser_act(action="ask_user")`. Pauses an agent on login, 2FA, or CAPTCHA screens, surfaces an OS notification and `/ui` **Action Required** banner, and resumes execution with a fresh snapshot once the operator completes the step.

## Control Plane & Policy

### `AdminControl`
The loopback-only administrative control plane (`src/admin_ui/`) serving `/ui` and `/api/admin/*`. Enforces TCP loopback peer verification (`127.0.0.1` / `::1`), `Host` and CSRF origin checks, bounded request bodies, uniform JSON error responses, live `policy.json` editing, exact-match `/api/admin/test-link` SSRF protection, and `cloudflared` Quick Tunnel (`--config ""`) lifecycle management.

### `PolicyStore`
The thread-safe policy repository (`src/policy/`) owning `policy.json` persistence, hot reload, schema normalization, constant-time capability URL resolution (`subtle::ConstantTimeEq`), per-agent profile lifecycle (`AgentProfile`), and runtime tool/path authorization (`enforce_tool_policy`).

### `PermissionSet`
The per-agent or global authorization matrix stored in `PolicyConfig`. Maps each of the 21 MCP tools to a `ToolLevel` (`full`, `read_only`, `scoped`, `off`) and defines filesystem path allow/deny lists, `max_fs_depth`, `allow_sudo`, `allow_destructive`, and `allow_network_fetch` flags. Also drives dynamic `tools/list` schema filtering.

### `Capability URL`
A high-entropy, constant-time-matched HTTPS/HTTP endpoint path (`/<secret>/mcp`) minted by `PolicyStore` for the global daemon or an individual `AgentProfile`. Enables single-URL zero-step MCP connections from cloud clients without multi-step OAuth flows.

## Security & Host Execution

### `Protected Path Guard`
The symlink-aware filesystem and command defense layer (`src/guard.rs`). Resolves canonical paths with a 40-hop symlink cap (`resolve_canonical_path`), blocks writes/deletes to critical OS and daemon paths (`PROTECTED_PATHS`, Windows system directories, and protected services), normalizes shell/PowerShell evasion patterns (`check_command_guard`), and writes every audited action to a rotating JSONL log (`audit.jsonl` via `sync_channel(4096)`).

### `Session / PTY`
A persistent interactive pseudo-terminal managed by `src/shell/` via `portable-pty` (`pty_start`, `pty_io`, `pty_manage`). Backed by a 512 KB monotonic ring buffer, supporting ANSI stripping, `wait_for` pattern matching, `wait_idle_ms` stabilization, child environment scrubbing, and process-group reaping across calls.

### `Headless Windows Host`
A Windows execution target where `mini-mcpd` runs completely without visible console windows (`MainWindowHandle=0`). Enforced by requiring every Windows-reachable `Command::new(...)` call to set `CREATE_NO_WINDOW` (`0x0800_0000`), launching Scheduled Tasks via `wscript.exe //B //NoLogo` (`SW_HIDE`), and cross-verifying with `make verify-win`.

### `Guardrail`
An automated, non-negotiable repository invariant enforced locally and in Woodpecker CI by `scripts/check_guardrails.sh` (16 checks covering Woodpecker-only CI, `unsafe_code = "forbid"`, 11-file version parity via `scripts/bump_version.sh --check`, Windows `CREATE_NO_WINDOW`, zero clutter/PII leakage, syntax hygiene, `src/` file-size ratchets, `/ui` integrity, release-asset parity, extension hygiene, OSS community files, panic-free production Rust, and extension JS/manifest integrity).
