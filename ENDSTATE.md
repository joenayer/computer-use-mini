# ENDSTATE.md — Canonical End-State Checklist & Priority Roadmap

> **Mandatory Pre-Work Read**: Every contributor and AI agent must read this file alongside `AGENTS.md` and `CONSTRAINTS.md` before starting work. Work strictly from **top to bottom**—core cross-platform reliability, browser/desktop parity, and security guards FIRST; secondary distribution and polish LATER.
> **Verification Rule**: Only mark an item `- [x]` after live or CI verification passes; every `- [x]` item must include concrete verification evidence in parentheses (`verified ...`). Enforced mechanically by Guardrail #34 in `scripts/check_guardrails.sh`.

## P0 — Core Cross-Platform Reliability, Daemon Lifecycle & Live E2E Parity
- [x] **Linux Headless Daemon (`mini-mcpd.service`)**: Running 24/7 via `systemd --user` on `127.0.0.1:8790` with `tools: 21`, `status: ok`, and 9/9 sibling user MCP services active (verified live Dec 16, 2026: `mini-mcpd --doctor --json` `ok: true`, 8/8 checks).
- [x] **Windows 11 Headless Daemon (`ComputerUseMiniMcp`)**: Running 24/7 on Drive D (`D:\computer-use-mini\bin\mini-mcpd.exe`) with `MainWindowHandle=0`, zero console flashes, and `CREATE_NO_WINDOW` enforced on every Windows `Command::new()` call (verified live Dec 16, 2026: `mini-mcpd.exe --doctor --json` `ok: true`, 7/7 checks, Guardrail #4).
- [x] **HTTP Core Endpoints (`/health`, `/ui`, `/icon.png`, `/favicon.ico`)**: `/health` JSON schema, SSR version pill on `/ui`, Chrome onboarding hooks, PNG signature, and SVG GET/HEAD `/favicon.ico` verified on both OSes (verified live Dec 16, 2026: `tests/e2e_suite.py` 43/43 PASS on Linux & Windows).
- [x] **MCP Protocol Handshake & Error Paths**: `initialize` (`2025-03-26`, `mcp-session-id`), `ping`, `tools/list` (21 tools), `-32601` unknown method, `-32700` invalid JSON, and `isError: true` unknown tool (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **OAuth Upstream Proxy (`401` on `/mcp`)**: Unauthenticated `POST /mcp` returns HTTP `401` cleanly without leaking secret path (verified live Dec 16, 2026: `http.oauth_mcp_401_proxy` PASS on Linux & Windows).
- [x] **`about_this_machine` & `system_info` (Tailscale Fallback)**: Default Tailscale install-path fallback on Windows/macOS and hardware/tailscale sections return cleanly (verified live Dec 16, 2026: `tailscale_ipv4: "100.70.23.31"` on Windows, `"100.113.144.8"` on Linux).
- [x] **`shell_exec` Cross-Platform Execution**: Happy path (`bash` on Linux, PowerShell on Windows), Linux `sudo: true` (`whoami==root`), missing-arg error, and timeout handling (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Persistent PTY / ConPTY Lifecycle (`pty_start`, `pty_io`, `pty_manage`)**: Interactive Python REPL state persistence, terminal resize (`100x30`), process list, kill, and unknown-session error path (verified live Dec 16, 2026: Linux PTY & Windows ConPTY `MATH=83810205`).
- [x] **Filesystem Full CRUD (`fs_read`, `fs_write`, `fs_edit`, `fs_search`, `fs_list`)**: `mkdir`, write, append, full/tail/batch read, single/multi-hunk edit + diff, rollback, content/file search, dir/file list, move, and delete (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Cross-Domain `batch` & Step Chaining**: 5-domain batch, nested-batch fail-closed rejection, `${{steps.open.tab_id}}` browser chain, 6-step fs write→edit→verify→rollback→delete chain, and `retries` schema (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Admin Auto-Update API & Policy Normalization**: `GET /api/admin/state` `update` block + `PUT /api/admin/policy` roundtrip, channel lowercasing, interval clamping (`168h`), and blank `extension_dir` clearing (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Full Live E2E Suite Parity (`tests/e2e_suite.py`)**: 100% Windows-portable suite (`IS_WINDOWS`, `tasklist` RSS, secret-path fallback, UTF-8 console, `[window_id: ...]`) passing on both OSes (verified live Dec 16, 2026: 43/43 PASS on Linux Mini & 43/43 PASS on Windows 11 `DESKTOP-59PPD4C`).

## P1 — Browser Extension (MV3), CDP & Desktop Automation Parity
- [x] **Signed-In Chrome MV3 Extension Connection**: Connected cleanly on Linux Chrome 156 and Windows Chrome 158 with zero `chrome.debugger` banners and `<= 8` manifest permissions (verified Dec 16, 2026: Guardrail #19, live `/health`).
- [x] **Browser Tabs, Snapshot, Diff, Act, Eval & PDF**: `list`, `open`, `navigate`, `snapshot`, `since="latest"` diff (`no change` / `+ [`), multi-step fill+click with `observe=true`, `eval`, `inspect` (text/network/cookies/pdf), invalid `tab_id` error, and `close` (verified live Dec 16, 2026: Linux PDF `23,386 B`, Windows PDF `49,729 B`).
- [x] **Hybrid Browser Grounding (`mode="hybrid"`)**: `browser_snapshot` and `browser_act(observe="hybrid")` return both semantic text and valid JPEG image blocks (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **SPA Auto-Wait & Navigating Click Settling**: Delayed DOM injection clicked automatically without manual sleep; navigating `<a>` click settles cleanly onto `/page2` with semantic snapshot (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **MV3 Action Parity (`emulate`, `block_urls`, `drag`, `upload`, `fetch_url`, `press_key`)**: Viewport `390x844` + dark mode, URL blocking, drag events, file input upload, in-tab `fetch_url` `200`, and `Control+Shift+a` modifier keys (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Two-Phase Tab Handoff (`release` → Return → `finish` → `close`)**: Schema includes `release`/`close`/`finish`/`all` and live handoff preserves tab across return (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Hostile-DOM & Extension Unit Regression Suites**: WeakMap refs, shadow DOM/iframe redaction, time/node budgets, and zero bare catches/eval (verified Dec 16, 2026: 45/45 `ext_unit_tests`, 15/15 `tests/hostile_dom_e2e.mjs`, Guardrails #16/#21–#25).
- [x] **Desktop Observe (`health`, `windows`, `apps`, `screen`, `hybrid`, auto-target)**: Explicit `pid`/`window_id` hybrid screenshot+tree and automatic active-window targeting (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Desktop Act, Clipboard Roundtrip & Advanced Config**: Safe `move_cursor` + `wait_ms=25` + invalid-action error, clipboard read/write/verify with restore, and `get_config` + unsupported-op error (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Windows `desktop_observe(mode="hybrid")` PID-Only Auto-Resolution**: `find_window_id_for_pid` / `resolve_missing_hybrid_target` in `src/desktop/window_select.rs` automatically resolves the primary `window_id` from `list_windows` when only `pid` is provided (verified live Dec 16, 2026 on Windows 11 `DESKTOP-59PPD4C`: `desktop_observe({"mode":"hybrid","pid":58520})` returned `isError=False`, `blocks=2` `text,image`, plus unit test).

## P2 — Security Guards, CI/CD & Repo Engineering
- [x] **Shell Destructive-Command Guard**: Blocks `rm -rf /`, `systemctl stop mini-mcpd`, `docker stop foo`, `pkill cloudflared`, Windows `rd /s/q`, and `find -O3` bypasses (verified live Dec 16, 2026: 4/4 live blocks on Linux & Windows + `src/guard_tests.rs`).
- [x] **Filesystem Protected-Path Guard**: Blocks deletion of `/`, `/etc`, `/usr` on Unix and `C:\`, `C:\Windows`, `C:\Program Files`, expanded `~` paths on Windows/Unix (verified live Dec 16, 2026: 3/3 live blocks on Linux & Windows).
- [x] **SSRF Guard (`fast_fetch` & `src/net_guard.rs`)**: Single-sourced `is_blocked_ip` blocks `127.0.0.1:8790`, `169.254.169.254`, `file:///etc/passwd`, and `file:///C:/Windows/win.ini` (verified live Dec 16, 2026: 3/3 live blocks + Guardrail #18).
- [x] **Admin HTTP CSRF, Host & Proxy-Header Guards**: Spoofed `Host: evil.com` → `403`, cross-origin `Origin: https://evil.com` on 3/3 extension endpoints → `403`, and `X-Forwarded-For`/`Forwarded` on admin routes → `403` (verified live Dec 16, 2026: Linux & Windows `tests/e2e_suite.py`).
- [x] **Rust Memory/Panic/Suppressor Safety & Cross-Compile**: `unsafe_code = "forbid"`, zero prod unwrap/expect calls, zero prod panic/stub/dbg macros, zero prod `#[allow(...)]`, and `x86_64-pc-windows-gnu` clippy clean (verified Dec 16, 2026: Guardrails #2/#14/#15/#27/#29/#30, 332/332 Rust tests).
- [x] **DOM/UI XSS & CSP Hygiene**: Zero raw `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`, zero `eval()`, zero inline `on*=` handlers, and zero external CDNs in `ui.html` (verified Dec 16, 2026: Guardrails #9/#17/#23/#28).
- [x] **Repo Contract Parity (`AGENTS.md`, `CONSTRAINTS.md`, `ENDSTATE.md`)**: Linked as mandatory pre-work reads and enforced by Guardrail #34 (verified Dec 16, 2026: 34/34 guardrails).
- [ ] **Woodpecker CI Active Pipeline Registration**: Register `joenayer/computer-use-mini` in the local Woodpecker CI server (`http://127.0.0.1:8000`) so every push and PR automatically runs `.woodpecker/ci.yml` (currently only 4 sibling repos are registered).
- [x] **Automated Live `cargo audit` Gate Verification**: `cargo audit --file Cargo.lock --deny warnings` scanned 243 crate dependencies with 0 vulnerabilities and 0 warnings (verified live Dec 16, 2026; `.woodpecker/ci.yml` enforces `--deny warnings`).

## P3 — Full MCP/CLI Agent Parity & Package Distribution

> Granular trackable GTM & 10,000-star distribution checklist: [docs/GTM_ENDSTATE.md](docs/GTM_ENDSTATE.md).

- [x] **Multi-Client `--mcp-config` CLI & Admin API**: Generates ready-to-paste configs for `claude`, `cursor`, `vscode`, `gemini`, and `codex` (`codex-cli` alias) with `--agent`, `--local`, and `--port` overrides (verified Dec 16, 2026: Rust unit tests + live `tests/e2e_suite.py` CLI check).
- [x] **CLI `--doctor --json` & `--status --json`**: Returns structured pass/fail diagnostics on both Linux and Windows (verified live Dec 16, 2026: `ok: true` on both hosts).
- [x] **Homebrew, Scoop & `cargo-binstall` Distribution**: `brew install joenayer/tap/computer-use-mini`, `scoop install computer-use-mini`, and `[package.metadata.binstall]` overrides in `Cargo.toml` (verified via PR #18 & tap/bucket repos).
- [x] **Flagship Website (`gh-pages`), `README.md` & 10 Merged Awesome-List PRs**: Interactive demo, 27s narrated launch video, 5 live directories (`mcpservers.org`, `glama.ai`, `ai-powered.com`, `claudepluginhub.com`, `libhunt.com`), and 10 merged external PRs (verified Dec 16, 2026).
- [ ] **End-to-End Self-Update & Auto-Reload Verification**: Verify `--update` + Control Center update flow + automatic Chrome extension reload on both Linux and Windows on the next public release.
- [ ] **WinGet Package Approval (`microsoft/winget-pkgs#508635`)**: Complete owner CLA comment (`@microsoft-github-policy-service agree`) and Microsoft Defender false-positive submission (manual owner action).
- [ ] **`crates.io` Publish (`mini-mcpd`)**: Run `cargo login` and publish `mini-mcpd` (manual owner action).
- [ ] **AUR Package Push (`computer-use-mini-bin`)**: Push verified `PKGBUILD`/`.SRCINFO` using `~/.ssh/aur` (manual owner action).
- [ ] **Chrome Web Store Submission (`hdbpjccfacpdlaamhipjfojhdbgajike`)**: Publish draft MV3 extension via Chrome Web Store Developer Dashboard (manual owner action).
- [ ] **Community Issues (#5 Arch AUR PKGBUILD, #6 Wayland Guide) & Launch Blasts**: Resolve community PRs and execute Show HN, r/LocalLLaMA, r/ClaudeAI, r/rust, and Dev.to launch posts once 1-click registries are green.

## P4 — Footprint Budgets, Latency Ceilings & Secondary Polish
- [x] **Daemon Memory Footprint (`< 20 MB` RSS/WS)**: `17.3 MB` RSS on Linux Mini and `13.56 MB` WS on Windows 11 Drive D (verified live Dec 16, 2026).
- [x] **Warm `system_info` Latency (`< 50 ms`) & 20-Burst Concurrency**: `0.82 ms` warm on Linux (`20-Burst p50=3.5 ms, max=8.4 ms`) and `2.70 ms` warm on Windows (`20-Burst p50=3.4 ms, 0% errors`) (verified live Dec 16, 2026).
- [x] **MCP Schema Token Budget (`< 5,000` est. tokens)**: 21 tools within ceiling at `4,415 / 5,000` estimated tokens (verified Dec 16, 2026: Guardrail #26).
- [x] **MCP Schema Token Headroom (`< 4,500 / 5,000`)**: Trimmed redundant schema prose by 327 tokens (`18,968` → `17,660` chars, `4,415 / 5,000` est. tokens) with zero tool/parameter/enum removals (verified Dec 16, 2026: Guardrail #26, 332/332 Rust tests).
- [ ] **Nix/NixOS `flake.nix` & Additional Client Guides**: Add `flake.nix` and expanded framework guides in `docs/guides/`.
