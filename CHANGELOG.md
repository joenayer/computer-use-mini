# Changelog

All notable changes to `computer-use-mini` (`mini-mcpd`) are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.10.29] - 2026-12-31

### Added
- **Windows PE `VersionInfo`, icon, manifest & Authenticode release CI (`build.rs`, `.github/workflows/release-windows.yml`, `#86`)**: Embedded full PE `VersionInfo` metadata, multi-size icon, and `asInvoker` / `PerMonitorV2` / UTF-8 manifest into `mini-mcpd.exe`, plus automated GitHub Actions Windows release packaging and Authenticode signing support.
- **Hardened GitHub Actions PR/push CI workflow (`.github/workflows/ci.yml`, Guardrail #163, `#207`)**: Added public GitHub Actions CI running Rust formatting/clippy, full Rust test suite (`601` tests), Chrome extension + Admin Portal unit tests (`84` tests), syntax verification, and all `171` mechanical guardrails.
- **Scoped browser snapshots (`root_ref` + `interactive_only`), custom port persistence & extra `connect` targets (`#86`, `#89`)**: Cut extension snapshot payload size by ~2×, added MV3/CDP parity for `root_ref` and `interactive_only`, persisted `listen_port` in `policy.json`, added `--preset browser-desktop` / `--port` / `--deny-path` to `--init`, and added `antigravity`, zero-clobber `codex` TOML, and `--export-mcp-json` targets.

### Security & Hardening
- **125 new mechanical guardrails (`46/46` → `171/171`, `scripts/check_guardrails.sh`)**:
  - **Confirm Gate exec-wrapper & shell hardening (`#127`–`#192`)**: Recursively unwraps and classifies 100+ Unix, Linux, container, Kubernetes, VM, SSH, cloud/PaaS, s6, skarnet execline, and GTFOBins exec wrappers plus `find -exec`/`-delete`, `xargs`, `env -S`, and top-level `batch` lockouts.
  - **Fail-fast parameter & policy validation parity (`#90`–`#126`)**: Enforced strict CDP/MV3 request validation parity across all browser tools, fail-fast validation across `fs_ops`, `shell`, `desktop`, `batch`, and `mcp`, plus hardened SSRF URL/IP, TOML, secret-path stability (`#85`), and admin policy PUT validation.
  - **Deep reliability & security module splits (`#193`–`#215`, including PRs `#202`–`#215`)**:
    - `#202` (Guardrail #158): Split `guard_paths.rs` and hardened Windows `rm`/path checks.
    - `#203` (Guardrail #159): Split `act_steps` state helpers and hardened micro-delta/frame-ref checks.
    - `#204` (Guardrail #160): Split `fs_ops` edit hints/tests and coalesced canonical multi-edit paths.
    - `#205` (Guardrail #161): Split `desktop/observe` parsing.
    - `#206` (Guardrail #162): Split MCP protocol & ergonomics tests.
    - `#207` (Guardrail #163): Hardened GitHub Actions PR/push CI workflow.
    - `#208` (Guardrail #164): Split browser inspect downloads & extractors.
    - `#209` (Guardrail #165): Eliminated 2-vCPU CI shell timeout test flake.
    - `#210` (Guardrail #166): Split `updater/apply.rs` into Windows/Unix modules.
    - `#211` (Guardrail #167): Split `handoff` desktop notifications & tests.
    - `#212` (Guardrail #168): Split TUI render/tests, capped admin HTTP reads, and sanitized TUI output.
    - `#213` (Guardrail #169): Split PTY I/O ops and closed pending-line guard bypasses.
    - `#214` (Guardrail #170): Split `fs_read` rich-format readers, bounded image/office I/O, and isolated Python `-I`.
    - `#215` (Guardrail #171): Split `fs_ops/search` tests, replaced TOCTOU `fs::read` with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` bounded reads + NUL rejection, capped glob length/regex memory, and fixed exact-boundary truncation in `fs_search` and `fs_list`.

### Performance & Reliability
- **Lighter binary, pooled SSRF HTTP client & zombie WS recovery (`#88`, `#89`, `#193`–`#196`)**: Switched release builds to `opt-level = "s"` with LTO, dropped unused `reqwest` `brotli` and pinned uncompressed HTML RSS, added 90s daemon idle watchdog + extension missed-pong recovery, bounded extension snapshot diff cache (64 LRU), zero-flash background tabs, and eliminated `executeScript` timeout misreporting.

## [0.10.28] - 2026-12-23

### Added
- **3-mode silent browser visibility & ~100-token built-in MCP instructions (`src/browser/tabs.rs`, `extension/lib/tabs.js`, `src/sysinfo_mod.rs`, `src/mcp/tool_defs.rs`, Guardrail #46)**: Added `visibility` (`headless` -> invisible `--headless=new` CDP agent profile, `background` -> minimized dedicated Chrome window with zero focus flash, `visible` -> active tab in user's current window) plus concise built-in MCP `initialize.result.instructions` routing ladder.
- **Read-only CLI client auditor & doctor policy checks (`mini-mcpd connect --list / --status`, `mini-mcpd doctor`, Guardrail #43)**: Audits 10 MCP clients safely and validates `policy.json` without mutating configs.
- **Atomic 9-client `--mcp-config --write` / `--dry-run` installer (`src/cli_mcp_write.rs`, `docs/CLIENTS.md`)**: Auto-detects native config paths across Claude Desktop, Cursor, VS Code, Gemini CLI, Codex (`~/.codex/mcp.json`), OpenCode, Windsurf, Zed, and Cline; merges safely without clobbering sibling servers, writes `.bak` backups on updates, and enforces `0600` permissions on Unix.
- **Zero-mock self-update E2E harness (`tests/e2e_self_update.py`)**: Verifies isolated daemon startup, GitHub ETag `304 Not Modified`, fail-closed tampered SHA-256 rejection, `--no-restart` extension swap + reload, full restart + watchdog + post-restart reload, and CLI `--update --json` flows end-to-end.
- **Cross-platform packaging & distribution**: Added Nix flake (`flake.nix`), Arch Linux AUR package (`packaging/aur/{PKGBUILD,.SRCINFO}`), `crates.io` (`cargo install mini-mcpd` / `cargo binstall mini-mcpd`), Official MCP Registry (`server.json`), and native AI-client plugin manifests (`.claude-plugin`, `.cursor-plugin`, `.codex-plugin`, `gemini-extension.json`).
- **Control Center (`/ui`) lifecycle & plugin management**: Added one-click daemon start/stop/restart controls, update status banner, and 9-client quick-connect copy snippets.

### Changed
- **Zero-focus-steal background Chrome automation**: Kept tab groups, snapshots, and actions running in the background without stealing OS window focus.
- **Leaner MCP schema & stricter code hygiene**: Trimmed MCP tool schemas to `4,415 / 5,000` estimated tokens across 21 tools, eliminated all `#[allow(...)]` suppressions in production Rust (Guardrail #30), and expanded mechanical guardrails to `46/46`.

### Fixed
- **Windows self-updater hardening (`src/updater/{apply.rs,extract.rs,tests.rs}`)**: Pauses the 1-minute `ComputerUseMiniMcp` watchdog via `disabled.flag` during binary swap, waits for `WaitForExit` with `5×250ms` handle retries, respects stopped daemon state in CLI `--update`, launches headlessly via `wscript.exe //B //NoLogo` with zero console flash, writes UTF-8 BOM on `.ps1` scripts for PowerShell 5.1, logs failures/rollbacks to `last_update.log`, and adds `%LOCALAPPDATA%` + lock-retry fallback to atomic extension swaps.
- **Unix self-update & extension reload (`src/updater/{mod.rs,apply.rs,github.rs}`)**: Fixed `--no-restart` extension reload and pending-reload retry, verified systemd `MainPID` ownership, and added loopback-only `MINI_MCP_UPDATE_BASE_URL` for offline E2E testing.
- **MCP `batch` & CLI `--mcp-config --write` edge cases (`src/mcp/batch.rs`, `src/mcp.rs`, `src/cli_mcp_write.rs`)**: Rejected `${{steps.*}}` templates upfront when `parallel=true`, surfaced the concrete first failing step error in Activity logs, preferred `USERPROFILE` over MSYS2/Git Bash `HOME` on Windows, and rejected directory targets via `symlink_metadata`.
- **MCP multi-text coalescing & desktop hybrid `pid` resolution**: Coalesced multi-text MCP content blocks (Guardrail #32) and fixed desktop window/hybrid `pid` targeting.

### Security
- **Fail-closed safe I/O & confirm-gate hardening (Guardrails #40, #44, #45)**: Extracted confirm-gate classifier with fail-closed deep nesting rejection (`#79`), enforced fail-closed symlink/size-bounded safe I/O in `PolicyStore` (`#81`) and daemon secret-path, capability URL, and custom icon file reads (`#82`).
- **Path, command, download & updater hardening**: Enforced fail-closed loopback/GitHub download URL validation, symlink-aware Protected Path Guard checks, and `LICENSE` + `README.md` parity in `scripts/package_release.sh`.

## [0.10.27] - 2026-12-14

### Improved
- **Beginner-friendly first-run onboarding & Chrome setup (`README.md`, `scripts/install.sh`, `scripts/install.ps1`, `src/admin_ui/guide.js`, `src/admin_ui/utilities_settings.js`)**: Simplified the first-run walkthrough, installer prompts, and Control Center Chrome extension setup steps so new users can install `mini-mcpd`, load the extension, and connect their AI client with minimal friction.
- **Public release preparation**: Scrubbed legacy pre-`v0.9.6` host/path strings from historical commits and tags prior to opening `joenayer/computer-use-mini` as a public repository.

## [0.10.26] - 2026-12-14

### Fixed & Improved
- **Graceful `daemon_restarting` handshake — eliminates Chrome MV3 red "Errors" button on self-update (`src/updater/mod.rs`, `extension/lib/transport.js`, `extension/background.js`, `tests/ext_unit_tests.mjs`)**: Pushes a best-effort `daemon_restarting` notification (`delay_ms: 4000`) to the connected Chrome extension with a `100ms` flush window before restarting; `deferReconnectForRestart()` cleanly detaches the socket and defers reconnection (`1500..15000ms` clamped) so Chromium never logs `net::ERR_CONNECTION_REFUSED` during daemon restarts.
- **Extension popup & visuals polish (`extension/popup.html`, `extension/popup.js`, `extension/lib/visuals.js`)**: Guarded `Esc ×2` to active shield mode, preserved armed takeover confirmation across polls, stopped `Escape` propagation while cancelling confirmation, fixed `formatCleanUrl` for opaque origins (`chrome://`, `about:`), and capped `.tab-list` scroll height.
- **Architecture deepening — shared text extractor & consolidated desktop window catalog (`extension/lib/extract_text.js`, `src/browser/dom_js.rs`, `extension/lib/inspect.js`, `tests/hostile_dom_e2e.mjs`, `src/desktop/window_select.rs`, `src/desktop/observe.rs`)**: Unified MV3 and CDP page text extraction behind a single-source `extension/lib/extract_text.js` (loaded directly in `hostile_dom_e2e.mjs`), and consolidated window catalog parsing/filtering in `src/desktop/window_select.rs` (`317/317` Rust tests, `36/36` ext unit tests, `15/15` hostile-DOM E2E, `29/29` guardrails, 0 CVEs).

## [0.10.25] - 2026-12-14

### Added & Improved
- **Chrome Extension Current Tab card & 1-click Copy Tab ID / Copy for Agent (`extension/popup.html`, `extension/popup.js`, `tests/ext_unit_tests.mjs`)**: Added a compact Current Tab card displaying the active tab's title, clean URL, and `ID #<id>` badge with 1-click **Copy Tab ID** and **Copy for Agent** (`Work on Chrome tab_id <id> ("<title>" — <url>): `) buttons, plus a 1-click **Copy ID** button on every controlled tab row (`0px` horizontal overflow at `360×600`, all buttons `>= 26px`).
- **2-Click "Take control" confirmation (`extension/popup.html`, `extension/popup.js`)**: Guarded **Take control** with an armed `"Confirm takeover?"` state (`aria-label="Confirm taking control of this tab"`) that auto-cancels after `3.5s` (or immediately on `Escape`, blur, or list re-render) to prevent accidental single-click takeovers.
- **Skydive-inspired `Esc ×2` instant stop (`extension/lib/visuals.js`)**: Added a repeat-guarded double-`Escape` listener (`450ms` window, automatically cleaned up via `AbortController`) that pauses agent control on the active tab and hints `Esc ×2` in the HUD (`484/550` LOC, `34/34` extension unit tests, `29/29` guardrails).

## [0.10.24] - 2026-12-14

### Fixed & Improved
- **MCP tool schema parity & tool ergonomics (`src/mcp/tool_defs.rs`, `src/desktop/window_select.rs`, `src/sysinfo_mod.rs`, `src/browser/tabs.rs`, `src/fs_ops/search.rs`)**: Exposed `filter`/`query`/`limit` in `browser_tabs` schema and Windows `PowerShell` guidance in `shell_exec` schema; fixed `desktop_observe(mode="windows", limit=N)` header-line counting so `limit=1` returns 1 actual window with accurate `total_windows`; added `"mcp"` section to `system_info` without spurious unknown-section hints; added local valid-action validation on `browser_tabs`; rejected empty `fs_search(pattern="")` with a clear `fs_list` hint.
- **Control Center UI, accessibility & MV3 popup polish (`src/admin_ui/{portal.js,portal.css,utilities_settings.js,present.rs,tests.rs}`, `extension/popup.html`, `tests/ext_unit_tests.mjs`)**: Fixed dark-mode toggle contrast flash via post-toggle layout flush + double-`rAF`; added shared `copyWithInlineFeedback` helper (`"Copied"` / `"Select & copy"`) wired to Settings → Connections `Copy folder path`; enforced `36px` desktop / `44px` mobile & coarse-pointer touch targets on `#system .btn`; normalized unrecognized Activity tool strings (e.g. `"no such tool"`) to `"Unknown tool"` while preserving `details.raw_tool`; raised extension popup `.tab-actions button` to `min-height: 26px` (WCAG 2.2 AA 2.5.8) and added `aria-atomic="true"` to the status live region.
- **Unix updater `/health` rollback watchdog & HTTP security headers (`src/updater/{apply.rs,tests.rs}`, `src/main.rs`, `src/main_tests.rs`)**: Added automatic `/health` probe and binary rollback watchdog for Linux systemd and Unix daemon self-updates; enforced `referrer-policy: no-referrer` and stripped upstream `server`/`x-powered-by` headers.
- **CI hardening, rollback runbook & Guardrail 29 (`/.woodpecker/ci.yml`, `README.md`, `SECURITY.md`, `AGENTS.md`, `llms.txt`, `scripts/check_guardrails.sh`)**: Enforced `cargo audit --deny warnings` and Windows GNU clippy in Woodpecker CI, documented manual/automatic rollback procedures, synced `AGENTS.md`/`llms.txt`, and codified Guardrail 29 (`29/29` guardrails, `317/317` Rust tests, `32/32` extension JS tests, `15/15` hostile-DOM E2E).

## [0.10.23] - 2026-12-14

### Performance
- **CDP `extract_text_js` fast-path visibility parity (`src/browser/dom_js.rs`, `tests/hostile_dom_e2e.mjs`)**: Brought O(1) `hidden`/`aria-hidden="true"` short-circuits, Chrome's `Element.prototype.checkVisibility({ checkOpacity: false, checkVisibilityCSS: true })` fast path (preserving `<slot>` and `getComputedStyle` fallback), `SVG` skipping, and `INLINE` tag fast-path to CDP text extraction; added Hostile-DOM E2E Scenario 15 (`15/15` passing).

### Added & Improved
- **Tab list filtering, limits & claim-mismatch recovery (`src/browser/tabs.rs`, `extension/lib/tabs.js`, `tests/ext_unit_tests.mjs`)**: Added case-insensitive `filter`/`query` and bounded `limit` (default `50`, `0` = unlimited) with truncation metadata across both CDP and MV3 extension, plus `force: true` bypass and actionable recovery hints on `Tab claim mismatch` (`31/31` extension JS unit tests).
- **Actionable `fs_edit` & `fs_search` diagnostics (`src/fs_ops/edit.rs`, `src/fs_ops/search.rs`)**: Added CRLF vs LF normalized-match line reporting, trimmed-line indentation/closest-line hints (clamped to 100 chars), multi-match line-number reporting (up to 10 lines + disambiguation hint), and `fs_search` `elapsed_ms` telemetry + truncation hint.
- **`shell_exec` & `pty_manage` DX (`src/shell/exec.rs`, `src/shell/pty_manage.rs`, `src/shell/tests.rs`)**: Added fail-fast `cwd` validation, partial `stdout`/`stderr` capture + `elapsed_ms` + hint on command timeouts, `stdout_truncated`/`stderr_truncated` flags with recovery hint, and `pty_manage` unknown-session active list plus `uptime_secs`/`idle_secs`/`buffer_bytes` metadata (`307/307` Rust unit tests, `28/28` guardrails).

## [0.10.22] - 2026-12-14

### Performance
- **Faster `browser_inspect(mode='text')` visibility checks (`extension/lib/inspect.js`)**: Short-circuits `hidden` and `aria-hidden="true"` subtrees immediately, adopts Chrome's native `Element.prototype.checkVisibility` fast path (preserving `<slot>`), and eliminates `getComputedStyle` calls on known block, inline, table, slot, and custom-element tags.
- **Zero-regex non-HTML `fast_fetch` & guarded HTML cleaning (`src/browser/fetch.rs`, `src/browser/inspect.rs`)**: Added a zero-regex fast path for JSON, plain-text, Markdown, CSV, and XML content types (preserving `<`/`>` verbatim with safe UTF-8 truncation and `content_type`), guarded `script`/`style`/`svg`/`noscript`/`comment`/`title` regex passes with fast ASCII substring checks, and added per-URL and batch `elapsed_ms` telemetry.
- **Targeted blocker-cleared polling (`extension/lib/actions_cdp.js`, `src/browser/dom_js.rs`)**: Replaced full-DOM scans during `wait_for(blocker_cleared: true)` polling with targeted blocker probes.

### Added & Improved
- **Idempotent checkbox/ARIA switch fill & disabled-element fail-fast (`extension/lib/actions_injected.js`, `src/browser/dom_js.rs`, `tests/ext_unit_tests.mjs`, `tests/hostile_dom_e2e.mjs`)**: Added idempotent boolean fill for native checkboxes and ARIA switches plus immediate fail-fast diagnostics on disabled elements (`27/27` extension JS unit tests, `14/14` hostile-DOM E2E).
- **Desktop window filtering & limits (`src/desktop/observe.rs`, `src/desktop/window_select.rs`)**: Added case-insensitive `filter` (matching title, app, and process) and bounded `limit` truncation with metadata on `desktop_observe(mode='windows')` (`296/296` Rust unit tests).
- **Console & Activity UX + Guardrail 28 (`src/admin_ui/{activity,console}.js`, `src/admin_ui/tests.rs`, `scripts/check_guardrails.sh`)**: Improved Control Center Console and Activity ergonomics and added Guardrail 28 enforcing zero `.innerText` in `extension/lib/dom_walker.js` and zero inline `on*=` handlers in `extension/popup.html` & `src/admin_ui/ui.html` (`28/28` guardrails passing).

## [0.10.21] - 2026-12-14

### Performance
- **DOM walker hot-loop & zero-reflow text extraction (`extension/lib/dom_walker.js`)**: Added `INTERACTIVE_TAGS` + attribute pre-filter before `node.matches(sel)`, expanded ARIA interactive selector coverage (`combobox`, `listbox`, `option`, `switch`, `slider`, `spinbutton`), replaced regex/selector captcha checks with SVG-safe string checks, throttled `performance.now()` clock checks to every 64 nodes, replaced forced-reflow `node.innerText` with `node.textContent`/`composedText`, and emitted `has_iframes`.
- **Zero-iframe fast path & parallel cross-origin iframe snapshotting (`src/browser/snapshot.rs`)**: Skips `Page.getFrameTree` when `has_iframes == false`, and snapshots cross-origin child frames concurrently via `futures_util::future::join_all` with deterministic `f<id>` ordering.
- **Faster SPA settle (`src/browser/autowait_settle.rs`)**: Tuned `SPA_SETTLE_QUIET_MS` (`180` → `120 ms`) and `SPA_SETTLE_POLL_MS` (`40` → `25 ms`).

### Added & Improved
- **Browser resilience (`extension/lib/actions*.js`, `src/browser/dom_js.rs`, `src/browser/act_steps.rs`)**: Added resilient 3-tier `<select>` and ARIA combobox/listbox selection with available-options hints, sticky fixed header auto-recovery on click occlusion (while keeping full-screen modals fail-closed), and rich-text `contenteditable` fill firing `beforeinput`/`input` with read-back verification (`13/13` hostile-DOM E2E, `24/24` extension JS unit tests).
- **Desktop & Batch DX (`src/desktop/{actions,steps,tests}.rs`, `src/mcp/batch.rs`)**: Added transient-only retry backoff with deterministic fast-fail in `batch`, per-step timing telemetry (`duration_ms`, `elapsed_ms`, `completed`), and improved desktop action/step ergonomics (`286/286` Rust unit tests).
- **Popup & Control Center Portal UX (`extension/popup.{html,js}`, `src/admin_ui/portal.{css,js}`, `src/admin_ui/tests.rs`)**: Enhanced extension popup status/controls and Control Center portal poll/update error UX while maintaining `27/27` guardrails.

## [0.10.20] - 2026-12-14

### Added
- **Real Blink/V8 cross-origin `<iframe>` E2E scenarios 9–10 (`tests/hostile_dom_e2e.mjs`)**: Added dual-origin HTTP fixture coverage exercising CDP `Page.getFrameTree` + `Page.createIsolatedWorld` piercing, `[f<id>:<N>]` snapshot merging, and targeted cross-origin `fill`/`click` execution (`10/10` hostile-DOM E2E passing).
- **Expanded extension JS unit tests (`tests/ext_unit_tests.mjs`)**: Added 6 `frame_routing.js` edge-case unit tests bringing coverage to `20/20` passing.
- **Guardrail 27**: Enforces clean `node --check` syntax across all JS/MJS files and zero stray `dbg!(` macros across `src/**/*.rs` (`27/27` guardrails passing).

### Changed
- **Admin UI, Policy & Extension Bridge modularization**: Split `src/admin_ui/handlers.rs` (968 → 587 LOC) + `src/admin_ui/handlers_update.rs` (540 LOC) + `src/admin_ui/mod.rs` (720 → 586 LOC), `src/admin_ui/tests_routes.rs` (994 → 525 LOC) + `src/admin_ui/tests_routes_update.rs` (479 LOC), `src/policy/mod.rs` + `src/policy/persist.rs` (493 LOC), and `src/ext_bridge.rs` (922 LOC) → `src/ext_bridge/{mod.rs,ws.rs,tests.rs}` (211 / 305 / 413 LOC).
- **OSS docs sync**: Synced `AGENTS.md` and `README.md` with updated module layout, `27/27` guardrails, `10/10` hostile-DOM E2E, and `20/20` extension unit test counts.

## [0.10.19] - 2026-12-14

### Added
- **CDP cross-origin `<iframe>` piercing & frame-ref routing parity**: `browser_snapshot` (CDP path) enumerates up to 8 cross-origin child frames via `Page.getFrameTree` + `Page.createIsolatedWorld` (`mini_mcp_snap`), prefixes rows with `[f<id>:<N>]`, merges blockers, and emits `cross_origin_frames` metadata; `browser_act` routes `[f<id>:<N>]` refs directly into the target frame's isolated world and applies `DOM.getFrameOwner`/`DOM.getContentQuads` coordinate offsets.
- **Fail-closed `expected_title` desktop window guard**: Added optional `expected_title` parameter to `desktop_act` (`src/desktop/actions.rs`, `src/mcp/tool_defs.rs`) that verifies the target window title before acting and returns `{ok: false, window_mismatch: true, expected_title, actual_title, hint}` on mismatch or observation failure.
- **Zero-dependency extension JS unit test suite & CI wiring**: Added `tests/ext_unit_tests.mjs` (14/14 passing) covering `frame_routing.js`, `dom_walker.js`, and `actions_injected.js` helpers, wired into `Makefile` and `.woodpecker/ci.yml`.
- **Guardrails 25–26**: Enforces passing `tests/ext_unit_tests.mjs` (Guardrail 25) and `< 5,000` estimated tokens for the 21-tool MCP `tools/list` schema (Guardrail 26, currently 4,936/5,000).

### Changed
- **Core Rust hot-zone modularization**: Split `src/browser/autowait.rs` (924 → 544 LOC) + `src/browser/autowait_settle.rs` (394 LOC) and `src/updater/apply.rs` (967 → 431 LOC) + `src/updater/extract.rs` (556 LOC) with zero behavior change and preserved `CREATE_NO_WINDOW` Windows flags.

## [0.10.18] - 2026-12-14

### Fixed
- **MCP tool schema token budget (`< 5,000` tokens)**: Tightened verbose parameter descriptions in `src/mcp/tool_defs.rs` with zero capability loss so `tools/list` stays comfortably under the 5,000-token budget (`43/43` E2E).

## [0.10.17] - 2026-12-14

### Added
- **Cross-origin `<iframe>` piercing & frame-scoped `[f<id>:<N>]` routing**: `browser_snapshot` collects visible cross-origin child frames (capped to 8 frames, skipping `chrome-extension://`) via `extension/lib/frame_routing.js` and `browser_act` routes frame-scoped refs directly to `{ tabId, frameIds: [frameId] }`.
- **Stale-ref fingerprint auto-recovery**: `extension/lib/dom_walker.js` records compact non-sensitive structural fingerprints in `window.__mcpRefMeta`; `extension/lib/actions_injected.js` auto-recovers disconnected SPA refs strictly when a unique visible match exists (`re_resolved: true`) and fails closed on ambiguity (`stale_ref: true`, `candidate_count`).
- **Click hit-test occlusion guard**: Before dispatching clicks, `actions_injected.js` checks `deepElementFromPoint`, auto-scrolls to viewport center if occluded, and fails closed with `occluded_by` metadata (unless `force: true`).
- **Handoff auto-resume `wait_for` conditions**: Added `url_not_contains` and `blocker_cleared: true` (400 ms poll) in both MV3 extension (`extension/lib/actions.js`) and CDP (`src/browser/act_steps.rs`).
- **Download completion watcher in `browser_inspect`**: Added `mode="downloads"` and `mode="wait_download"` in `src/browser/inspect.rs` (0 new tools, 0 new Chrome permissions, protected-path guarded via `check_path_guard`), waiting for `.crdownload`/`.part`/`.tmp` settle and returning SHA-256.
- **Real headless Chrome Hostile-DOM E2E suite (`tests/hostile_dom_e2e.mjs`)**: Zero-dependency Node + Blink/V8 CDP regression suite verifying all 8 hostile-DOM scenarios (redaction, Shadow DOM, turn-1 blockers, same-origin iframes, 20k-node budget, React controlled inputs, stale-ref recovery/ambiguity, click occlusion/force).
- **WebSocket handshake watchdog & Linux KWallet deadlock check**: Added 10s handshake watchdog in `extension/lib/transport.js` and `check_linux_keyring_deadlock` in `src/cli_doctor.rs`.
- **Guardrails 22–24**: Enforces `tests/hostile_dom_e2e.mjs` syntax, zero bare `catch (_) {}`/`eval(` in extension JS, and `<= 850 LOC` per `extension/lib/*.js`.

### Changed
- **Modularized browser actions**: Split `extension/lib/actions.js` (949 → 641 LOC) + `extension/lib/actions_cdp.js` (389 LOC) and `src/browser/act_steps.rs` (966 → 602 LOC) + `src/browser/act_cdp_ops.rs` (549 LOC).

## [0.10.16] - 2026-12-14

### Added
- **Single-source DOM walker (`extension/lib/dom_walker.js`)** embedded into Rust CDP (`src/browser/dom_js.rs` via `include_str!`), adding multi-layer sensitive-field redaction (`[value redacted]` for `password`, `hidden`, `autocomplete` OTP/password/CC tokens, and `-webkit-text-security`), `1500 ms` / `15,000` node / `maxDepth=15` traversal budgets, `WeakMap` stable element refs across repeated snapshots, interactive state hints (`[editable]`, `[disabled]`, `[checked]`, `[expanded]`/`[collapsed]`, `[selected]`), read-only `chrome-extension://` iframe skip, and turn-1 blocker detection (`captcha`, `login_wall`, `modal_backdrop`).
- **Action reliability & speed**: Native prototype setter + read-back verification with automatic CDP `Input.insertText` fallback for controlled/rich inputs, automatic post-action micro-delta (`url_changed`, `title_changed`, `dom_changed`, `dialog`) on mutating `browser_act` calls, and `180 ms` quiet-window SPA/network settle short-circuit in `src/browser/autowait.rs`.
- **Visual presence & keyboard safety**: 3-state inline SVG favicon badges (`active`, `handoff`, `done`) with original favicon restoration, Fitts's-Law minimum-jerk quintic cursor motion (`prefers-reduced-motion` aware), single `AbortController` teardown, and `Ctrl+Shift+X` (`Command+Shift+X`) `stop-agent` emergency hotkey (still strictly 8 MV3 permissions).
- **Fail-closed tab claiming & fast-path extractors**: Optional `expected_url` / `expected_title` verification on `browser_tabs`, `bypass_sw` (`Network.setBypassServiceWorker`) option, and `youtube_transcript` / `workspace_export` / `webmcp` modes inside existing `browser_inspect` (preserving the strict 21-tool MCP surface).
- **Guardrails 19–21**: Codified MV3 `<= 8` permission budget, `visuals.js <= 550` LOC ceiling, and single-source DOM walker invariant in `scripts/check_guardrails.sh`.

### Changed
- Refactored `extension/lib/visuals.js` from 743 LOC down to 470 LOC (`-273 LOC`).

## [0.10.15] - 2026-12-13

### Security & Hardening
- Threaded per-agent `PermissionSet` through `fs_search` and `fs_list` to enforce `denied_paths` and protected control-plane files (including `mcp-url.txt` / `url_file_path()`).
- Locked `/metrics` to loopback + local admin headers, gated `proxy_to_oauth` on an explicit OAuth path allowlist, added `MINI_MCP_GITHUB_TOKEN` to `SENSITIVE_ENV_VARS`, and stopped logging raw interactive `pty_io` input to `audit.jsonl`.
- Hardened Chrome MV3 `extension/background.js` messaging (`sender.id === chrome.runtime.id`, popup-only action allowlist, and `sender.tab.id` binding for `mini_control`).
- Removed duplicate SHA-256 implementation and unused `'unsafe-inline'` CSP branch from `src/admin_ui/http.rs`.

### Performance, API & Observability
- Replaced subprocess-based self-metrics on Linux with direct `/proc/self/statm` and `/proc/self/stat` reads, added 8 KB NUL-byte + whole-file regex pre-checks in `fs_search`, cached `Intl.DateTimeFormat` in Admin UI activity views, and skipped non-visible tags in DOM snapshot walkers (`extension/lib/snapshot.js`, `src/browser/dom_js.rs`).
- Unified 4-field `batch` validation error envelopes, synced `tool_defs.rs` schemas (`browser_snapshot`, `browser_inspect`, `desktop_advanced`, `transport`), honored `screenshot_format` in `mode="visual"`, guarded `DELETE /api/admin/agents/primary` (`400`), removed dead `GET /api/admin/policy`, and narrowed 43 `pub(crate)` items in `src/browser/transport.rs` to `pub(super)`.
- Added structured `/ws/ext` rejection reason logs, graceful-exit trigger logging, `tool_policy_blocked` audit events, `AUDIT_DROPPED_EVENTS` tracking, `extension` health checks in `--doctor` / admin doctor, and Unix updater rollback error checks.

### UI Accessibility, Zero-CLS & Motion
- Added WCAG 2.2 AA focus restoration across `#modal` updates and Control Center re-renders, `role="img"`/`role="note"`/`aria-hidden` landmarks, WCAG 1.4.11 `--edge` control borders, and `extension/popup.html` `role="status"` live region + AA badge/border contrast.
- Eliminated layout shift with `scrollbar-gutter: stable`, reserved mobile nav/main heights, out-of-flow `.dirty-dot`, `tabular-nums`, and stale-while-revalidate audit loading.
- Added mobile-native touch/safe-area/no-zoom ergonomics and removed non-composite `box-shadow`/`border-radius` transitions in `extension/lib/visuals.js` with `prefers-reduced-motion` support.

### Repo Redesign, CI & Cleanup
- Redesigned `README.md`, `docs/BRAND.md`, `docs/assets/logo.svg`, and added GitHub light/dark adaptive `<picture>` SVGs (`hero.svg`/`hero-dark.svg`, `architecture.svg`/`architecture-dark.svg`) aligned to the live Control Center Operate-mode design tokens.
- Added `src/admin_ui/*.js` syntax checks to `.woodpecker/ci.yml` and `Makefile`, synced `ARCHITECTURE.md`, `AGENTS.md`, and `llms.txt`, and deleted obsolete `tests/benchmark_vs_legacy.py`, `scripts/prepare_public_beta.sh`, and `docs/LAUNCH_VIDEO_SCRIPT.md`.

## [0.10.14] - 2026-12-13

### Changed
- **Chrome MV3 Extension Modularization**: Split `extension/background.js` (4,152 lines) into a 304-line MV3 ES module entrypoint plus 10 cohesive acyclic modules under `extension/lib/` (`state.js`, `debugger.js`, `transport.js`, `visuals.js`, `tabs.js`, `snapshot.js`, `actions_injected.js`, `actions_nav.js`, `actions.js`, `inspect.js`), all ≤ 704 lines.
- **Rust & Admin UI Deep-Module Seams**: Extracted `execute_cdp_step` and CDP action helpers from `src/browser/act.rs` (802 → 83 lines) into `src/browser/act_steps.rs` (722 lines), and split `src/admin_ui/utilities.js` (907 → 218 lines) into `utilities_activity.js` (241 lines) and `utilities_settings.js` (463 lines).
- **Guardrails & Packaging**: Extended Guardrails #12, #16, and #17 to scan `extension/**/*.js` recursively, fixed a pre-existing bare `catch (_) {}` in `extension/popup.js`, updated `scripts/prepare_cws_bundle.sh` / `Makefile` / `.woodpecker/ci.yml` for `extension/lib/*.js`, and added automated `dom_walker_parity_between_cdp_and_mv3` Rust parity test.

### Fixed
- **Step-4 Live Browser Verification**: Fixed CSS cascade order in `src/admin_ui/utilities.css` so `prefers-reduced-motion: reduce` disables movement on `.activity-row`, `.utility-check input::before`, and `.utility-preview-pointer`; changed Activity day headings from `<h3>` to `<h2>` for WCAG heading-order compliance; darkened light-mode `--edge` to `#878c92` (>3.0:1 on `--soft` and `--paper`); guarded `activityTitle()` against non-string summaries.

## [0.10.13] - 2026-12-13

### Product-Loop Hardening: Admin & Policy Parity, WCAG/Motion Polish, Safe DOM Sink, Desktop/PTY & MV3 Extension Resilience
- **Admin & Policy Backend (`src/admin_ui/{present,routes,bundle}.rs`, `src/policy/`, `src/guard_audit.rs`)**:
  - Added Primary link lifecycle parity (`primary_enabled` + `primary_secret_path` persistence, `PATCH /api/admin/agents/primary`, `POST /api/admin/agents/primary/rotate`, and MCP auth enforcement) and `use_remote` support in `PATCH /api/admin/agents/{id}`.
  - Added a human-facing admin presenter (`src/admin_ui/present.rs`) that strips internal flags, env var names, raw tool IDs, and OS error noise from guard-test, doctor, and HTTP error responses; added 128-char Unicode name bounds, `max_fs_depth` clamping (`1..=6`), and `CreateAgentParams`.
  - Added `OnceLock` `UiBundle` serving with ETag/304, pure-Rust RFC 1952 gzip (`Vary: Accept-Encoding`, `Cache-Control: private, no-cache`), SHA-256 `script-src` CSP, `OnceLock` `tool_defs` cache, 30s TTL tunnel provider cache, server-side audit filtering (`agent`, `category`, `status` before limit), and task-local `agent_id` attribution.
  - Extracted audit logging into `src/guard_audit.rs` to keep `src/guard.rs` under the 900-line ratchet.
- **Control Center Accessibility, Motion Craft & Portal JS (`src/admin_ui/{ui.html,portal.css,portal.js}`, 36-app catalog)**:
  - Raised WCAG 1.4.11 UI contrast (`--edge`), added skip link, `::selection`, `caret-color`, 24px switch targets, dark-mode `color-mix` surfaces, unified `--logo-plate`, `.theme-switching` transition suppression, targeted `prefers-reduced-motion`, `(hover: hover) and (pointer: fine)` hover gating, and animated dialogs/toasts.
  - Normalized all 36 app catalog entries (`setup_mode`, optional `config_client`, square-padded SVG/64x64 RGBA icons, consistent Cloud/Local link wording).
  - Routed all DOM HTML insertions in `portal.js` through a single audited `setHtml()` sink (enforced by Guardrail #17), added hash routing (`#desk`, `#activity/<section>`, `#settings/<section>`, `#guide`), Primary link pause/resume/rotate + Pause All, preset sync, Desk/Console search + 50/page pagination, nested object serialization, and epoch-0/NaN timestamp guards.
- **Desktop PowerShell Seam, Shell/PTY & MV3 Extension (`src/desktop/win_ps.rs`, `src/shell/{exec,pty}.rs`, `extension/background.js`)**:
  - Extracted shared Windows PowerShell JSON runner (`src/desktop/win_ps.rs`) with `CREATE_NO_WINDOW`, `kill_on_drop(true)`, checked stdin writes, and timeout; refactored `win_dialog.rs` and `win_tab.rs` onto it.
  - Added Windows `shell_exec` stdin fallback (`-Command -`) when PowerShell commands exceed 8,192 bytes, and replaced the `MAX_PTY_SESSIONS` TOCTOU check with an atomic `Arc<tokio::sync::Semaphore>` slot reservation.
  - Hardened `extension/background.js` with refcounted `debuggerLeases` in `withDebugger`, stale-socket `ws !== socket` guards, and `logIgnored(scope, err)` eliminating all 35 bare `catch (_) {}` blocks (enforced by Guardrail #16; **245/245** Rust tests, **18/18** guardrails, **43/43** live E2E PASS).

## [0.10.12] - 2026-12-13

### Unified Portal Redesign, Windows Compatibility & Desktop/Browser Friction Fixes
- **Unified Desk, Guided Setup & Console Portal (`src/admin_ui/`, `scripts/portal_demo.cjs`, `tests/admin_portal.cjs`)**: Embedded the redesigned Control Center with 36 branded AI client presets, guided Cloudflare Tunnel and custom address setup, per-agent tool access, live terminal counting, handoff outcome surfacing, and an offline interactive demo with automated portal tests.
- **Desktop & Browser Friction Fixes (`src/desktop/{steps,actions,win_dialog}.rs`, `src/browser/{inspect,snapshot,act}.rs`)**:
  - Extracted `steps` normalization and `set_value` readback into `src/desktop/steps.rs` and resolved `#32770` modal dialog handling and plain-text window readback.
  - Fast-failed native JS dialog stalls and added Shadow DOM + slot traversal in `browser_inspect` and `browser_snapshot`.
- **Windows Compatibility (`src/fs_ops/`, `src/shell/pty.rs`, `src/sysinfo_mod.rs`)**: Normalized Unix-style path checks on Windows, answered the initial ConPTY cursor query to unblock terminal startup, verified warm system probes with or without optional tools, and fixed `MINI_MCP_INSTALL_DIR` handling and Windows target compilation.

## [0.10.11] - 2026-12-13

### Stdin-Piped Windows `select_tab` Execution (Fixes `os error 206`)
- **Zero-Length-Limit Stdin Piping (`src/desktop/win_tab.rs`)**: Stream `WIN_SELECT_TAB_PS` over piped stdin to `powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command -` (with `CREATE_NO_WINDOW`) instead of `-EncodedCommand`, avoiding Windows' `32,767`-char command-line limit (`os error 206`) while keeping zero temp files and zero focus steal.

## [0.10.10] - 2026-12-13

### Win32 `TCM_GETITEMW` Tab Label Reading & `tools/list` Token Budget Trim
- **Native Win32 `SysTabControl32` Label Reading (`src/desktop/win_tab.rs`)**: Replaced `.NET` `UIAutomationClient` tab-header enumeration on `SysTabControl32` (which returns 0 `TabItem`s on WinForms `TabControl` in MTA PowerShell) with direct cross-process Win32 `TCM_GETITEMW` (`0x133C`) reading (supporting both 64-bit and 32-bit Wow64 targets) before sending `TCM_SETCURFOCUS` (`0x1330`), while keeping UIA `SelectionItemPattern` fallback for WPF/WinUI/XAML.
- **`tools/list` Schema Budget (`src/mcp/tool_defs.rs`)**: Tightened `desktop_observe`/`desktop_act` schema descriptions so total `tools/list` token estimate stays cleanly under the `<5,000` token budget (**43/43** live E2E PASS).

## [0.10.9] - 2026-12-13

### Native Zero-Focus-Steal WinForms/Win32 `select_tab`, `desktop_act` Step Normalization & `desktop_observe` Readability
- **Native Zero-Focus-Steal Background Tab Switching (`src/desktop/win_tab.rs`, `src/desktop/actions.rs`, `src/mcp/tool_defs.rs`)**:
  - Added `action: "select_tab"` to `desktop_act` (usable both standalone and inside `steps: [...]` batches) targeting windows by `pid`, `window_id`, or `window_title` and tabs by exact/substring `tab` label or 0-based `index`.
  - On Windows, sends Win32 `TCM_SETCURFOCUS` (`0x1330`) to native `SysTabControl32` (WinForms `TabControl`) controls via a headless `CREATE_NO_WINDOW` (`0x0800_0000`) helper — firing `WM_NOTIFY` (`TCN_SELCHANGE`) / `SelectedIndexChanged` so WinForms `TabPage` content switches cleanly **without** calling `SetForegroundWindow` (`focus_stolen: false`), with automatic UIA `SelectionItemPattern` fallback for WPF/WinUI/XAML tabs and clean `click` delegation on Linux/macOS.
- **`desktop_act` `steps` Ergonomics & Actionable Error Hints (`src/desktop/actions.rs`, `src/mcp/tool_defs.rs`)**:
  - Added `normalize_step()` to automatically promote `op`/`type` → `action`, flatten nested `args`/`params` objects into the step, and canonicalize common aliases (`type` → `type_text`, `launch` → `launch_app`, `wait` → `wait_ms`) so LLM batch calls succeed on the first try.
  - Updated `desktop_act` and `desktop_advanced` error messages to list all supported actions/ops, added `select_tab` and `wait_ms` + explicit `steps` item schema in `tool_defs.rs`, and updated `desktop_observe`/`desktop_act`/`desktop_clipboard` descriptions to be cross-platform (Windows UIA / Linux AT-SPI2 / macOS AX).
- **`desktop_observe(mode="windows")` Readability (`src/desktop/observe.rs`)**:
  - Added `annotate_windows_result()` to tag the active window with `"frontmost": true` + a top-level `"frontmost_window"` summary and attach `"multi_instance_hint"` + `"multi_instance_apps"` PID disambiguation metadata whenever multiple instances of the same app are running (**213/213** Rust tests, **18/18** guardrails, **0** CVEs, **0** warnings).

## [0.10.8] - 2026-12-13

### 1-Click Local MCP Links, Chrome Web Store Turnkey Packaging & macOS Release Support
- **1-Click Local MCP Links (`src/cli.rs`, `src/cli_dispatch.rs`, `src/admin_ui/{mod,handlers,ui.html}.rs`)**:
  - Added `--local` and `--port <port>` to `mini-mcpd --mcp-config [--client <claude|cursor|vscode|gemini>] [--agent <id>] [--local] [--port <port>]` so local agents can generate direct loopback `http://127.0.0.1:<port>/...` configs even when `public_base_url` is set.
  - Added `?local=1` / `?local=true` support on `GET /api/admin/mcp-config`, exposed `local_url` and validated `cws_url` (`MINI_MCP_CWS_EXTENSION_ID`) on `GET /api/admin/state`, and added a **Local / Public** URL mode toggle (`#umL` / `#umP`) in Control Center `/ui` wired into Overview/Agents copy buttons, header pill, test-link, and Client Config (`#cfgD`, `ui.html` = `76,781 B <= 76,800 B`).
- **Chrome Web Store Turnkey Submission Kit (`scripts/prepare_cws_bundle.sh`, `docs/CHROME_WEB_STORE.md`, `Makefile`, `src/admin_ui/ui.html`)**:
  - Added executable `scripts/prepare_cws_bundle.sh` (`make cws-bundle`) validating MV3 manifest/icons/JS syntax/zero DOM HTML sinks, packaging a clean CWS upload zip (`dist/cws/computer-use-mini-chrome-extension-cws.zip`), rendering exact `440×280` small and `1400×560` marquee promo PNGs, and emitting paste-ready `SUBMISSION_CHECKLIST.txt`.
  - Wired `MINI_MCP_CWS_EXTENSION_ID` (strict 32-char lowercase `[a-p]` validation) into `/ui` `rExtOnb()` to show a primary 1-click **Install from Chrome Web Store** button alongside the unpacked folder fallback.
- **macOS (`aarch64-apple-darwin` & `x86_64-apple-darwin`) Support (`src/updater/apply.rs`, `scripts/install.sh`, `scripts/package_release.sh`, `Makefile`)**:
  - Added `binary_asset_name_for(os, arch)` supporting `macos/aarch64` (`computer-use-mini-macos-aarch64.tar.gz`) and `macos/x86_64` (`computer-use-mini-macos-x86_64.tar.gz`) in the self-updater.
  - Added macOS asset resolution with clear source-build fallback in `scripts/install.sh` and native `--macos` / Darwin packaging (`make release-macos`) in `scripts/package_release.sh` (**207/207** Rust tests, **18/18** guardrails, **0** CVEs, **0** warnings).

## [0.10.7] - 2026-12-13

### Product Loop Cycle Hardening: Control Center UX/API, Updater Archive & Atomic Swap, CLI/TUI Hygiene, Cross-Platform Guard & WS Backpressure
- **Control Center UX, Admin API & OAuth Proxy Hardening (`src/admin_ui/{ui.html,mod,http,handlers}.rs`, `src/main.rs`)**:
  - Extracted `rOc()` in `ui.html` so the 5s Overview poll updates live status pills without tearing down `#ovA` focus or resetting Test Link feedback, guarded `#onbExt` onboarding DOM swaps with `e.dataset.k`, surfaced background update failures immediately in `rUp()` / `pHl()`, and wrapped `#cfgH` with `.pw` to eliminate mobile `390×844` horizontal overflow (`ui.html` = `76,424 B <= 76,800 B`).
  - Deduplicated extension-directory detection onto canonical `updater::apply::resolve_extension_dir`; returned `409 Conflict` on overlapping `POST /api/admin/update/apply` via `UpdateManager::is_busy()`; hardened `POST /api/admin/handoff/resolve` with bounded `read_json_body` (`400 Invalid JSON`) and `404` on unknown IDs; sanitized HTTP `mcp-config` error messages; added `spawn_detached_and_reap` (with `CREATE_NO_WINDOW` on Windows) and `spawn_blocking` offload for disk/subprocess admin handlers; added `"via"` to `is_local_admin_request`.
  - Bounded `proxy_to_oauth` request body streaming at `MAX_BODY_BYTES`, sanitized upstream `502` responses (logging raw errors via `tracing::warn!`), attached `nosniff`/`DENY`/`no-store` security headers, offloaded `resolve_base_url()` to `spawn_blocking`, and deleted the duplicate `PROXY_HEADERS` loop.
- **Self-Updater Archive Safety, Atomic Extension Swap & CLI/TUI Hygiene (`src/updater/{mod,apply,github}.rs`, `src/cli*.rs`, `src/tui.rs`)**:
  - Collapsed `apply_inner` and `run_cli_update` into a single `execute_update_pipeline`; added pre-extraction TarSlip/ZipSlip/symlink validation (`validate_archive_entry_path`, `validate_tar_listing`, `validate_zip_listing`) with `--no-same-owner --no-same-permissions` and a 60s extraction timeout; hardened `resolve_extension_dir` (`is_safe_extension_dir`) and `swap_extension_dir_atomic` with `.bak` rollback; upgraded non-systemd Unix CLI restart to probe `/health` first and roll back `.bak` on restart failure; enforced exact version token matching, `429` token retry, and sanitized GitHub API errors.
  - Split `src/cli_doctor.rs` (536L) out of `src/cli.rs` (402L); added `ensure_no_extra_args` on zero-arg flags, uniform `-h`/`--help` (exit 0) across all subcommands, duplicate `--port` rejection, `--update --check --json`, dynamic `local_bind_url_for_port` (`configured_port()`), and clean offline errors; added `IsTerminal` raw-mode guard and `save_public_base_url_only` (preserving unsaved scope edits on `'u'`) in `src/tui.rs`.
- **Cross-Platform PID Guard, Bounded WS Backpressure & Resilient `system_info` (`src/guard.rs`, `src/desktop/{mod,actions}.rs`, `src/shell/pty_manage.rs`, `src/ext_bridge.rs`, `src/browser/cdp/session.rs`, `src/sysinfo_mod.rs`)**:
  - Unified cross-platform `guard::check_pid_guard` (backed by `sysinfo` inside `spawn_blocking`) across both `pty_manage` and `desktop_act(kill_app, pid=...)` (replacing Linux-only `/proc` inspection) and deferred `desktop_kill_app` audit logging until all `steps` pass guard checks; bounded `CuaClient::ensure_session` HTTP handshakes to `10s`.
  - Replaced unbounded WebSocket outbound channels with bounded `mpsc::channel(256)` + non-blocking `try_send` and `MAX_PENDING_RPCS = 256` cap across `src/ext_bridge.rs` and `src/browser/cdp/session.rs`.
  - Prevented `sysinfo_mod.rs` cache poisoning on subprocess timeout/failure via `cached_probe(...)` caching only `Ok(value)`, capped Linux/macOS/Windows/Docker outputs at 40 entries, and added macOS `lsof`/`launchctl` probes (**203/203** Rust tests, **18/18** guardrails, **0** CVEs, **0** warnings).

## [0.10.6] - 2026-12-13

### Canonical DNS-Rebinding SSRF Defense, Fail-Closed Policy Enforcement, Shell/FS/Browser Hardening & Guardrail #18
- **Canonical SSRF Guard & DNS-Rebinding Elimination (`src/net_guard.rs`, `src/browser/{mod,fetch}.rs`, `src/fs_ops/read.rs`)**: Consolidated all outbound HTTP SSRF checks into a single canonical module (`src/net_guard.rs`) with full IPv6 transition/site-local (`fec0::/10`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001:0000::/32`, `::ffff:0:0:0/96`, deprecated `::a.b.c.d`) and IPv4 reserved/CGNAT (`198.18.0.0/15`, `192.0.0.0/24`, `240.0.0.0/4`, `100.64.0.0/10`) coverage, `is_redirect_status()` excluding `300`/`304`, and `SsrfSafeResolver` (`reqwest::dns::Resolve` validating every resolved IP inside `reqwest`'s connector with `.no_proxy()` + `.redirect(Policy::none())`) eliminating DNS-rebinding TOCTOU across both `browser_inspect(fast_fetch)` and `fs_read(url=...)`; removed silent fallback to the unguarded client and aligned `max_chars` truncation parity.
- **Guard, Policy & MCP Enforcement Hardening (`src/guard.rs`, `src/policy/{mod,eval}.rs`, `src/mcp.rs`)**: Lowercased `"networkmanager"` in `PROTECTED_SERVICES`; created `audit.jsonl` with `0o600` from open; hardened Unix/Windows destructive `rm`/`del`/`rmdir` matching to block single-flag `-r` or `-f` against protected paths and multiline `(?is)[\s\S]*?` interpreter payloads; made `PermissionSet::level_for` fail-closed (`ToolLevel::Off`); added `normalize_for_preset(&a.preset)` so `policy.json` upgrades backfill missing tools from each agent's preset instead of `Full`; wrote `policy.json` temp files atomically with `create_new(true)` + `0o600` + `sync_all()`; protected control-plane files (`policy.json`, `secret-path`, `audit.jsonl`) for non-destructive agents; replaced `browser_inspect` `ReadOnly` denylist with an explicit allowlist; blocked inline `sudo` words across `shell_exec`, `pty_start`, and `pty_io` when `!allow_sudo` or `Scoped`; enforced `ReadOnly`-capped permissions inside `batch` when `batch` is `ReadOnly`.
- **Shell, FS & Browser Correctness (`src/shell/{mod,exec,pty_manage,pty_ring}.rs`, `src/fs_ops/{mod,read,search}.rs`, `src/browser/{act,autowait}.rs`)**: Drained stdout/stderr past `MAX_STREAM_CAPTURE` so >2 MiB commands exit cleanly (`exit_code: 0, truncated: true`) instead of `SIGPIPE`; killed `sudo` process groups on timeout via `sudo -n /bin/kill -s KILL -- -<pid>`; matched Linux 15-char `/proc/<pid>/comm` truncation and `proc.exe()` basename in `pty_manage`; added terminal line-discipline normalization (`\x08`, `\x7f`, `\x15`) in `check_split_line_guard`; preserved `RollbackStore` snapshots until all `atomic_write` calls succeed; hardened `atomic_write` with `create_new(true)` + `sync_all()` without non-atomic fallback; rejected unknown `fs_write` actions explicitly; added `read_line_bounded()` (`1 MiB` line cap), clamped `limit`/`paths`/`max_results`, fixed tail/mid-line `next_offset`, and bounded `outline` scanning; used `lstat` in `fs_list` so directory symlinks never recurse; extended `key_info()` with ASCII letters/digits and halted multi-step extension `act` loops on `ok == false`.
- **Guardrail #18 & Regression Suite (`scripts/check_guardrails.sh`, `src/*tests*.rs`)**: Added **Guardrail #18** enforcing single-source `fn is_blocked_ip(` in `src/net_guard.rs` only and all-lowercase `PROTECTED_SERVICES` entries, plus 6 new regression test suites (**186/186** Rust tests, **18/18** guardrails PASS).

## [0.10.5] - 2026-12-13

### Admin UI Modularization, Updater & WebSocket Hardening, Batch Validation & Canonical Release Packager
- **Admin UI Modularization & Route Fixes (`src/admin_ui/{http,mod,handlers}.rs`)**: Extracted `src/admin_ui/http.rs` (322L) from `src/admin_ui/mod.rs` (923L → ~615L) cleanly isolating `AdminResponse`, localhost/CSRF/test-link guards, security headers, and bounded body readers; eliminated double percent-decoding on `ptys/{id}`, `rollbacks/{id}/restore`, and `agents/{id}/rotate`; capped audit log tail reads with `file.take(max_tail_bytes)`; decoded `+` spaces in query parameters.
- **WebSocket Extension Bridge Hardening (`src/ext_bridge.rs`, `src/main.rs`)**: Added an RAII `PendingGuard` in `ExtensionBridge::call()` so dropped/cancelled futures never leak entries in `pending`; enforced transport-level `.max_message_size` / `.max_frame_size` (`16 MiB`) on Axum's `WebSocketUpgrade`; closed the reconnect metadata race by re-verifying `current_conn_id` inside `meta.lock()`.
- **Updater Security & ETag Scoping (`src/updater/{github,mod,tests}.rs`)**: Enabled `.https_only(true)` on `build_github_client()`, added strict `is_valid_repo_slug` and `is_allowed_github_url` allowlist validation before asset download / Bearer token attachment, capped initial asset buffer pre-allocation to 1 MiB, scoped cached ETag to `etag_channel` (invalidating on channel switches and `apply_now`), and hardened release tag validation/normalization.
- **MCP Protocol & `batch` Modularization (`src/mcp.rs`, `src/mcp/batch.rs`)**: Extracted `src/mcp/batch.rs` (437L) from `src/mcp.rs` (938L → ~520L) cleanly isolating `batch` execution, retries, image hoisting, and step interpolation; fixed non-`content` tool errors to preserve `isError: result_is_error(&val)`; validated `batch` `return_mode` and each `calls[i]` object/`tool`/`args` upfront; searched for the first `type == "text"` block when extracting sequential `batch` step context.
- **Canonical Release Packaging (`scripts/package_release.sh`, `Makefile`, `scripts/check_guardrails.sh`)**: Added executable `scripts/package_release.sh` (`make release-assets`) building and SHA-256 verifying all 4 canonical release assets, enforced by Guardrail #11 (**178/178** Rust tests, **17/17** guardrails PASS).

## [0.10.4] - 2026-12-12

### Zero-`innerHTML` Extension DOM Safety, MV3 SW-Suspension State Persistence & Guardrail #17
- **Chrome MV3 Extension DOM & Session Persistence (`extension/background.js`)**: Replaced the last `innerHTML` sink in `extension/` (injected agent cursor SVG + tag) with pure `document.createElementNS` / `document.createElement` DOM construction, and persisted `agentTabGroups`, `tabVisualMeta`, and `activeHandoffs` to `chrome.storage.session` (with stale tab/group pruning on Service Worker boot) so human-in-the-loop handoffs and per-agent tab groups survive MV3 SW suspension.
- **Admin UI Dynamic Route Hygiene & MCP Metrics Parity (`src/admin_ui/mod.rs`, `src/admin_ui/tests_routes.rs`, `src/mcp.rs`)**: Added a unified `decode_path_segment()` helper across all four dynamic Admin UI routes (`ptys/{id}`, `rollbacks/{id}/restore`, `agents/{id}/rotate`, `agents/{id}`) rejecting blank decoded IDs with `400 Bad Request`; propagated `spawn_blocking` join errors in `handle_tunnel_stop`; aligned `batch` `record_call` success accounting with `record_activity` (`!is_err && !had_blocked`); added `admin_dynamic_routes_percent_decode_and_reject_blank_ids` (**176/176** Rust tests PASS).
- **Guardrail #17 & OSS Hygiene (`scripts/check_guardrails.sh`, `AGENTS.md`, `README.md`, `benchmarks/RESULTS.md`)**: Added **Guardrail #17** enforcing zero DOM HTML injection sinks (`innerHTML`, `outerHTML`, `document.write`) across `extension/*.js` and added `CLAUDE.md` + `docs/PRIVACY.md` to Guardrail #13's required OSS community files (**17/17** guardrails PASS).

## [0.10.3] - 2026-12-12

### Zero-`chrono` Supply-Chain Hardening, Modular Desktop Split, MV3 & Guardrails #14–#16
- **Eliminated `chrono` (`RUSTSEC-2026-0543`)**: Replaced all 7 `chrono::Utc::now().to_rfc3339()` usages with a zero-dependency, zero-`unsafe` UTC RFC 3339 formatter (`src/time_util.rs` using Howard Hinnant's civil-from-days integer algorithm), dropping `chrono` from `Cargo.toml`/`Cargo.lock` for **0 CVEs and 0 unmaintained advisories** in `cargo audit`.
- **Modular Desktop Decomposition & `steps` Fixes (`src/desktop/{mod,observe,actions,tests}.rs`)**: Split `src/desktop/mod.rs` (945L → 295L) into `mod.rs`, `observe.rs`, and `actions.rs`; fixed `desktop_act` chunked `steps` + `wait_ms` so intermediate MCP `isError: true` short-circuits immediately, trailing `wait_ms` preserves `observe` / prior chunk results, and cumulative waits are capped at 30s.
- **Admin UI, MCP & Browser Hardening (`src/admin_ui/mod.rs`, `src/mcp.rs`, `src/browser/autowait.rs`)**: Moved synchronous `detect_tunnel_providers()`/`detect_extension_dir()` into `spawn_blocking` in `handle_state`; capped `handle_test_link` response reads at 64 KiB with redirects disabled; restricted `/ui` to `GET`/`HEAD`; unified `record_call`/`record_activity` error accounting and prevented sequential `batch` numeric-index collisions in `ctx`; removed the last hidden production `.unwrap()` in `src/browser/autowait.rs`.
- **Chrome MV3 Extension & Store Readiness (`extension/{background.js,popup.js,manifest.json}`, `docs/PRIVACY.md`, `docs/CHROME_WEB_STORE.md`, `CLAUDE.md`)**: Enforced loopback-only `wsUrl` (`127.0.0.1`/`localhost`/`[::1]`), guarded `onMessage`/`socket.onmessage`/`sendJson`/`popup.js` click handlers against unhandled rejections and overlapping polls, raised MV3 alarm period to Chrome's 30s (`0.5` min) floor, gated boot `connect()` on `restoreAgentWindows()`, removed redundant `activeTab`, added `docs/PRIVACY.md` + `CLAUDE.md`, and synced docs.
- **Guardrails #14–#16 (`scripts/check_guardrails.sh`, `Makefile`)**: Fixed Guardrail #14's `#[cfg(test)]` brace-scope tracker, added **Guardrail #15** (zero prod `panic!`/`todo!`/`unimplemented!`/`dbg!`), and added **Guardrail #16** (`node --check extension/*.js` + `manifest.json` asset check) (**16/16** guardrails, **175/175** Rust tests PASS).

## [0.10.2] - 2026-12-12

### Panic-Free Production Rust Ratchet (Guardrail #14) & Admin Test Modularization
- **Zero Non-Regex Prod `.unwrap()` / `.expect()` (`src/browser/fetch.rs`, `src/browser/mod.rs`, `src/fs_ops/edit.rs`, `src/mcp.rs`, `scripts/check_guardrails.sh`)**: Replaced the last 5 runtime `.unwrap()` calls in production Rust with panic-free error/fallback handling and codified **Guardrail #14** (`14/14`) so no runtime `.unwrap()` or `.expect()` can enter production code again.
- **Admin UI Test Modularization & Coverage (`src/admin_ui/tests.rs`, `src/admin_ui/tests_routes.rs`)**: Split `src/admin_ui/tests.rs` (998 lines) into `tests.rs` (572 lines) and `tests_routes.rs` (452 lines) for >400 lines of headroom under the 1,000-line ceiling, and added `admin_open_extension_dir_rejects_missing_manifest` covering the `404` `manifest.json` validation path (**171/171** Rust tests PASS).

## [0.10.1] - 2026-12-10

### SaaS Chrome Extension Onboarding, 24h Auto-Update Default & Installer Polish
- **Guided 3-Step Chrome Extension Onboarding (`src/admin_ui/{mod,handlers,ui.html,tests}.rs`, `tests/e2e_suite.py`)**: Added loopback-only, CSRF-protected `POST /api/admin/open-chrome-extensions` (spawns detected Chromium-family browser directly to `chrome://extensions`, bypassing browser blocks on `chrome://` links) and `POST /api/admin/open-extension-dir` (validates `manifest.json` and opens the native file manager `xdg-open` / `open` / `explorer.exe` with `CREATE_NO_WINDOW` on Windows). Upgraded `/ui` Overview `#onbExt` into a live 3-step onboarding card (**Open `chrome://extensions`** + **Open Folder** + **Copy Path** + live waiting badge that auto-clears on connect).
- **Once-Daily Auto-Update Default (`src/policy/mod.rs`, `src/policy_tests.rs`, `src/admin_ui/ui.html`, `README.md`)**: Changed default `auto_update.check_interval_hours` from `6` to `24` (once daily).
- **Installer & Chrome Web Store Polish (`scripts/install.sh`, `scripts/install.ps1`, `docs/CHROME_WEB_STORE.md`)**: Updated installer closing `Next steps:` to include `--gui` 1-click Chrome extension setup and `--update --check`, and added a Staged Unlisted-to-Public Chrome Web Store rollout section.

## [0.10.0] - 2026-12-10

### Automatic Updates, CLI Updater, Control Center Updates Panel & CLI Refactor
- **Automatic Updates (`src/updater/`)**: Added a zero-`unsafe`, zero-new-dependency self-updater featuring pure-Rust FIPS 180-4 SHA-256 + `subtle` constant-time checksum verification, public & private GitHub Releases auth (`MINI_MCP_GITHUB_TOKEN` / `GITHUB_TOKEN` / `GH_TOKEN` / `gh auth token`) with ETag caching and strict release tag validation, symlink/path-traversal guards on archive extraction, atomic binary swap + `.bak` rollback + detached restart on Linux (systemd-aware and standalone PID-wait) and 100% headless Windows (`swap-mini-mcpd.ps1` with quoted VBS launch and lock-safe process stop/rollback), automatic Chrome MV3 extension extraction + pending reload on reconnect, and a jittered background update loop with active-session idle checks.
- **CLI Self-Update (`src/cli.rs`, `src/cli_dispatch.rs`, `src/updater/mod.rs`)**: Added `mini-mcpd --update [--check] [--version <tag>] [--no-restart]` (and `update` subcommand) with clean non-recursive daemon restart.
- **Control Center Updates Panel (`src/admin_ui/ui.html`, `src/admin_ui/handlers.rs`, `scripts/check_guardrails.sh`)**: Added `#auCard` with auto-update toggle, channel/interval selectors, Check Now / Update Now actions, and header update pill; compacted `ui.html` to ~75.5 KB (>1.3 KB headroom) and added CSS self-reference and unitless `@media` length checks to Guardrail #9.
- **CLI Modularization & Toolchain Pin (`src/main.rs`, `src/cli_dispatch.rs`, `rust-toolchain.toml`)**: Extracted CLI dispatch from `src/main.rs` into `src/cli_dispatch.rs` (keeping all `src/**/*.rs` files under the 1,000-line ceiling) and added `rust-toolchain.toml`.

## [0.9.10] - 2026-12-10

### Two-Phase Browser Tab Finish, Runtime Efficiency & Monolith Elimination
- **Two-Phase Browser Tab Finish (`src/browser/tabs.rs`, `extension/background.js`, `src/admin_ui/ui.html`, `src/mcp/tool_defs.rs`, `tests/e2e_suite.py`)**: Added `release`, `close`, and policy-driven `finish` actions with `all: true` support across MV3 Extension and Native CDP, Control Center `visual_indicators.on_finish` default (`release` vs `close`), ReadOnly `release` permission, scoped CDP `close(all: true)` on non-agent profiles, per-tab error resilience in `close(all: true)`, and `tabVisualEpoch`/`releasingTabs`/`closingTabIds` race hardening.
- **Runtime Memory, Thread-Reap & CPU% Normalization (`Cargo.toml`, `src/main.rs`, `src/system_info.rs`)**: Dropped `sysinfo` `multithread` (eliminating 32 immortal `rayon` threads), capped Tokio worker threads (`2..=4`) with `max_blocking_threads(16)` and `10s` keep-alive, and normalized process CPU% to `0..=100%` of total machine capacity on Linux and Windows.
- **Monolith Elimination & Supply-Chain Hygiene (`src/`, `Cargo.lock`)**: Enforced the universal `<= 1,000`-line file ceiling across all `src/**/*.rs` files and upgraded yanked `serde` to `1.0.230`.

## [0.9.9] - 2026-12-10

### Deep Architecture Seams, UI Motion Polish & Release Supply-Chain Automation
- **Unified `BrowserTransport` Seam (`src/browser/transport.rs`, `src/browser/{mod,act,autowait,snapshot,tabs,inspect}.rs`)**: Centralized MV3 Extension vs. Native CDP routing, typed `ExtensionCommand` wire serialization (`press_key` modifier normalization + CDP bitmask parity, `screenshot_quality` clamping `[20, 95]`, post-action `observe` snapshot construction), and spoof-resistant `agent_id`/`_visual` propagation across multi-step actions.
- **Collapsed `AdminControl` Router & Uniform JSON Errors (`src/admin_ui/{mod,handlers,tunnel,tests}.rs`)**: Replaced 21 ad-hoc path branches and 51 scattered security-header wrappers with a single `AdminControl` + `AdminResponse` exit seam enforcing hardened security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`, strict CSP on HTML) and uniform JSON `{"ok":false,"error":...}` payloads across all `/api/admin/*` error routes.
- **Deepened `PolicyStore` Interface (`src/policy.rs`, `src/policy_tests.rs`, `src/{tui,cli_init}.rs`)**: Narrowed `src/policy.rs`'s public surface from 41 to 29 items, unified `create_agent(..., color)` and `AgentProfile::isolation_summary()`, and added 4 new policy store unit tests (163 total Rust tests, 0 Clippy warnings on Linux + Windows).
- **UI & Motion Polish (`src/admin_ui/ui.html`, `extension/popup.html`)**: Reduced `/ui` ripple animation from `380ms` to `260ms`, anchored `.spop` color popover `transform-origin` dynamically to its trigger side, added tactile `:active { transform: scale(0.97) }` press feedback (disabled under `prefers-reduced-motion: reduce`), and gated `:hover` rules behind `@media (hover: hover) and (pointer: fine)` in `extension/popup.html` while keeping `ui.html` at `76,547 B` (`<= 76,800 B`).
- **Release Automation, Supply-Chain CI & ADRs (`scripts/bump_version.sh`, `scripts/check_guardrails.sh`, `.woodpecker/ci.yml`, `GLOSSARY.md`, `docs/adr/0001`–`0004`)**: Added an idempotent 11-file version bumper wired directly into Guardrail #3, added a `security-audit` (`cargo audit`) step to Woodpecker CI, and authored the canonical domain glossary and Architecture Decision Records.

## [0.9.8] - 2026-12-10

### Complete MV3-vs-CDP Browser Parity & WCAG AA UI Polish
- **100% MV3 `browser_act` & `browser_eval` Parity (`extension/background.js`, `src/mcp_tests.rs`, `tests/e2e_suite.py`)**:
  - Implemented `emulate` (`Emulation.setDeviceMetricsOverride` + `Emulation.setEmulatedMedia`), `block_urls` (`Network.enable` + `Network.setBlockedURLs`), `drag` (background-safe `PointerEvent`/`MouseEvent` + HTML5 `DragEvent` sequence without compositor stalls on unfocused X11 windows), `upload` (`DOM.enable` + `DOM.setFileInputFiles` with shadow-DOM `ref`/`selector` resolution), and `dialog` (`Page.handleJavaScriptDialog`) in the Chrome MV3 extension.
  - Added authenticated `fetch_url` support to MV3 `rpcEval` (running `fetch(..., { credentials: "include" })` in MAIN world without triggering CSP `unsafe-eval`).
  - Factored a shared `withDebugger()` lifecycle helper so `eval`, `upload`, and `dialog` preserve persistent `emulate`/`block_urls` debugger sessions, with automatic cleanup on tab close and daemon disconnect.
  - Codified `browser_act_schema_actions_have_cdp_and_mv3_parity` in `src/mcp_tests.rs` (152 unit tests) and expanded `tests/e2e_suite.py` (41 live E2E tests) to verify `emulate`, `block_urls`, `drag`, `upload`, and `fetch_url` end-to-end on MV3.
- **WCAG 2.2 AA Contrast & Accessibility Polish (`src/admin_ui/ui.html`, `extension/popup.html`, `extension/popup.js`)**:
  - Raised primary button and skip-link contrast from `3.86:1` (`#E84A27`) to `5.10:1` (`#C83C1D`, hover `#A92E14`) in `/ui` and the extension popup, and dark-mode popup `.ok` button contrast from `2.28:1` (`#22C55E`) to `5.02:1` (`#15803D`).
  - Added explicit `aria-label` attributes on `#onbIn`, `#gIn`, and the 2FA handoff input, raised `.sm` button minimum height to `30px`, fixed a `ReferenceError` (`t.id` → `tid`) when pressing `Enter` in `#pubU`, and added `:focus-visible`, `@media (prefers-reduced-motion: reduce)`, and `Enter`-to-save on `#ws-url` in the extension popup.

## [0.9.7] - 2026-12-10

### First-Install UX, Tunnel Discovery & Control Center Polish
- **Smart Tunnel Provider Detection & URL Setup (`src/admin_ui/`, `src/tui.rs`, `src/cli_init.rs`)**: Added `detect_tunnel_providers()` (`cloudflared`, `tailscale`, `ngrok` + OS-native install commands) and `normalize_public_base_url()`, upgraded the `/ui` Remote Access & URL card with Local vs Cloud guidance, live provider badges, copyable install commands, and Save & Test, added the TUI `[4] URL & Tunnel` tab with OS-gated controls (`allow_sudo` Unix-only, MPX seats Linux-only), and added `--url` support to `--init`.
- **Zero-Friction First Launch (`src/main.rs`, `scripts/install.sh`, `src/admin_ui/ui.html`)**: `mini-mcpd --gui` now auto-starts the daemon detached in the background (with `CREATE_NO_WINDOW` on Windows) and polls loopback for up to 2.5 s before opening Chrome; `scripts/install.sh` now downloads, SHA256-verifies, and extracts the MV3 Chrome extension automatically (matching `install.ps1`), paired with a guided auto-hiding **Connect Chrome** card in `/ui`.
- **Agent 1 Onboarding & Legacy Migration (`src/policy.rs`, `src/admin_ui/ui.html`)**: Auto-migrates legacy `"Primary"` agent labels to `"Agent 1"`, fixes Agent 1 rename persistence, and stops live 5 s `/ui` polling from clobbering active onboarding or 2FA handoff inputs.

### Fixed
- **Gemini CLI Streamable HTTP Config (`src/cli.rs`, `src/cli_tests.rs`)**: Fixed `--mcp-config --client gemini`, `--init --client gemini`, and `/api/admin/client-config?client=gemini` to emit `"httpUrl"` (Streamable HTTP) instead of `"url"` (SSE).
- **Chrome MV3 Extension Take-Control & Overlay Lifecycle (`extension/background.js`, `extension/popup.js`)**: Added instant `Escape` takeover, blocked `mousedown`/`mouseup`/`auxclick`/`dblclick` leaks on the working input shield (preserving touch tap-to-take-control), removed stuck handoff cards on tabs without `tabVisualMeta`, released all overlays/shields on daemon disconnect and forced reconnect (`connect(true)`), and diffed popup Controlled Tabs to prevent click flicker.
- **CLI, macOS & Packaging Hygiene (`src/cli_init.rs`, `src/cli.rs`, `src/main.rs`, `scripts/install.sh`, `systemd/mini-mcpd.service`, `docs/CLIENTS.md`, `scripts/check_guardrails.sh`)**: Added live `POST /api/admin/reload` and `--client` default preservation in `--init`, routed all CLI output flags through pipe-safe `write_stdout_line()`, added macOS `.app` / Playwright browser detection in `--doctor`, made `install.sh` fail cleanly with `cargo install` guidance on macOS and gated `.desktop` creation to Linux, removed legacy `mini-mcp-oauth.service` / `OAUTH_UPSTREAM` from `systemd/mini-mcpd.service`, added Zed and Permanent Cloudflare Named Tunnel sections to `docs/CLIENTS.md`, and codified installer version-pin and systemd hygiene checks in `scripts/check_guardrails.sh`.

## [0.9.6] - 2026-12-09

### Public Open-Source Readiness & Zero Context Leakage
- **Complete Privacy & Context-Leakage Sanitization (`src/`, `tests/`, `benchmarks/`, `scripts/`)**: Removed all personal names, legacy host-specific directory fallbacks, and private legacy migration scripts; standardized default config/log paths under `~/.config/computer-use-mini/` with `MINI_MCP_URL_FILE`, `MINI_MCP_LOG_DIR`, and `CUA_ENV_FILE` overrides.
- **13/13 Automated CI Guardrails (`scripts/check_guardrails.sh`)**: Replaced hardcoded personal deny literals with generic public privacy/context-leakage patterns plus optional untracked `.guardrails.local.regex` / `$MINI_MCP_PRIVATE_DENY_REGEX` hook (Guardrail #6), and added Guardrail #13 verifying all 10 OSS community docs, `extension/manifest.json` `homepage_url`, and zero private legacy ops scripts.
- **Top-Tier OSS Metadata & Docs (`README.md`, `AGENTS.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `Cargo.toml`, `server.json`, `extension/manifest.json`, `docs/assets/architecture.svg`)**: Sharpened above-the-fold README positioning, added MCP Registry `remotes` metadata in `server.json`, tightened crates.io `exclude` list in `Cargo.toml`, updated `SECURITY.md` (`0.9.x`), `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1), and architecture visuals.

### Fixed
- **Windows `--doctor --json` Scheduled Task Classification (`src/cli.rs`)**: `ComputerUseMiniMcp` in `Ready` state now reports `pass` (`"ComputerUseMiniMcp (Ready; daemon live)"`) when `/health` is reachable (matching headless `wscript.exe` detached launches), covered by cross-platform unit test `doctor_classifies_windows_task_status`.

## [0.9.5] - 2026-12-08

### Quality-of-Life & CLI Parity
- **CLI Ergonomics & Windows Headless Parity (`src/cli.rs`, `src/main.rs`)**: Added `--status [--json] [--port <port>]` for instant liveness/version/extension checks, `--doctor --json` + Windows headless `ComputerUseMiniMcp` Scheduled Task diagnostics (`schtasks` with `CREATE_NO_WINDOW`), `--reload-extension` for zero-curl extension reloads, and `--mcp-config --agent <id>` matching `/api/admin/mcp-config`.
- **Control Center `/ui` QoL (`src/admin_ui/ui.html`)**: Wired a 1-click **Reload Extension** button inline in Diagnostics (disabled when disconnected, auto-refreshes state) and input-safe power-user keyboard shortcuts (`1`–`6` view switching, `/` filter focus, `r` live refresh).
- **Chrome MV3 Extension QoL & SPA Auto-Wait (`extension/background.js`, `extension/popup.html`, `extension/popup.js`)**: Added **Open Control Center** and **Reload Bridge** popup actions, live reconnect countdown (`nextRetryAt`), toolbar disconnect badge (`!`), coalesced non-navigating step batching in `rpcAct`, and selector-scoped SPA auto-wait polling retry (`timeout_ms`).

### MCP Agent Ergonomics & Maintainability
- **Tool Schema Extraction & Actionable Hints (`src/mcp.rs`, `src/mcp/tool_defs.rs`, `src/shell.rs`, `src/fs_ops/mod.rs`)**: Extracted static MCP tool definitions into `src/mcp/tool_defs.rs` (bringing `src/mcp.rs` from 1,250 to 870 lines), added `~` expansion for `cwd` in `shell_exec` and `pty_start`, and added concise 1-line recovery hints on unknown tool calls (Levenshtein/substring suggestion), unknown PTY session IDs (active session listing), and unknown `rollback_id`s (cached count + restart note).
- **12/12 CI Guardrails & 40-Test E2E Suite (`scripts/check_guardrails.sh`, `tests/e2e_suite.py`, `benchmarks/RESULTS.md`, `README.md`)**: Tightened Guardrail #8 (`src/mcp.rs` <= 900), added Guardrail #12 forbidding hardcoded stale extension versions, expanded `tests/e2e_suite.py` from 34 to 40 regression tests (Issue #1 navigating click, `/favicon.ico`, reload-extension CSRF, `fast_fetch` SSRF, warm `system_info` latency, proxy header rejection), and synced benchmark tables with verified `v0.9.4` Linux + Windows numbers.

## [0.9.4] - 2026-12-08

### Performance & Fixed
- **Sub-Millisecond Warm `system_info` Cache & Fast Windows Service Enumeration (`src/sysinfo_mod.rs`)**: Added short-TTL per-section caching (hardware, disks, ports, services, docker, tailscale) so repeated `system_info` snapshots complete in `< 5 ms`, and replaced slow Windows PowerShell `Get-Service` enumeration with native `sc.exe` (`CREATE_NO_WINDOW`) parsing.
- **Navigation-Safe `browser_act` Step Execution (Fixes #1, `extension/background.js`)**: Wrapped `chrome.scripting.executeScript` in `executeScriptNavSafe` with `chrome.tabs.onUpdated` tracking, navigation-context-error detection, synchronous throw protection, and post-navigation settle waits so clicks, submits, and key presses that trigger full-page navigations no longer stall or time out.

### Release Infrastructure & CI Guardrails
- **Canonical Release Asset Parity & `make reload-ext` (`Makefile`, `.woodpecker/ci.yml`, `scripts/install.sh`, `scripts/install.ps1`)**: Standardized release archive names (`computer-use-mini-linux-x86_64.tar.gz`, `computer-use-mini-windows-x86_64.zip`, `computer-use-mini-chrome-extension.zip`, `SHA256SUMS.txt`), hardened `install.sh` (`sub(/\r$/, "")` CRLF-safe SHA256 lookup) and `install.ps1` (`[System.IO.Path]::GetFullPath` install-root normalization + resilient `Start-ScheduledTask` fallback), and simplified `make reload-ext` to call loopback `POST /api/admin/reload-extension` directly.
- **11/11 Automated CI Guardrails (`scripts/check_guardrails.sh`)**: Added Guardrail #11 enforcing canonical release asset parity across `Makefile`, `.woodpecker/ci.yml`, `scripts/install.sh`, `scripts/install.ps1`, and `README.md`.

## [0.9.3] - 2026-12-08

### Added & Improved
- **Auto-Reload Stale `/ui` Tabs on Daemon Upgrade (`src/admin_ui/ui.html`)**: Tracks the initially observed `state.version` (`bootedVer`) during `/api/admin/state` polling and automatically calls `location.reload()` when a newer daemon version is detected, keeping open Control Center tabs seamlessly upgraded across restarts.
- **Programmatic Chrome Extension Self-Reload (`extension/background.js`, `src/admin_ui/mod.rs`, `src/admin_ui/handlers.rs`)**: Added a `reload_extension` WebSocket RPC command (responds `{ok: true, reloading: true}` then triggers `chrome.runtime.reload()` after 150 ms) exposed via loopback-only `POST /api/admin/reload-extension` (returns HTTP `200` when connected or HTTP `503` when disconnected), covered by unit tests in `src/admin_ui/tests.rs`.
- **Light-Mode-by-Default Extension Popup (`extension/popup.html`)**: Refreshed the Chrome MV3 extension popup CSS tokens to match the crisp Light-Mode-by-Default Control Center (`#ffffff` background, `#f7f7f8` surface, `#e5e7eb` borders, `#111827` primary ink, `#6b7280` muted ink, `#2563eb` accent) with `@media (prefers-color-scheme: dark)` support while preserving all element IDs and `popup.js` behavior.

## [0.9.2] - 2026-12-08

### Fixed & Hardened
- **Live `/favicon.ico` Routing**: Added `path == "/favicon.ico"` to the admin UI router dispatch in `src/main.rs` so browsers receive the embedded SVG favicon (`image/svg+xml; charset=utf-8`, `public, max-age=86400`, `nosniff`) directly on loopback.
- **Cross-Platform Guard Test Normalization**: Updated `evaluate_guard_test` in `src/admin_ui/handlers.rs` so non-Windows hosts normalize both allowed and blocked Windows drive paths via `guard::normalize_windows_path` instead of prepending the Linux working directory.
- **Admin UI Diagnostics & Polish**: Condensed browser User-Agent strings in `/api/admin/doctor` and added inline `<link rel="icon">` declaration in `src/admin_ui/ui.html`.

### Maintainability & CI Guardrails
- **Test Module Extraction**: Split unit tests out of `src/guard.rs`, `src/policy.rs`, and `src/mcp.rs` into dedicated `src/guard_tests.rs`, `src/policy_tests.rs`, and `src/mcp_tests.rs` modules.
- **10/10 Automated Guardrails**: Tightened Guardrail #8 file-size ceilings (`src/guard.rs` <= 900, `src/policy.rs` <= 1350, `src/mcp.rs` <= 1320) and added Guardrail #10 enforcing `README.md` `MINI_MCP_VERSION` parity, `ui.html` favicon declaration, and `src/main.rs` `/favicon.ico` routing.

## [0.9.1] - 2026-12-08

### Control Center & Admin API
- **Anti-AI-Slop Light-Mode Control Center (`/ui`)**: Rebuilt the loopback Control Center in crisp light mode (`data-theme="light"`, zero `transition: all`) with streamlined navigation, live telemetry, agent management, guard testing, PTY/rollback/browser-tab inspection, MCP client config generator, and diagnostics.
- **Full-Capability Admin API (`/api/admin/*`)**: Modularized admin handlers (`src/admin_ui/handlers.rs`) adding `GET /api/admin/state`, `GET /api/admin/audit` (2 MB bounded tail reader), `POST /api/admin/guard-test`, `GET /api/admin/ptys`, `GET /api/admin/rollbacks`, `GET /api/admin/browser-tabs`, `GET /api/admin/mcp-config`, and `GET /api/admin/doctor`, plus real-time MCP activity tracking (`src/mcp_activity.rs`).
- **Expanded Guardrails & Tests**: Added 9th CI guardrail in `scripts/check_guardrails.sh` and expanded unit test coverage (`src/admin_ui/tests.rs`, `src/shell_tests.rs`).

## [0.9.0] - 2026-12-08

### Security & Hardening
- Hardened `/ui` and `/api/admin/*` loopback isolation with TCP peer-address enforcement, strict `Host` and proxy-header rejection, and Content-Security-Policy (CSP) headers.
- Enforced exact-match loopback SSRF guard on `/api/admin/test-link`.
- Added auto-generated persisted high-entropy secret path management when `MINI_MCP_SECRET_PATH` is unset.
- Scrubbed sensitive parent environment variables from child processes spawned by `shell_exec` and `pty_start`.
- Enforced per-agent `agent_id` isolation across policy checks, browser windows, and audit telemetry.
- Hardened Quick Tunnel isolation with `--config ""` to prevent inheriting local `~/.cloudflared/config.yml` routes.

### Architecture & Maintainability
- Decomposed monolithic modules into focused submodules: `src/admin_ui/`, `src/browser/{mod,tabs,snapshot,autowait,act,inspect,cdp,dom_js,fetch}.rs`, `src/desktop/`, and `src/cli.rs` while maintaining zero `unsafe` Rust (`unsafe_code = "forbid"`).
- Scrubbed all hardcoded local paths from systemd units, cutover scripts, and benchmark harnesses, and hardened `.gitignore`.

### CI & Engineering Guardrails
- Added `scripts/check_guardrails.sh` enforcing 8 automated invariants (Woodpecker CI only, zero `unsafe`, 3-way manifest version parity + `env!("CARGO_PKG_VERSION")` in `admin_ui`, Windows `CREATE_NO_WINDOW` audit, zero tracked clutter, zero personal/forbidden references, shell/Python syntax checks, and `src/` file-size ratchet) wired into `make verify` and `.woodpecker/ci.yml`.

## [0.8.1] - 2026-12-08

### Added & Fixed
- **SaaS Control Center Redesign**: Refined the native-feel `/ui` Control Center with streamlined agent cards, per-agent color pickers, live working URLs, 1-click copy/test, and instant per-agent 21-tool toggles.
- **Quick Tunnel `--config ""` Fix**: Explicitly passed `--config ""` to `cloudflared tunnel --url` so Quick Tunnels never inherit or conflict with an existing `~/.cloudflared/config.yml`.
- **Windows `cloudflared.exe` Discovery**: Expanded Windows `cloudflared.exe` lookup across `PATH`, `%LOCALAPPDATA%`, and `%ProgramFiles%` with `CREATE_NO_WINDOW` (`0x0800_0000`) headless spawning.
- **Permanent Cloudflare Tunnel Support**: Added first-class `public_base_url` integration for permanent named Cloudflare Tunnels alongside 1-click Quick Tunnels across both Linux and Windows deployments.

## [0.8.0] - 2026-12-08

### Added & Redesigned
- **Redesigned Native-Feel Control Center GUI (`src/admin_ui.rs`)**: Replaced the legacy admin page with a lightweight, zero-dependency, sidebar-driven Control Center featuring:
  - **Agents & Working Links**: Per-agent color swatches, live full working URLs, 1-click **Copy URL**, live **Test Link** (`POST /api/admin/test-link` running a real MCP `initialize` handshake with latency readout), instant enable/pause switch, and **+ New Agent** provisioning.
  - **Per-Agent 21-Tool Toggle Matrix**: Horizontal agent selector pills (with color dots) and all 21 tools grouped across Browser, Desktop, Filesystem, Shell & Terminal, and System & Orchestration — each with an instant ON/OFF switch, `RO` / `Scoped` / `Full` segmented control, category toggles, and instant auto-save.
  - **Visual Indicators & Live Preview**: Master + sub-toggles for Chrome Tab Groups, Animated Agent Cursor, and Viewport Border, plus an interactive live preview stage and per-agent color pickers.
  - **1-Click Public HTTPS Quick Tunnel (`POST /api/admin/tunnel/start|stop`)**: Spawns a headless `cloudflared` Quick Tunnel (`CREATE_NO_WINDOW` on Windows, zero console flash) or accepts a custom `public_base_url` in `policy.json` so every generated link works immediately in Gemini, Claude, Cursor, and VS Code.
- **Zero-Weight Per-Agent Browser Tab Groups & Animated Cursor (`extension/background.js`, `extension/manifest.json`, `src/policy.rs`, `src/mcp.rs`)**:
  - Added `"tabGroups"` permission and automatic color-coded Chrome Tab Groups (`⚡ <Agent Name>`) per agent.
  - Added zero-overhead, pointer-events-none colored viewport frame, corner badge, and animated SVG cursor with click ripple ring in each agent's configured color (zero timers/polling; zero DOM nodes when disabled).
  - Windows `--gui` now launches Chrome/Edge in `--app=` window mode with `CREATE_NO_WINDOW` (zero console flash).

## [0.7.1] - 2026-12-08

### Fixed
- **Web Control Center (`/ui`) Version Pill**: Replaced hardcoded `v0.4.0` initial SSR HTML badge in `src/admin_ui.rs` with compile-time `env!("CARGO_PKG_VERSION")` rendering (`render_admin_html()`), plus unit test coverage so `/ui` always displays the live binary version before client JS hydrates.

## [0.7.0] - 2026-12-08

### Added & Improved
- **End-to-End Multi-Step Workflow Engine**:
  - `batch`: Added per-step `retries` (`0..=3`) and `retry_delay_ms` (`50..=3000`) with attempt telemetry alongside `${{steps.<id>.<field>}}` variable chaining for self-healing single-round-trip workflows.
  - `browser_act`: Added native `navigate` step inside `steps: [...]` (across both MV3 Extension and CDP paths) and `wait_for(url_contains=...)` combinable with `selector` and `text`, enabling full multi-page flows (`navigate` → `wait_for` → `fill` → `click` → `wait_for` → `observe="hybrid"`) in one tool call.
  - `desktop_act` & `desktop_observe`: Added native `wait_ms` step support (standalone and inside `steps: [...]`) and automatic phantom tiny X11 popup (`<= 64×64`) fallback in `desktop_observe(mode="hybrid")`.
- **MV3 Extension Latency & Parity Optimizations**: Fused Set-of-Mark overlay injection and capture (`35.4 ms` hybrid SoM), made `tabs(close)` non-blocking (`0.5 ms`, 55× faster), and brought Shadow DOM/iframe parity to `right_click` and `wait_for` (`1.70×` faster overall than CDP).
- **Rust Browser Engine & Shell Hardening**: Fixed `procps-ng 4.0.4` `/bin/kill -s KILL -- -<pid>` negative-PGID parsing in `shell.rs`, added extension and `steps` SPA auto-wait parity, RAII CDP `PendingGuard` cleanup, IPv6 NAT64/6to4 SSRF hardening, and single-pass HTML entity/charset decoding.
- **Cross-Platform Verified Installers**: Added SHA256-verified `scripts/install.sh` (Linux) and `scripts/install.ps1` (Windows) release installers.
- **CLI Diagnostics & Client Config (`--doctor`, `--mcp-config --client`)**: Added `mini-mcpd --doctor` (with `--strict` exit-code mode) and client-tailored `--mcp-config --client <claude|cursor|vscode|gemini>`.
- **Expanded Live E2E Workflow Suite**: Expanded `tests/e2e_suite.py` to 34 live checks including multi-step `batch` browser chaining, multi-page `navigate`+`wait_for`+`hybrid`, 6-step `fs` write/edit/verify/rollback, and `desktop_act(wait_ms)` + `batch` retries.
- **Transport Micro-Benchmark (`benchmarks/bench_transport.py`)**: Added reproducible loopback MCP transport latency & payload benchmark wired into `make bench-transport`.

## [0.6.0] - 2026-12-08

### Added & Improved
- **Modularized Core Engines (`src/browser/` + `src/fs_ops/`)**: Split monolithic browser and filesystem modules into focused submodules — `src/browser/{mod,cdp,dom_js,fetch}.rs` and `src/fs_ops/{mod,read,edit,search}.rs` — preserving zero `unsafe` Rust and full API parity.
- **MV3 Extension Live E2E & 162× Tab-Open Race Fix**: Eliminated the tab-open load-event race in the MV3 extension bridge, verified live at `61.8 ms` isolated tab open, `7.4 ms` semantic snapshot, and `29.3 ms` Set-of-Mark hybrid JPEG.
- **Full Systemd Resilience**: Hardened daemon service units with `StartLimitIntervalSec=0` and `Restart=always` for continuous self-healing without restart-burst lockouts.
- **Upgraded Live Hybrid E2E Suite & Packaging**: Added `make e2e-live` (running `tests/e2e_suite.py --live-url http://127.0.0.1:8790`), `make ext-zip` (packaging `extension/` cleanly into `dist/computer-use-mini-extension.zip`), and the reproducible 4-arm benchmark report in `benchmarks/RESULTS.md`.

## [0.5.0] - 2026-12-08

### Added
- **Extension-First Browser Bridge (`extension/` + `src/ext_bridge.rs` + `ws://127.0.0.1:8790/ws/ext`)**: Zero-dependency MV3 extension for Chrome, Chromium, Brave, Helium, and Edge — zero `--remote-debugging-port` flags, persistent loopback WebSocket with `chrome.alarms` keepalive, and **per-agent isolated browser windows** (`chrome.windows.create({ focused: false })`) so multiple agents browse concurrently without stealing focus.
- **Set-of-Mark Hybrid Semantic + Visual Grounding (`mode="hybrid"`)**:
  - `browser_snapshot(mode="hybrid")`: injects zero-layout-impact `[1]..[N]` numbered badges over interactive elements, captures a lightweight JPEG (`quality=55`, ~25–45 KB), removes the overlay, and returns **both** the compact ARIA/DOM semantic map and annotated image in one call (across both Extension Bridge and CDP fallback).
  - `desktop_observe(mode="hybrid")`: returns AT-SPI2 semantic element map + lightweight 1024 px screenshot in one call.
- **Reproducible Side-by-Side Benchmark Suite & OSS Structure**: Added `benchmarks/` (`fixture_server.py`, `run_mcp_bench.py`, `README.md`), `Makefile`, `ARCHITECTURE.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/config.yml`, and `SECURITY.md` Supported Versions table.

### Fixed & Optimized
- **Zero-latency `window.confirm()` / `alert()` / `prompt()`**: `TabSession::call_dialog_aware` races `Page.javascriptDialogOpening` against in-flight CDP input/eval calls, cutting `T3` Shadow DOM + Confirm wall time from **40.28 s → 12.18 s** (beating Playwright MCP `12.70 s` and Chrome DevTools MCP `12.99 s`).
- **Event-driven tab navigation**: Replaced `PUT /json/new?{NON_ALPHANUMERIC}` URL encoding with clean blank-tab creation + `Page.navigate` + `Page.loadEventFired` wait.
- **Ref-shift-resistant diffs & token caps**: `browser_snapshot(since="latest")` strips `[N]` prefixes before diffing, isolates filtered caches, separates DOM read/write passes, merges network request/response events by `request_id`, and caps console/URL payloads.
- **Security hardening**: Canonicalized `..`/symlink path normalization in `policy.rs`, checked nested `steps[*].confirm_destructive` and non-`fs_*` file paths, added strict `Host`/CSRF/XSS protections in `admin_ui.rs`, guarded `desktop_act(kill_app, pid=...)` via `/proc/<pid>/cmdline`, unified `DEFAULT_MCP_PORT = 8790`, and generalized all host-specific strings.

## [0.4.0] - 2026-12-08

### Added & Improved
- **Live Policy & Permission Engine (`policy.json`)**: Per-tool toggles and permission levels (`off`, `read_only`, `scoped`, `full`) for all 21 tools, plus configurable `allowed_paths`, `denied_paths`, `max_fs_depth`, `allow_sudo`, `allow_destructive`, `allow_network_fetch`, and `default_browser_profile` with sub-millisecond hot-reload and zero restart.
- **Lightweight GUI & TUI Control Center**:
  - **Localhost Web GUI (`mini-mcpd --gui` / `http://127.0.0.1:8790/ui`)**: Embedded zero-bloat dark-mode settings app strictly bound to loopback (rejects any Cloudflare/proxy forwarded headers), with live tool matrix, scope/depth controls, and one-click agent provisioning.
  - **Native Terminal TUI (`mini-mcpd --tui`)**: Cross-platform safe-Rust (`crossterm`) 3-tab terminal UI for toggling tools, tuning scope/depth, creating/deleting agents, and hot-reloading the live daemon.
- **One-Click Multi-Agent Provisioner**: Creating an agent generates a unique 192-bit zero-step capability URL (`/mcp-<48-hex>`), binds custom or preset permissions (`full`, `coder`, `browser`, `readonly`), provisions an isolated **X11 MPX virtual keyboard & mouse seat** (`xinput create-master`), and optionally creates a **dedicated virtual monitor** (`xrandr --setmonitor`) with clean teardown on delete.
- **Long-Workflow Benchmark Gap Fixes**:
  - Stripped unfiltered `structuredContent` from filtered/limited `desktop_observe(mode="apps")` responses (eliminating a 79 KB token leak).
  - Fixed `fs_read(max_chars=...)` to compute exact `end_line` and emit `next_offset` when truncated mid-file.
  - Set MCP `isError: true` (and halted `batch(continue_on_error=false)`) whenever a guard or policy blocks a tool call.
  - Aliased `pty_manage(action="close")` → `"kill"`, aliased `system_info` sections (`cpu`/`memory`/`ram` → `hardware`) with a valid-sections hint on unknown keys, and capped `browser_act(observe=true)` snapshot elements to 80.

## [0.3.0] - 2026-12-07

### Added & Improved
- **Cross-Platform Linux + Windows Support**: Native `mini-mcpd.exe` build for Windows 11 with 100% headless subprocess execution (`CREATE_NO_WINDOW = 0x08000000`, zero console flashes), PowerShell `shell_exec` & `pty_start`, `taskkill /F /T /PID` process-tree cleanup, cross-platform `USERPROFILE`/`HOME` resolution, Windows Chrome/Edge/Brave binary & `DevToolsActivePort` auto-detection, Windows `system_info` (all drives, `netstat` TCP ports, running services), and Windows Protected Path & Command Guards (`C:\Windows`, `C:\Program Files`, `C:\ProgramData`, `Remove-Item -Recurse -Force`, `rmdir /s /q`, `Stop-Computer`, `Restart-Computer`).
- **Browser Ergonomics & Performance Telemetry**:
  - `browser_tabs(action="open")` now waits for `document.readyState == "complete"` by default (`wait_for_load=true`, `wait_ms=2500`) and returns the resolved `url`, `title`, and `ready_state`.
  - `browser_act(action="fill" | "type")` now accepts both `text` and `value` parameters alongside `ref` or CSS `selector`.
  - Added `browser_inspect(mode="perf")` for live Core Web Vitals & Navigation Timing (`ttfb_ms`, `dom_interactive_ms`, `dom_content_loaded_ms`, `load_ms`, `fcp_ms`, `lcp_ms`, `cls`, `dom_nodes`, `resource_count`, `js_heap_used_mb`).
- **Head-to-Head Competing Benchmarks**: Added live same-host benchmarks comparing `computer-use-mini` against `@playwright/mcp`, `chrome-devtools-mcp@1.2.0`, `cua-driver v0.73.3`, and the legacy 92-tool stack.

## [0.2.5] - 2026-12-07

### Added & Improved
- **Zero-Friction Connection CLI**: Added `mini-mcpd --print-url`, `--mcp-config`, and `--help` so users can immediately copy their single capability URL or ready-to-paste MCP client JSON config in one command.
- **MCP Spec Alignment**: Updated `initialize` `serverInfo` to `{"name": "computer-use-mini", "title": "Computer Use Mini", "version": "0.2.5"}` for consistent MCP `2025-06-18` client display.
- **Repository Presentation**: Added custom vector hero banner (`docs/assets/hero.svg`) and architecture diagram (`docs/assets/architecture.svg`), upgraded `README.md` with verified live benchmarks and industry comparison matrix, and added `CODE_OF_CONDUCT.md` and GitHub issue templates.

## [0.2.4] - 2026-12-07

### Performance & Token Efficiency
- **Browser CDP Fast-Path & Parallel Enable**: Concurrently enable `Page`/`Runtime`/`Network`/`DOM` via `tokio::join!`, skip `list_raw_targets` when reusing an alive tab session, and replace $O(N^2)$ snapshot diffing with `HashSet`-backed $O(N)$ diffing.
- **Smaller Payloads**: Added `browser_snapshot(viewport_only, screenshot_format, screenshot_quality)`, `desktop_observe(apps, filter, limit=50)` + default `max_image_dimension=1440` (`0` for native resolution), and `fs_read(mode="outline")` + UTF-8-safe `max_chars` enforcement with `next_offset` pagination.

### Added & Improved
- **Browser Cookie Management**: Added `browser_inspect` actions `set_cookies`, `sync_cookies` (from Chrome/Chromium/Brave profiles), and `domain` filtering on `cookies`.
- **Interactive PTY Ergonomics**: Added `pty_io(wait_idle_ms)` early-exit idle detection, `pty_io(signal="SIGINT"|"SIGTERM"|"EOF")`, and removed the forced 2000 ms floor on `wait_for`.
- **Filesystem & Batch**: Added `fs_edit(replace_all=true)` (top-level & per-edit) and native MCP image hoisting in `batch` so screenshots/images returned by sub-calls render directly instead of being buried in JSON text.
- **Desktop Auth & Metadata Hygiene**: Fixed `cua.env` token parser to recognize `CUA_DRIVER_RS_MCP_HTTP_TOKEN` (and `*_TOKEN` / env overrides) and replaced hardcoded `cua-driver` client version with `env!("CARGO_PKG_VERSION")`.

## [0.2.3] - 2026-12-07

### Security
- **Path Guard**: Fixed dangling-symlink bypass and dropped `..` components via upfront lexical normalization and iterative `symlink_metadata`/`read_link` resolution (40-hop limit).
- **Command Guard**: Hardened command normalization (line continuations, quotes/backslashes, split `rm -r -f` flags across all protected paths, optional `docker`/`systemctl` flags, interpreter/pipe-to-shell/xargs evasions) and extended guard + audit logging to `pty_io`, `desktop_act(kill_app)`, and `desktop_advanced(run_script)`.
- **SSRF Protection**: Added `http`/`https`-only scheme validation and DNS-resolved private/loopback/link-local/CGNAT/multicast IP blocking across both initial requests and manual redirect hops (max 5) in `fs_read(url)` and `browser_inspect(fast_fetch)`.
- **Audit Log**: Switched to bounded `sync_channel(4096)` with persistent `BufWriter`, 10 MB rotation (`.jsonl.1`), and graceful-shutdown `flush_audit()`.
- **HTTP Hardening**: Return `413 Payload Too Large` on oversized bodies, `405 Method Not Allowed` on non-`POST`/`DELETE` MCP requests, `502 Bad Gateway` on OAuth upstream read errors, and 30 s client timeouts.

### Performance & Token Efficiency
- **20× Faster Desktop Calls**: Added `.tcp_nodelay(true).no_proxy()` and body draining on `cua-driver` HTTP keep-alive connections (eliminating the ~42 ms Linux TCP delayed-ACK penalty).
- **Leaner Binary & Schema**: Enabled `lto = "fat"`, `panic = "abort"`, exact `tokio` features, `reqwest` gzip/brotli/deflate compression, `OnceLock`-memoized `tool_definitions()`, deduplicated `browser_act.steps` schema, and `fs_list(include_hidden=false)` filtering `.git`/`target`/`node_modules` by default.
- **Bounded Memory**: Streamed `fs_read`, `fs_search`, `fs_read(url)`, `fast_fetch`, and `shell_exec` with hard byte caps before buffering; FIFO + 64 MB byte-budget eviction in `RollbackStore`; unknown-tool bucketing in `Metrics`.

### Fixed & Added
- **PTY Monotonic Ring Buffer**: Replaced raw index cursor with monotonic `total_written`/`base_offset` so `read_mode="new"` and `wait_for` never break past 512 KB; added process-group kill + `wait()` reaping to prevent zombies and `kill_on_drop(true)` for timed-out commands.
- **Browser CDP**: Dynamic iframe viewport offset calculation after `scrollIntoView`, cross-realm `HTMLInputElement.prototype` in `fill`, dead-session pruning + single-retry reconnect, guaranteed temp PDF tab cleanup, parallel multi-URL `fast_fetch(urls=[...])`, and clean agent browser shutdown.
- **Filesystem & Batch**: `fs_edit(dry_run=true)` diff preview, CRLF mismatch detection, multi-file failure auto-rollback, cross-FS `EXDEV` move fallback, binary NUL-byte detection, proper anchored glob matching, typed `batch` `${{steps.<id>.<field>}}` interpolation, and strict JSON-RPC 2.0 notification handling.
- **Open-Source Infrastructure**: Added `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `rustfmt.toml`, Woodpecker CI pipeline (`.woodpecker/ci.yml`), Official MCP Registry `2025-12-11` `server.json`, and 23 offline Rust unit tests (`unsafe_code = "forbid"`).

## [2.2.0] - 2026-12-07

- Initial public commit of `mini-mcpd` replacing the legacy 92-tool 3-runtime stack with a 21-tool native Rust binary.
