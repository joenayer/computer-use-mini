# ADR 0001: Unify Browser Transport Seam

- **Status**: Accepted
- **Date**: 2026-12-10
- **Scope**: `src/browser/`, `src/ext_bridge.rs`, `extension/`

## Context

`computer-use-mini` exposes five browser MCP tools (`browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect`) that operate over two distinct backends:

1. **MV3 Extension Adapter** (`src/ext_bridge.rs` + `extension/background.js`) over `/ws/ext` for signed-in `profile="user"` tabs without `--remote-debugging-port`.
2. **CDP Adapter** (`src/browser/cdp.rs`) over native Chrome DevTools Protocol WebSockets for isolated `profile="agent"` headless Chromium sessions and fallback when the extension is disconnected.

Previously, `BrowserEngine` (`src/browser/mod.rs`) and its submodules (`tabs.rs`, `snapshot.rs`, `act.rs`, `inspect.rs`) each checked `should_use_extension(&args)` inline and branched between `call_extension(...)` and direct CDP calls. That scattered routing caused subtle parity drift between the two backends (such as `press_key` modifiers, `screenshot_quality`, `emulate`, `block_urls`, and `fetch_url` landing in CDP before MV3) and made transport-level testing tightly coupled to live browser processes.

## Decision

Introduce a single `BrowserTransport` seam (`src/browser/transport.rs`) exposing `SelectedTransport::{Extension, Cdp}` and typed `ExtensionCommand` requests:

- Centralize backend selection (`profile`, extension connectivity, and fallback rules) in one transport dispatcher rather than per-tool `if should_use_extension(...)` branches.
- Normalize responses (metadata tags, error formats, and binary/image payloads) at the transport boundary so every browser submodule consumes a uniform contract.
- Keep `browser_inspect(fast_fetch)` on its zero-browser SSRF-validated `reqwest` path (`src/browser/fetch.rs`) outside the live browser transport.

## Consequences

- **Positive**: New browser capabilities and options (e.g., `screenshot_quality`, `modifiers`, `emulate`, `block_urls`) must satisfy one transport contract, preventing silent MV3/CDP parity gaps.
- **Positive**: Tool-level logic (`autowait.rs`, `snapshot.rs`, `act.rs`) becomes testable against deterministic in-memory mock transports without spawning Chromium.
- **Trade-off**: Transport-specific escape hatches (such as Chrome MV3 restrictions on `data:` / `about:blank` scripting) must be modeled explicitly in adapter capability checks rather than ad-hoc conditionals.
