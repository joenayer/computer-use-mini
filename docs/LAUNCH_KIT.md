# Multi-Channel Launch Kit (`computer-use-mini`)

Ready-to-post copy for high-velocity developer channels beyond awesome-list PRs. All metrics match `README.md` (`8.6 MB` Linux / `8.1 MB` Windows, `~8 MB` idle RAM, zero Node/Docker/`unsafe`, 21 MCP tools, MIT OR Apache-2.0).

## 1. Hacker News (`Show HN`)

**Title:** `Show HN: Computer Use Mini – Background desktop and Chrome MCP server in 8 MB Rust`

**Body:**
```text
I built computer-use-mini because most computer-use setups either spin up a slow headless browser that gets blocked by logins/CAPTCHAs, or hijack my mouse and steal window focus while I'm trying to work.

It's a single safe Rust binary (8.6 MB Linux / 8.1 MB Windows, ~8 MB idle RAM, zero Node, zero Docker, zero unsafe code) that exposes 21 MCP tools over Streamable HTTP:

- Background desktop control via native accessibility APIs (AT-SPI2 on Linux, AXUIElement on macOS, UIA on Windows) without stealing foreground focus.
- Extension-first Chrome automation (with CDP fallback) using semantic ARIA+DOM snapshots and `since='latest'` diffs instead of attaching `chrome.debugger` on every turn.
- Explicit human-takeover handoff when a site asks for 2FA/CAPTCHAs, plus double-Esc instant stop.
- Works with Claude, Gemini, ChatGPT, Cursor, and other MCP clients.

Install: `cargo install mini-mcpd` or `brew install joenayer/tap/computer-use-mini` or `scoop install computer-use-mini`

Live demo: https://joenayer.github.io/computer-use-mini/
27s video: https://joenayer.github.io/computer-use-mini/launch-video-16x9-narrated.mp4
Repo: https://github.com/joenayer/computer-use-mini

Happy to answer questions about the accessibility backends, extension vs. CDP trade-offs, or token savings from diff snapshots.
```

## 2. Reddit (`r/LocalLLaMA`, `r/ClaudeAI`, `r/mcp`)

**Title:** `I built a single 8 MB Rust MCP server for background desktop + signed-in Chrome automation (no mouse hijacking, zero Node/Docker)`

**Body:**
```text
Most browser/computer-use agents break on two daily-driver problems: fighting fresh logins/CAPTCHAs in headless browsers, and stealing your mouse/focus while you're working.

computer-use-mini is MIT/Apache-2.0, runs as a single ~8 MB native Rust binary (~8 MB idle RAM, zero `unsafe`), and plugs into Claude, Gemini, Cursor, or Codex over one local HTTPS/MCP link:

- Uses your real signed-in Chrome via an MV3 extension (semantic ARIA diffs with `since='latest'`, CDP only as fallback).
- Controls desktop apps in the background through native accessibility trees (AT-SPI2 / AXUIElement / UIA).
- Pauses cleanly for 2FA/CAPTCHAs with human takeover and double-Esc stop.

Demo (27s): https://joenayer.github.io/computer-use-mini/launch-video-16x9-narrated.mp4
GitHub: https://github.com/joenayer/computer-use-mini
```

## 3. Dev.to / Lobsters Technical Deep-Dive Outline

**Title:** `Why we stopped attaching chrome.debugger on every AI browser turn`

1. The real-world failure mode: top debugger infobar layout shifts mid-click, repeated attach/detach cycles, and token bloat from full screenshots.
2. Splitting the transport seam: MV3 content script for semantic ARIA+DOM snapshots (`[N]` refs, Shadow DOM/iframe traversal, `since='latest'` diffs), reserving `chrome.debugger` strictly as a per-tab fallback for privileged input.
3. Extending the same discipline to the OS layer: AT-SPI2 / AXUIElement / UIA pattern-only background calls (`Invoke`/`SetValue`/`Expand`) with explicit `background_unavailable` instead of silent foreground stealing.
4. Benchmark numbers and trade-offs (8.6 MB Linux / 8.1 MB Windows, ~8 MB idle RAM, zero Node/Docker/`unsafe`).

## 4. X / Twitter Short Video Post (`speed-race-10s.mp4`)

```text
Tired of AI agents stealing your mouse or getting blocked in headless Chrome?

computer-use-mini connects Claude, Gemini, ChatGPT & Cursor to your real signed-in Chrome + desktop in the background:
- Single 8 MB Rust binary (~8 MB idle RAM)
- 1-click takeover for 2FA
- Double-Esc instant stop
- Free & open source

https://github.com/joenayer/computer-use-mini
```
