# Changelog

All notable changes to `computer-use-mini` (`mini-mcpd`) are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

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
