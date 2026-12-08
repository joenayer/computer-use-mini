# AGENTS.md — computer-use-mini (`mini-mcpd`)

## Architecture
- Single native Rust binary (`src/main.rs`) serving Streamable HTTP MCP (`2025-06-18`) over a constant-time secret path while proxying `/mcp` + OAuth endpoints to `OAUTH_UPSTREAM`.
- 21 strict-schema annotated tools across:
  - System (`src/sysinfo_mod.rs`), Shell/PTY (`src/shell.rs`)
  - Modular Filesystem (`src/fs_ops/{mod,read,edit,search}.rs`)
  - Modular Extension-First + Dual-Profile CDP Browser (`src/browser/{mod,cdp,dom_js,fetch}.rs`, `src/ext_bridge.rs`, `extension/`)
  - Desktop (`src/desktop.rs`), Control Center Web UI (`src/admin_ui.rs`), TUI (`src/tui.rs`)
  - Compound `batch` with `${{steps.<id>.<field>}}` chaining & retries (`src/mcp.rs`)
- Guardrails, policy, and telemetry in `src/guard.rs`, `src/policy.rs`, and `src/metrics.rs`. Zero `unsafe` code (`unsafe_code = "forbid"`).

## Mandatory Verification Before Committing
```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets -- -D warnings
cargo test --locked
make verify
```

## Non-Negotiable Engineering Invariants
1. **Single Version Source of Truth**: `Cargo.toml`, `server.json`, and `extension/manifest.json` MUST match (enforced by `version_parity_across_manifests` unit test). Never hardcode version strings in `src/admin_ui.rs` (`/ui`) or CLI output—always use `env!("CARGO_PKG_VERSION")` (verified by `admin_ui_sets_security_headers_and_escapes_html` and `http.ui_localhost_and_host_guard`).
2. **Woodpecker CI Only**: CI lives exclusively in `.woodpecker/ci.yml`. NEVER create `.github/workflows/` (enforced by `make verify` and CI).
3. **Zero Private Data in Git**: Never commit secret URLs, tokens (`MINI_MCP_SECRET_PATH`, `gemini-url.txt`, `cua.env`), private hostnames, or personal domains.
4. **Schema Discipline**: Do not add new top-level tools without strong justification; extend the existing 21 tools with additive optional fields. Keep every property strictly typed (`"type"`).
5. **Browser & Extension Invariants**:
   - Chrome MV3 `chrome.scripting.executeScript` cannot script `data:` or `about:blank` URLs—always scope `data:` tests to `profile="agent"` (CDP).
   - Headless Linux Chrome launches MUST pass `--password-store=basic` and `--use-mock-keychain` to prevent 25 s KWallet/Keyring D-Bus hangs on `Network.getCookies`.
6. **Windows Headless Invariant**: Windows background launchers and `--gui` MUST avoid visible console windows or terminal flashes (`wscript.exe //B //NoLogo` with `SW_HIDE` VBS for Scheduled Tasks; `CREATE_NO_WINDOW` `0x08000000` in Rust `CommandExt`).
7. **Live Deployment Safety**: Test live changes against an isolated staging port or run `make e2e-live` immediately after atomic binary swap (`install -m 0755 ... .new && mv -f .new ...`), and reload the unpacked MV3 extension after bumping `extension/manifest.json`.
