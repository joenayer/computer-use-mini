# Installing `computer-use-mini` (`mini-mcpd`)

This guide is written for AI coding agents (Claude Code, Cursor, Codex, Gemini CLI, OpenCode, Windsurf, VS Code, Zed, Cline) installing and configuring `computer-use-mini` (`v0.10.28`) on a user's machine.

`mini-mcpd` is a single zero-`unsafe` Rust binary exposing 21 tools (`4,459 / 5,000` est. schema tokens, `~8–17 MB` RAM) over **Streamable HTTP MCP (`2025-06-18`)** using a constant-time high-entropy capability URL. It is registered in the Official MCP Registry as `io.github.joenayer/computer-use-mini` (with root `glama.json` for Glama discovery) and does **not** use `stdio` transport. You can also install the first-party Agent Skill directly via `npx skills add joenayer/computer-use-mini`.

## 1. Install the `mini-mcpd` Binary

Choose the cleanest package manager for the host OS:

- **Rust (`crates.io` / `cargo-binstall`):**
  ```bash
  cargo binstall mini-mcpd   # prebuilt binary
  # or build from source:
  cargo install mini-mcpd
  ```
- **Homebrew (macOS / Linux):**
  ```bash
  brew install joenayer/tap/computer-use-mini
  ```
- **Scoop (Windows):**
  ```powershell
  scoop bucket add joenayer https://github.com/joenayer/scoop-bucket
  scoop install computer-use-mini
  ```
- **Nix / NixOS (`flake.nix`):**
  ```bash
  nix run github:joenayer/computer-use-mini
  ```
- **Arch Linux AUR (`packaging/aur/`):** `computer-use-mini-bin`
- **Direct OS Installers:**
  - macOS / Linux: `curl -fsSL https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.sh | sh`
  - Windows (PowerShell): `irm https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.ps1 | iex`

Verify the binary is on `PATH`:
```bash
mini-mcpd --version
```

## 2. Initialize & Obtain the Capability URL

Initialize the local daemon (generates a persistent high-entropy capability path and starts the Streamable HTTP listener on `127.0.0.1:8790` by default):

```bash
mini-mcpd --init --preset gemini-safe
mini-mcpd --print-url
```

Store the printed URL (for example, `http://127.0.0.1:8790/mcp-<secret>`) — this is the sole endpoint required for MCP clients. Never log or commit the secret URL to public files.

## 3. Configure Any Supported MCP Client (One-Command `connect` or `--mcp-config --write`)

`mini-mcpd` supports 10 native client formats (`claude`, `claude-code`, `cursor`, `vscode`, `gemini`, `codex`, `opencode`, `windsurf`, `zed`, `cline`) and can atomically merge into each client's config file (writing a `.bak` backup, preserving existing sibling servers, and supporting `--rollback` and `disconnect`):

```bash
# Recommended one-command registration (preview first with --dry-run):
mini-mcpd connect <claude|claude-code|cursor|vscode|gemini|codex|opencode|windsurf|zed|cline> --dry-run
mini-mcpd connect <claude|claude-code|cursor|vscode|gemini|codex|opencode|windsurf|zed|cline>
mini-mcpd connect <client> --rollback   # restore .bak backup
mini-mcpd disconnect <client>           # remove computer-use-mini entry cleanly

# Equivalent explicit --mcp-config --write flags:
mini-mcpd --mcp-config --client <claude|cursor|vscode|gemini|codex|opencode|windsurf|zed|cline> --dry-run

# Atomically write to the client's default config path:
mini-mcpd --mcp-config --client claude   --write   # Claude Code / Claude Desktop
mini-mcpd --mcp-config --client cursor   --write   # Cursor (~/.cursor/mcp.json)
mini-mcpd --mcp-config --client windsurf --write   # Windsurf (uses serverUrl)
mini-mcpd --mcp-config --client vscode   --write   # VS Code Copilot MCP ("servers")
mini-mcpd --mcp-config --client gemini   --write   # Gemini CLI (uses httpUrl)
mini-mcpd --mcp-config --client codex    --write   # OpenAI Codex CLI (~/.codex/mcp.json)
mini-mcpd --mcp-config --client opencode --write   # OpenCode (~/.config/opencode/opencode.json)
mini-mcpd --mcp-config --client zed      --write   # Zed ("source": "custom")
mini-mcpd --mcp-config --client cline    --write   # Cline (cline_mcp_settings.json)
```

Optional flags for custom setups:
- `--output <path>`: write to a custom config file path instead of the client default.
- `--server-name <name>`: register under a custom server key (default: `computer-use-mini`).
- `--local`, `--agent <id>`, `--port <port>`: target a specific agent RBAC profile or local port.

## 4. Optional Capabilities

- **Signed-In Chrome Automation**: Open `mini-mcpd --gui` (Control Center at `http://127.0.0.1:8790/ui`) and follow **Set up Chrome** to load the MV3 bridge extension (`extension/`), or let `mini-mcpd` fall back to managed CDP.
- **Desktop GUI Automation (`desktop_*` tools)**: Works with the local OS accessibility driver (`CUA_MCP_URL`, default `http://127.0.0.1:8791/mcp`). Shell, PTY, filesystem, browser, system, and batch tools work out of the box with `mini-mcpd` alone.
- **Remote HTTPS Access (Cloud AI Clients)**: Click **Start Quick Tunnel** in `/ui`, or configure a named Cloudflare Tunnel via `MINI_MCP_PUBLIC_URL`.

## 5. Verify Installation

Run host diagnostics and confirm the server responds:

```bash
mini-mcpd --doctor --json
mini-mcpd --status --json
```

Once connected in the MCP client, call `system_info` to verify tool execution.
