# Installing `computer-use-mini` (`mini-mcpd`)

This guide is written for AI coding agents (Cline, Claude Code, Cursor, Gemini CLI) installing and configuring `computer-use-mini` (`v0.10.27`) on a user's machine.

`mini-mcpd` is a single zero-`unsafe` Rust binary exposing 21 tools over **Streamable HTTP MCP (`2025-06-18`)** using a constant-time high-entropy capability URL. It does **not** use `stdio` transport.

## 1. Install the `mini-mcpd` Binary

Run the official installer for the host OS:

- **macOS / Linux:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.sh | sh
  ```
- **Windows (PowerShell):**
  ```powershell
  irm https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.ps1 | iex
  ```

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

## 3. Configure the MCP Client

### Cline (`cline_mcp_settings.json`)

Add a Streamable HTTP entry to the user's Cline MCP settings (`cline_mcp_settings.json`), substituting the URL from `mini-mcpd --print-url`:

```json
{
  "mcpServers": {
    "computer-use-mini": {
      "url": "http://127.0.0.1:8790/mcp-YOUR-SECRET-PATH",
      "type": "streamableHttp",
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

### Other Clients (Auto-Generated Snippets)

`mini-mcpd` prints ready-to-paste client configs directly:

```bash
mini-mcpd --mcp-config --client claude   # Claude Code / Claude Desktop
mini-mcpd --mcp-config --client cursor   # Cursor / Windsurf
mini-mcpd --mcp-config --client gemini   # Gemini CLI (uses httpUrl)
mini-mcpd --mcp-config --client vscode   # VS Code Copilot MCP
```

## 4. Optional Capabilities

- **Signed-In Chrome Automation**: Open `mini-mcpd --gui` (Control Center at `http://127.0.0.1:8790/ui`) and follow **Set up Chrome** to load the MV3 bridge extension (`extension/`), or let `mini-mcpd` fall back to managed CDP.
- **Desktop GUI Automation (`desktop_*` tools)**: Requires a separate `cua-driver` HTTP service listening at `CUA_MCP_URL` (default `http://127.0.0.1:8791/mcp`). Shell, PTY, filesystem, browser, system, and batch tools work out of the box with `mini-mcpd` alone.
- **Remote HTTPS Access (Cloud AI Clients)**: Click **Start Quick Tunnel** in `/ui`, or configure a named Cloudflare Tunnel via `MINI_MCP_PUBLIC_URL`.

## 5. Verify Installation

Run host diagnostics and confirm the server responds:

```bash
mini-mcpd --doctor --json
mini-mcpd --status --json
```

Once connected in the MCP client, call `system_info` to verify tool execution.
