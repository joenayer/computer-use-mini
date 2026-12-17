# Connecting Any AI Client in 1 Step

`computer-use-mini` (`mini-mcpd`) speaks standard **Streamable HTTP MCP (`2025-06-18`)** over a **single constant-time high-entropy capability URL**. There is no OAuth callback wizard, no custom header configuration, and no local `stdio` bridge required.

---

## 1. Single-URL Cloud Agents (Gemini, ChatGPT, Claude.ai & Web/Mobile AI)

Many cloud AI platforms **do not have built-in computer use** and **only accept a single HTTPS MCP server URL**. `mini-mcpd` is purpose-built for this workflow:

1. Start `mini-mcpd` and open the localhost Control Center:
   ```bash
   mini-mcpd --gui
   ```
2. Click **Start Quick Tunnel** (or configure a permanent named Cloudflare Tunnel via `MINI_MCP_PUBLIC_URL` / `public_base_url` in `policy.json`).
3. Create an agent profile (for example, `Gemini — Research & Browser` or `Workstation Full`) and click **Copy URL**.
4. Paste that **one HTTPS URL** into your client's Custom MCP Server field:
   - **Gemini (Web / Custom MCP Connector)**: Paste the single HTTPS URL directly — no auth headers or OAuth steps needed.
   - **Claude.ai (Remote MCP Integration)**: Add Custom Integration → paste the single HTTPS URL.
   - **ChatGPT (Custom MCP Connector)**: Settings → Connectors → Add MCP Server → paste the single HTTPS URL.

> **Tip:** Mint separate capability URLs per cloud client in `/ui` so each agent gets its own color-coded Chrome Tab Group (`Gemini`, `Claude`, `ChatGPT`) and its own least-privilege tool matrix (`Off` / `RO` / `Scoped` / `Full`).

---

## 2. Gemini CLI (`httpUrl` vs `url`)

Gemini CLI distinguishes between SSE (`url`) and Streamable HTTP (`httpUrl`). Always use `httpUrl` (or `--transport http`) so Gemini CLI connects via Streamable HTTP without showing `Disconnected`:

```bash
# Auto-generate the exact Gemini CLI JSON block
mini-mcpd --mcp-config --client gemini
```

Or add it directly:

```bash
gemini mcp add --transport http -s user computer-use-mini "$(mini-mcpd --print-url)"
```

---

## 3. Claude Desktop & Claude Code

```bash
# Print ready-to-paste config
mini-mcpd --mcp-config --client claude
```

For **Claude Code**:

```bash
claude mcp add --transport http computer-use-mini "$(mini-mcpd --print-url)"
```

---

## 4. Cursor & Windsurf

```bash
mini-mcpd --mcp-config --client cursor
```

Paste the generated block into `~/.cursor/mcp.json` (Cursor) or `~/.codeium/windsurf/mcp_config.json` (Windsurf).

---

## 5. VS Code (Copilot / MCP)

VS Code uses a top-level `"servers"` key instead of `"mcpServers"`. `--mcp-config --client vscode` handles this automatically:

```bash
mini-mcpd --mcp-config --client vscode
```

Paste into `.vscode/mcp.json` or your User Settings `mcp.json`.

---

## 6. OpenAI Codex CLI

```bash
mini-mcpd --mcp-config --client codex
```

Paste the generated TOML block into `~/.codex/config.toml` (the `codex-cli` alias is also supported).

---

## 7. Zed

Add your single-URL capability endpoint to Zed's `settings.json` under `context_servers`:

```json
{
  "context_servers": {
    "computer-use-mini": {
      "url": "http://127.0.0.1:8790/mcp-YOUR-SECRET-PATH"
    }
  }
}
```

---

## 8. Permanent Cloudflare Named Tunnel (Optional)

If you want a permanent HTTPS URL that never changes across restarts (recommended for Gemini Web, Claude.ai, ChatGPT, and mobile access):

1. Install `cloudflared` and sign in once: `cloudflared tunnel login`
2. Create a named tunnel: `cloudflared tunnel create computer-use-mini`
3. Route a subdomain you own: `cloudflared tunnel route dns computer-use-mini mcp.yourdomain.com`
4. Run `cloudflared tunnel run --url http://127.0.0.1:8790 computer-use-mini` (or install it as a service)
5. Save `https://mcp.yourdomain.com` in **Control Center (`/ui`) → Remote Access & URL**, in `mini-mcpd --tui` (`[4] URL & Tunnel`), or via `mini-mcpd --init --url https://mcp.yourdomain.com`.

---

## 9. Verifying the Connection

From the Control Center (`/ui`), click **Test Link** on any agent to execute a real MCP `initialize` handshake and view live round-trip latency, or run:

```bash
mini-mcpd --status --json
mini-mcpd --doctor --json
```
