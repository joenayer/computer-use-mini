# Connecting Any AI Client in 1 Step

`computer-use-mini` (`mini-mcpd`) speaks standard **Streamable HTTP MCP (`2025-06-18`)** over a **single constant-time high-entropy capability URL** (registered in the Official MCP Registry as `io.github.joenayer/computer-use-mini`). There is no OAuth callback wizard, no custom header configuration, and no local `stdio` bridge required.

For all 11 local CLI/IDE clients (`claude`, `claude-code`, `cursor`, `vscode`, `gemini`, `codex`, `antigravity`, `opencode`, `windsurf`, `zed`, `cline`), `mini-mcpd connect <client>` (or `mini-mcpd --mcp-config --client <name> --write`) merges the exact native schema atomically into your client config (creating a `.bak` backup and preserving existing servers). Use `mini-mcpd --export-mcp-json <path>` to write a standalone `mcpServers` JSON file for scoped CLI helpers. Run `mini-mcpd connect --list` (or `--status --json`) to audit registration status across all 11 clients without touching disk or printing capability secrets. Pass `--dry-run` to preview, `--rollback` to restore `.bak`, `mini-mcpd disconnect <client>` to remove the entry, `--output <path>` to target a custom path, or `--server-name <name>` to customize the server key.

---

## 1. Single-URL Cloud Agents (Gemini, ChatGPT, Claude.ai & Web/Mobile AI)

Cloud AI platforms either lack computer use on Windows/Linux (for example, Gemini Computer Use is restricted to Apple Silicon Macs on macOS 15+ in US/IN/JP/KR personal accounts) or only accept a single HTTPS MCP URL. `mini-mcpd` is built for this workflow:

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
# Atomically write the exact Gemini CLI JSON block
mini-mcpd --mcp-config --client gemini --write
```

Or add it directly:

```bash
gemini mcp add --transport http -s user computer-use-mini "$(mini-mcpd --print-url)"
```

---

## 3. Claude Desktop & Claude Code

```bash
# Atomically write config (or omit --write to print)
mini-mcpd --mcp-config --client claude --write
```

For **Claude Code**:

```bash
claude mcp add --transport http computer-use-mini "$(mini-mcpd --print-url)"
```

---

## 4. Cursor & Windsurf

Cursor uses `"url"` (`~/.cursor/mcp.json`), whereas Windsurf requires `"serverUrl"` (`~/.codeium/windsurf/mcp_config.json`). Use the dedicated client flag for each:

```bash
mini-mcpd --mcp-config --client cursor --write
mini-mcpd --mcp-config --client windsurf --write
```

---

## 5. VS Code (Copilot / MCP)

VS Code uses a top-level `"servers"` key instead of `"mcpServers"`. `--mcp-config --client vscode` handles this automatically:

```bash
mini-mcpd --mcp-config --client vscode --write
```

Pass `--output .vscode/mcp.json` to write a workspace-scoped config instead of User Settings.

---

## 6. OpenAI Codex CLI

Codex CLI reads Streamable HTTP MCP servers from `~/.codex/config.toml` under `[mcp_servers.computer-use-mini]`:

```bash
mini-mcpd connect codex
# or: mini-mcpd --mcp-config --client codex --write
```

(The `codex-cli` alias is also supported.)

### Antigravity

Antigravity reads `~/.gemini/antigravity/mcp_config.json` (`{"mcpServers":{"computer-use-mini":{"url":"..."}}}`):

```bash
mini-mcpd connect antigravity
```

---

## 7. OpenCode

OpenCode registers remote MCP servers under `"mcp"` with `"type": "remote"` in `~/.config/opencode/opencode.json`:

```bash
mini-mcpd --mcp-config --client opencode --write
```

---

## 8. Zed

Zed registers HTTP MCP servers under `context_servers` with `"source": "custom"`:

```bash
mini-mcpd --mcp-config --client zed --write
```

---

## 9. Cline

Cline registers Streamable HTTP MCP servers under `mcpServers` with `"type": "streamableHttp"` in `cline_mcp_settings.json`:

```bash
mini-mcpd --mcp-config --client cline --write
```

---

## 10. Permanent Cloudflare Named Tunnel (Optional)

If you want a permanent HTTPS URL that never changes across restarts (recommended for Gemini Web, Claude.ai, ChatGPT, and mobile access):

1. Install `cloudflared` and sign in once: `cloudflared tunnel login`
2. Create a named tunnel: `cloudflared tunnel create computer-use-mini`
3. Route a subdomain you own: `cloudflared tunnel route dns computer-use-mini mcp.yourdomain.com`
4. Run `cloudflared tunnel run --url http://127.0.0.1:8790 computer-use-mini` (or install it as a service)
5. Save `https://mcp.yourdomain.com` in **Control Center (`/ui`) → Remote Access & URL**, in `mini-mcpd --tui` (`[4] URL & Tunnel`), or via `mini-mcpd --init --url https://mcp.yourdomain.com`.

---

## 11. Verifying the Connection

From the Control Center (`/ui`), click **Test Link** on any agent to execute a real MCP `initialize` handshake and view live round-trip latency, or run:

```bash
mini-mcpd --status --json
mini-mcpd --doctor --json
```
