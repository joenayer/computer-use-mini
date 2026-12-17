# Framework & NixOS Integration Guide (Codex CLI, OpenCode, LangGraph, PydanticAI, Nix)

`computer-use-mini` exposes a single standard **Streamable HTTP MCP (`2025-06-18`)** endpoint. Any MCP-compatible CLI, Python agent framework, or NixOS host can connect in one step without stdio wrappers or OAuth setup.

---

## 1. OpenAI Codex CLI

Generate a ready-to-paste TOML block directly from `mini-mcpd`:

```bash
mini-mcpd --mcp-config --client codex
```

Paste the output into `~/.codex/config.toml` (the `codex-cli` alias also works: `mini-mcpd --mcp-config --client codex-cli`). To target a specific Control Center agent profile or local port:

```bash
mini-mcpd --mcp-config --client codex --local --agent workstation
```

---

## 2. OpenCode

Generate the ready-to-paste `opencode.json` block directly from `mini-mcpd`:

```bash
mini-mcpd --mcp-config --client opencode
```

Or add `computer-use-mini` manually as a remote Streamable HTTP MCP server in `opencode.json`:

```json
{
  "mcp": {
    "computer-use-mini": {
      "type": "remote",
      "url": "http://127.0.0.1:8790/mcp-YOUR-SECRET-PATH",
      "enabled": true
    }
  }
}
```

Replace the URL with the output of `mini-mcpd --print-url` (or your HTTPS tunnel URL from `/ui`).

---

## 3. Python Agent Frameworks (LangGraph, CrewAI, PydanticAI)

Because `mini-mcpd` speaks standard Streamable HTTP MCP, Python frameworks connect directly to your capability URL with zero subprocess management:

### PydanticAI
```python
from pydantic_ai import Agent
from pydantic_ai.mcp import MCPServerStreamableHTTP

server = MCPServerStreamableHTTP("http://127.0.0.1:8790/mcp-YOUR-SECRET-PATH")
agent = Agent("openai:gpt-5", toolsets=[server])
```

### LangChain / LangGraph (`langchain-mcp-adapters`)
```python
from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient({
    "computer-use-mini": {
        "transport": "streamable_http",
        "url": "http://127.0.0.1:8790/mcp-YOUR-SECRET-PATH",
    }
})
tools = await client.get_tools()
```

---

## 4. Nix & NixOS (`flake.nix`)

Run `mini-mcpd` directly from GitHub with Nix flakes:

```bash
nix run github:joenayer/computer-use-mini -- --doctor --json
```

Install into your user profile:

```bash
nix profile install github:joenayer/computer-use-mini
```

Or enable the built-in NixOS user service module in your `flake.nix`:

```nix
{
  inputs.computer-use-mini.url = "github:joenayer/computer-use-mini";

  outputs = { nixpkgs, computer-use-mini, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        computer-use-mini.nixosModules.default
        {
          services.computer-use-mini = {
            enable = true;
            host = "127.0.0.1";
            port = 8790;
          };
        }
      ];
    };
  };
}
```
