# Connect Gemini (or ChatGPT / Claude) to Your Computer in 2 Minutes

You don't need to know how to code or edit config files. Follow these 4 quick steps.

## Step 1: Install `computer-use-mini`

- **On Windows**: Open **PowerShell** (press the Windows key, type `PowerShell`, press Enter), paste this line, and press Enter:
  ```powershell
  irm https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.ps1 | iex
  ```
- **On Mac or Linux**: Open **Terminal**, paste this line, and press Enter:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/joenayer/computer-use-mini/main/scripts/install.sh | sh
  ```

## Step 2: Run the 30-Second Setup

Paste this single command to create a safe, browser-focused profile for Gemini:

```bash
mini-mcpd --init --preset gemini-safe --client gemini
```

## Step 3: Open the Control Center & Get Your Secure Link

Run:

```bash
mini-mcpd --gui
```

A clean Control Center window opens on your screen:
1. Click **Start Quick Tunnel** (this creates a private, encrypted `https://` address for your computer — no account or port forwarding needed).
2. Click **Copy URL** next to your agent.

## Step 4: Paste That 1 Link Into Your AI App

- **Gemini Web / Mobile**: Open **Settings → Custom MCP / Extensions → Add URL**, paste your copied link, and save.
- **Claude.ai / ChatGPT**: Open **Settings → Connectors / Custom MCP → Add Remote Server**, paste the link, and save.

That's it! Try asking your AI:
> *"Check my computer's available disk space and list the newest 5 files in my Downloads folder."*

**Next**: [Let AI use your signed-in Chrome tabs (and handle 2FA safely) →](02-signed-in-chrome-and-2fa.md)
