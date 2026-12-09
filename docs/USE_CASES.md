# 6 Killer Use Cases (What Competitors Can't Do)

`computer-use-mini` isn't just a smaller MCP server — it unlocks workflows that single-purpose `stdio` servers, blank Playwright containers, and focus-stealing GUI loops cannot run cleanly.

---

## 1. Give Gemini, ChatGPT, or Claude.ai Full Computer Use via One Link

**The problem:** Cloud AI assistants have zero native access to your local machine, terminal, files, or desktop apps — and their custom MCP connectors only accept a single HTTPS URL without multi-step OAuth or local `stdio` spawning.

**How `computer-use-mini` solves it:** Start `mini-mcpd --gui`, click **Start Quick Tunnel** (or attach your permanent Cloudflare Tunnel), copy one high-entropy capability URL, and paste it into Gemini, ChatGPT, or Claude.ai. Your cloud agent immediately has 21 full-stack tools on your Linux or Windows workstation.

> **Try this prompt:** *"Check which Docker containers are running on my workstation, inspect the last 50 lines of the failing service log, fix the config typo with rollback enabled, and verify the health endpoint returns 200."*

---

## 2. Automate Signed-In SaaS & Internal Dashboards Without 2FA Walls

**The problem:** Playwright MCP and Chrome DevTools MCP launch fresh, logged-out headless browsers. The moment your agent tries to check Gmail, Jira, Stripe, AWS, GitHub, or an internal admin portal, it slams into a login + 2FA + CAPTCHA wall.

**How `computer-use-mini` solves it:** Load the zero-dependency MV3 extension (`extension/`) into your daily Chrome. Your agent runs inside your **real signed-in browser** in an isolated, color-coded Tab Group (`⚡ Agent`) with an animated cursor — and you can still request a clean sandbox anytime via `profile="agent"`.

> **Try this prompt:** *"Open my already-signed-in GitHub notifications and Jira sprint board in your tab group, cross-reference the 3 open bugs against my local repo with `fs_search`, and run the failing unit test in a persistent PTY."*

---

## 3. Run a Multi-Agent Fleet With Per-Agent Permissions & Zero Restarts

**The problem:** Giving every AI client blanket root shell and browser access is reckless — yet running separate MCP servers per agent multiplies RAM and config sprawl.

**How `computer-use-mini` solves it:** In the localhost Control Center (`/ui`), mint separate single-link URLs with distinct colors and live `Off` / `RO` / `Scoped` / `Full` tool matrices:
- **Gemini Research** (Blue) → `browser_*` Read-Only + `fs_read` Scoped, `shell_exec` Off.
- **Claude Code** (Amber) → `shell_exec`, `pty_*`, `fs_*` Full, `desktop_*` Off.
- **Ops Agent** (Emerald) → Full stack with `audit.jsonl` logging and Protected Path Guard.

---

## 4. Control Your Home Linux or Windows PC From Your Phone

**The problem:** You're away from your desk and need to restart a build, inspect a local spreadsheet, or check a browser tab on your home workstation.

**How `computer-use-mini` solves it:** Pair `mini-mcpd` with a permanent Cloudflare Tunnel on your headless Linux or Windows 11 machine (`MainWindowHandle=0`, ~11–13 MB RAM). Open Gemini or Claude on your phone, trigger your connected MCP link, and run builds, read PDFs/XLSX files, or inspect tabs from anywhere.

---

## 5. Non-Focus-Stealing Background Desktop & Document Workflows

**The problem:** Traditional computer-use agents take over your real mouse and keyboard so you have to sit hands-off while they click around.

**How `computer-use-mini` solves it:** On Linux (X11/AT-SPI2) and headless Windows (UIA), `desktop_observe` and `desktop_act` operate in the background without stealing window focus, while `fs_read` natively extracts text from PDF, DOCX, and XLSX files and `batch` chains multi-step browser + filesystem + shell actions in one round-trip.

---

## 6. Reclaim 1.5 GB RAM & 65,000+ Context Tokens on Local-LLM Rigs

**The problem:** Running local models (`ollama`, `llama.cpp`, `vLLM`) alongside 4–5 Node/Python MCP servers + a Playwright Docker container wastes 500 MB–2 GB of RAM and burns 70,000+ tokens on bloated tool schemas before your first prompt.

**How `computer-use-mini` solves it:** One 7.7 MB static Rust binary idles at **~11–13 MB RAM** and exposes **21 strict-schema tools in ~4.0k–4.7k tokens** — leaving your VRAM, RAM, and context window for the model.
