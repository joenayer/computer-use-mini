# Chrome Web Store Submission Kit

Use this guide to publish **computer-use-mini Bridge** (`extension/`) to the Chrome Web Store so users can install the signed-in Chrome bridge in 1 click without enabling Developer Mode.

## 1. Build the Uploadable Store ZIP

```bash
make ext-zip
```

This creates `dist/computer-use-mini-chrome-extension.zip` containing:
- `manifest.json` (Manifest V3, includes `icons/icon{16,32,48,128}.png` and `action.default_icon`)
- `background.js` (zero-dependency loopback WebSocket bridge to `ws://127.0.0.1:8790/ws/ext`)
- `popup.html` & `popup.js`
- `icons/icon16.png`, `icon32.png`, `icon48.png`, `icon128.png`

## 2. Store Listing Copy (Ready to Paste)

- **Extension Name**: `computer-use-mini Bridge`
- **Category**: `Developer Tools` (or `Productivity`)
- **Language**: `English`
- **Short Description (≤ 132 chars)**:
  > Connect Gemini, ChatGPT, Claude, or Cursor to your signed-in Chrome tabs via local computer-use-mini (mini-mcpd) MCP server.
- **Detailed Description**:
  > **computer-use-mini Bridge** pairs with the open-source `computer-use-mini` (`mini-mcpd`) local MCP server so your AI assistants (Gemini, ChatGPT, Claude, Cursor, Windsurf, VS Code) can automate your real signed-in Chrome tabs without login walls, headless browser detection, or focus stealing.
  >
  > **Key Features:**
  > - **Isolated Color-Coded Tab Groups**: Each AI agent works inside its own dedicated Chrome Tab Group (`<Agent>`) with a live animated cursor and optional colored border so you always see what the agent is doing.
  > - **6.2x Faster Snapshots & 97% Smaller Diffs**: Semantic ARIA + DOM snapshots with `since="latest"` incremental diffs keep AI responses fast and cut token usage by 59%–72%.
  > - **Human-in-the-Loop 2FA & CAPTCHA Handoff**: When an agent hits a 2FA code, CAPTCHA, or approval screen, it pauses cleanly and surfaces an in-tab Control Pill (`Take control` / `Done`) plus a toolbar popup controller synchronized with `/ui`.
  > - **100% Local-First & Private**: Communicates strictly over localhost (`ws://127.0.0.1:8790/ws/ext`) with your local `mini-mcpd` daemon. Zero cloud telemetry, zero third-party analytics, zero external scripts.
  >
  > **Requires**: The free, open-source `computer-use-mini` (`mini-mcpd`) desktop binary (Linux, macOS, Windows): https://github.com/joenayer/computer-use-mini

## 3. Store Graphic Assets Checklist

| Asset | Required Size | Source |
| :--- | :---: | :--- |
| **Store Icon** | `128 × 128` PNG | `extension/icons/icon128.png` |
| **Small Promo Tile** | `440 × 280` PNG/JPG | Swiss-industrial Warm Bone & Matte Carbon card (see `docs/BRAND.md`) |
| **Marquee Promo Tile** | `1400 × 560` PNG/JPG | Wide export of promo banner |
| **Screenshots (1–5)** | `1280 × 800` PNG/JPG | 1) Promo hero banner, 2) `/ui` Control Center overview, 3) Chrome Tab Group + animated cursor in action, 4) Per-Agent 21-Tool RBAC matrix, 5) 2FA Action Required handoff banner |

## 4. Permission Justifications (Copy-Paste into Chrome Web Store Privacy Tab)

- **Single Purpose Description**:
  > Bridges user-authorized browser automation commands from the user's local `computer-use-mini` (`mini-mcpd`) MCP daemon to Chrome tabs over localhost WebSocket (`ws://127.0.0.1:8790/ws/ext`).
- **`tabs`**: Required to list, open, focus, navigate, and close tabs that the user explicitly instructs their local AI agent to automate.
- **`tabGroups`**: Required to organize agent-controlled tabs into visually distinct, color-coded Tab Groups (`<Agent>`) so the user can tell agent tabs apart from personal tabs.
- **`windows`**: Required to keep agent automation inside dedicated unfocused windows so the user's active window focus is never stolen.
- **`scripting`**: Required to extract semantic ARIA/DOM snapshots, render the optional on-page agent cursor/border indicator, and perform DOM interactions requested by the user's local agent.
- **`alarms`**: Required in Manifest V3 to keep the localhost WebSocket bridge heartbeat alive cleanly without polling loops (`periodInMinutes: 0.5`).
- **`storage`**: Required to store only the user's local loopback WebSocket URL (`wsUrl` in `chrome.storage.local`) and ephemeral active agent window IDs (`agentWindows` in `chrome.storage.session`).
- **`cookies`**: Required only when the user explicitly requests `browser_inspect(mode="cookies")` or authenticated `fetch_url` inside their local session.
- **`debugger`**: Required for trusted CDP input events (clicks, keystrokes, file uploads, PDF print, console/network capture) when DOM scripting alone is insufficient.
- **`<all_urls>` host permission**: Required because users instruct their local AI agent to automate arbitrary websites they visit (GitHub, Jira, Gmail, Stripe, internal dev localhost apps, etc.).
- **Remote Code**: **No** — the extension contains zero remote code and zero external CDNs.
- **Privacy Policy URL**: `https://github.com/joenayer/computer-use-mini/blob/main/docs/PRIVACY.md` (maintained in [`docs/PRIVACY.md`](PRIVACY.md)).
- **Data Usage Certification**: Check all boxes confirming zero data is collected, sold, or transmitted to third parties (all traffic is enforced on loopback `127.0.0.1` / `localhost` / `[::1]` between Chrome and the user's local `mini-mcpd` process).

## 5. Rollout & One-Click Control Center Integration

1. **Upload as Unlisted First**: Publish the initial listing as **Unlisted** to verify Chrome Web Store review approval (especially for `debugger` + `<all_urls>`) and test 1-click install on a clean Chrome profile.
2. **Switch to Public**: Once verified, promote the listing to **Public** so any user can install directly without Developer Mode.
3. **Wire One-Click Install in `/ui`**: Replace the unpacked folder onboarding step in `src/admin_ui/ui.html` (`rExtOnb`) with a direct `Install from Chrome Web Store` button pointing to the published store URL while keeping the local unpacked fallback for offline/dev builds.
