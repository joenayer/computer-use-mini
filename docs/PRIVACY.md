# Privacy Policy — computer-use-mini Bridge

**Effective Date:** December 12, 2026

**computer-use-mini Bridge** is an open-source Chrome Manifest V3 extension that connects your Chrome browser strictly to your own locally running `computer-use-mini` (`mini-mcpd`) daemon over loopback (`ws://127.0.0.1:8790/ws/ext`, `localhost`, or `[::1]`).

## Data Collection & Transmission

- **Zero Remote Telemetry or Analytics:** The extension does not collect, log, sell, or transmit any personal data, browsing history, cookies, or page contents to any remote server or third party.
- **Loopback-Only Transport:** All WebSocket connections are restricted to loopback addresses (`127.0.0.1`, `localhost`, `[::1]`). No external network endpoints or remote scripts are loaded or contacted.
- **User-Initiated Local Automation Only:** Page snapshots, DOM actions, cookies, or screenshots are read only when explicitly requested by the user's local MCP client through the local `mini-mcpd` daemon.

## Local Browser Storage

The extension stores only two minimal operational items locally in Chrome:
1. `wsUrl` in `chrome.storage.local` — the user-configured local loopback WebSocket URL (default `ws://127.0.0.1:8790/ws/ext`).
2. `agentWindows` in `chrome.storage.session` — ephemeral window IDs for active agent sessions, cleared automatically when the browser session ends.

## Open Source & Contact

Full source code is auditable at [github.com/joenayer/computer-use-mini](https://github.com/joenayer/computer-use-mini). For privacy or security questions, open an issue or see [SECURITY.md](../SECURITY.md).
