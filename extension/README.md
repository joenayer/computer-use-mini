# computer-use-mini Bridge Extension (MV3)

Zero-dependency MV3 browser bridge connecting Chrome, Chromium, Brave, Helium, or Edge directly to `mini-mcpd` at `ws://127.0.0.1:8790/ws/ext` with per-agent isolated windows and Set-of-Mark hybrid snapshots.

## Load Unpacked (10 seconds)

1. Open `chrome://extensions` (or `brave://extensions`, `edge://extensions`, `helium://extensions`).
2. Toggle **Developer mode** ON (top right).
3. Click **Load unpacked** and select this `extension/` directory.
4. Click the toolbar icon to verify **Connected** status (or edit the WebSocket URL).

## Launch via CLI / Background

```bash
chromium --load-extension=/path/to/computer-use-mini/extension \
  --disable-extensions-except=/path/to/computer-use-mini/extension
```

For headless / background runs (Chromium 112+):

```bash
chromium --headless=new --load-extension=./extension about:blank
```
