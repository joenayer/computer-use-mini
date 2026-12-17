# Wayland Desktop Automation Guide (Sway, Hyprland, GNOME Wayland)

`computer-use-mini` exposes desktop inspection (`desktop_observe`), background input (`desktop_act`), and clipboard access (`desktop_clipboard`) via the local desktop accessibility driver (`mcp-cua.service` / AT-SPI2 + portal/compositor backends). On Linux Wayland sessions, `systemd --user` services need the active Wayland and D-Bus environment variables exported so they can reach your session cleanly.

---

## 1. Required System Packages & Portals

Install the base accessibility and clipboard packages, plus your compositor's `xdg-desktop-portal` backend:

| Compositor | Portal Backend | Accessibility & Clipboard | Screenshot / Input Helpers |
|---|---|---|---|
| **Sway** | `xdg-desktop-portal`, `xdg-desktop-portal-wlr` | `at-spi2-core`, `wl-clipboard` | `grim`, `slurp`, `ydotool` or `wtype` |
| **Hyprland** | `xdg-desktop-portal`, `xdg-desktop-portal-hyprland` | `at-spi2-core`, `wl-clipboard` | `grim`, `slurp`, `ydotool` or `wtype` |
| **GNOME Wayland** | `xdg-desktop-portal`, `xdg-desktop-portal-gnome` | `at-spi2-core`, `wl-clipboard` | Built-in GNOME Shell portal (enable *Toolkit Accessibility* in Settings → Accessibility) |

On Debian/Ubuntu:
```bash
sudo apt install -y at-spi2-core wl-clipboard xdg-desktop-portal
```

On Arch Linux:
```bash
sudo pacman -S --needed at-spi2-core wl-clipboard xdg-desktop-portal
```

---

## 2. Export Session Environment to `systemd --user`

`systemd/mini-mcpd.service` ships with `XDG_RUNTIME_DIR=%t` and `DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus`. On Wayland, make sure your compositor exports `WAYLAND_DISPLAY` and `XDG_CURRENT_DESKTOP` into the systemd user environment at login:

### Sway (`~/.config/sway/config`)
```text
exec dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP=sway
```

### Hyprland (`~/.config/hypr/hyprland.conf`)
```text
exec-once = dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP=Hyprland
```

### GNOME Wayland
GNOME exports `WAYLAND_DISPLAY` and `XDG_CURRENT_DESKTOP=GNOME` automatically. Enable accessibility for AT-SPI2 trees:
```bash
gsettings set org.gnome.desktop.interface toolkit-accessibility true
```

### Optional `mini-mcpd.service` Drop-In Override
If you run a custom Wayland socket (for example `wayland-1`) or want an explicit override without editing the shipped unit file:
```bash
systemctl --user edit mini-mcpd.service
```
Add:
```ini
[Service]
Environment=WAYLAND_DISPLAY=wayland-0
Environment=XDG_SESSION_TYPE=wayland
Environment=XDG_CURRENT_DESKTOP=sway
```
Then reload and restart:
```bash
systemctl --user daemon-reload
systemctl --user restart mini-mcpd.service
```

---

## 3. Reproducible Verification Checklist

Run these checks from an active Wayland session after restarting `mini-mcpd.service`:

1. **Daemon & Doctor Health**
   ```bash
   mini-mcpd --doctor --json
   ```
   Confirm `"ok": true` and that `mini-mcpd` is reachable on `http://127.0.0.1:8790`.

2. **Desktop Driver Health & Window Listing**
   Call `desktop_observe` with `{"mode": "health"}` and then `{"mode": "windows"}`:
   - Confirm the response lists active windows with `window_id` and `pid`.
   - If multiple windows share an app name, pass `pid` or `window_id` explicitly.

3. **Hybrid Observe (Screenshot + Accessibility Tree)**
   Call `desktop_observe` with `{"mode": "hybrid"}`:
   - Confirm both semantic UI nodes and an image block return cleanly.
   - **GNOME Wayland caveat**: The first portal screenshot request may prompt for screen-sharing permission once per session.

4. **Clipboard Roundtrip**
   - Write: `desktop_clipboard({"action": "write", "text": "wayland-check-ok"})`
   - Read: `desktop_clipboard({"action": "read"})` → confirm `"wayland-check-ok"` is returned (`wl-copy`/`wl-paste`).

5. **Safe Pointer / Input Check**
   - Call `desktop_act({"action": "move_cursor", "x": 120, "y": 120})` or a short `wait_ms` step and verify `ok: true`.

---

## 4. Known Compositor Caveats & XWayland Fallbacks

- **Sway / Hyprland**: Native Wayland windows expose full AT-SPI2 trees when GTK/Qt/Electron apps launch with `ACCESSIBILITY_ENABLED=1` (Electron/Chromium apps also honor `--force-renderer-accessibility`).
- **XWayland apps**: Apps running under XWayland still use `DISPLAY` (set to `:0` by default in `systemd/mini-mcpd.service`). If your XWayland display is `:1`, override `Environment=DISPLAY=:1` in the systemd drop-in above.
- **Browser automation**: Chrome MV3 extension tools (`browser_tabs`, `browser_snapshot`, `browser_act`, `browser_eval`, `browser_inspect`) talk directly to Chrome over loopback WebSocket and do **not** depend on X11 or Wayland display protocols—they work identically on Sway, Hyprland, GNOME Wayland, and headless Linux.
