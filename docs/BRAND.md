# Brand Identity & Design Language

`computer-use-mini` (`mini-mcpd`) uses a quiet, restrained **Operate-mode** visual system — matching the live Control Center (`/ui`) directly. Clean neutral surfaces, `1px` hairlines, system typography, and a single vermilion hardware-LED accent (`#e84a27` / `#c23b19`), with full WCAG 2.2 AA contrast in both light and dark modes.

## 1. Logo & Icon System ("The Carbon Keycap")

- **Master SVG**: `docs/assets/icon.svg`
- **Horizontal Lockup**: `docs/assets/logo.svg`
- **Adaptive GitHub Banners**: `docs/assets/hero.svg` (light) & `docs/assets/hero-dark.svg` (dark)
- **Adaptive Architecture Diagrams**: `docs/assets/architecture.svg` (light) & `docs/assets/architecture-dark.svg` (dark)
- **Embedded MCP Tool Icon (`/icon.png`)**: `docs/assets/icon.png` (`256×256` RGBA, compiled into `mini-mcpd` with optional override in the local config directory)
- **Chrome Extension Icons**: `extension/icons/icon16.png`, `icon32.png`, `icon48.png`, `icon128.png`
- **Control Center Favicon (`/favicon.ico`)**: Inline SVG served by `src/admin_ui/`

**Geometry & Symbolism:**
- **Chassis**: Matte Carbon (`#141413`) rounded-square keycap with subtle graphite edge (`#2c2c2a`).
- **Status LED**: Single **Rust-Vermilion (`#e84a27`)** indicator dot in the upper right.
- **Inner Mark**: Flat off-white (`#fafafa`) terminal-window frame and prompt chevron (`>`), legible down to `16×16` px in the Chrome toolbar.

## 2. Control Center Design Tokens (`src/admin_ui/portal.css`)

| Token | Light Mode | Dark Mode | Role |
| :--- | :---: | :---: | :--- |
| `--paper` | `#ffffff` | `#1e1f20` | Primary page & modal surface |
| `--soft` | `#f7f8f8` | `#28292a` | Secondary card, toolbar & metric surface |
| `--ink` | `#202224` | `#fafafa` | Primary text & active labels |
| `--muted` | `#63676c` | `#b7babc` | Secondary captions, metadata & inactive nav |
| `--line` | `#e1e3e5` | `#3d4042` | `1px` structural hairlines & dividers |
| `--edge` | `#878c92` | `#767a7f` | Interactive control borders (WCAG 1.4.11 `>= 3:1`) |
| `--accent` | `#c23b19` | `#ff8966` | Primary link/action text & focus accent |
| `--led` | `#e84a27` | `#e84a27` | Hardware status LED & vermilion connector line |
| `--green` | `#10704c` | `#75d9ac` | Live / Connected / Verified state |
| `--amber` | `#99570a` | `#f8bf74` | Warning / Paused state |
| `--bad` | `#b22d21` | `#ff9482` | Error / Blocked / Revoked state |

## 3. Typography

- **UI & Headlines**: `-apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif` (clean optical hierarchy, `700` display weight, tight tracking `-0.025em`).
- **Paths, URLs, Metrics & Schemas**: `ui-monospace, SFMono-Regular, Menlo, monospace` with `font-variant-numeric: tabular-nums`.

## 4. Visual Guardrails

1. **Stay true to the Control Center**: Use the exact `--paper` / `--soft` / `--ink` / `--line` / `--led` tokens above, pairing light and dark assets via `<picture>` in GitHub Markdown.
2. **Avoid**: neon cyan/purple gradients, dark-navy sci-fi backdrops, glassmorphism blur cards, heavy drop shadows, and generic robot/brain clichés.
3. **Naming**: Always use exact lowercase `computer-use-mini` or `mini-mcpd`.
