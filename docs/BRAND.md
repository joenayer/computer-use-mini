# Brand Identity & Design Language

`computer-use-mini` (`mini-mcpd`) follows a high-craft, precision-engineering visual language inspired by modern developer tools (Linear, Vercel, Apple macOS). Every surface — the MCP tool icon (`/icon.png`), Chrome extension toolbar & Web Store icons, `/ui` Control Center favicon, GitHub README, social banners, and launch videos — uses the exact same palette, geometry, and typography.

## 1. Logo & Icon System

### Primary Mark ("The Window Bolt")
- **Master SVG**: `docs/assets/icon.svg`
- **Horizontal Lockup**: `docs/assets/logo.svg`
- **Embedded MCP Tool Icon (`/icon.png`)**: `docs/assets/icon.png` (`256×256` RGBA, compiled directly into `mini-mcpd` with optional override at `~/.config/computer-use-mini/icon.png`)
- **Chrome Extension Icons**: `extension/icons/icon16.png`, `icon32.png`, `icon48.png`, `icon128.png`
- **Control Center Favicon (`/favicon.ico`)**: Inline SVG in `src/admin_ui/mod.rs`

**Geometry & Symbolism:**
- **Outer Container**: Deep Obsidian squircle (`rx="56"` on a `256×256` grid) framed by an Electric Cobalt → Cyan Pulse metallic rim (`#3B82F6` → `#2563EB` → `#22D3EE`).
- **Inner Glyph**: A crisp white browser/computer window frame (`#F8FAFC`) with a Cyan Pulse address pill (`#22D3EE`) and a sharp white lightning cursor bolt breaking through the bottom edge — symbolizing **instant, zero-step computer + signed-in browser control**.
- **Legibility Floor**: Tested down to `16×16` px (Chrome toolbar) and `32×32` px (browser tab favicon). Maintain at least `10%` clear space around the squircle on dark or light backgrounds.

## 2. Color Palette & Design Tokens

| Token | Hex | Role |
| :--- | :---: | :--- |
| `--brand-obsidian-950` | `#090E1A` | Deepest canvas, video backdrops, dark-mode hero backgrounds |
| `--brand-obsidian-900` | `#0B1120` | Primary dark surface & icon backdrop |
| `--brand-slate-850` | `#172033` | Elevated cards, glassmorphism panels, squircle top gradient |
| `--brand-cobalt-600` | `#2563EB` | Primary brand accent, CTA buttons, `/ui` active states |
| `--brand-cobalt-500` | `#3B82F6` | Hover state, rim highlight start |
| `--brand-cyan-400` | `#22D3EE` | Speed / live-connection accent, address pill, chart highlights |
| `--brand-ice-50` | `#F8FAFC` | High-contrast primary glyph & headline text on dark |
| `--brand-slate-400` | `#94A3B8` | Secondary captions & technical metadata |
| `--brand-emerald-500` | `#10B981` | Verified/Connected status badges, `PASS` indicators |
| `--brand-amber-400` | `#FBBF24` | Action Required / 2FA human handoff banners |

## 3. Typography

- **UI & Headlines**: `-apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", system-ui, sans-serif` (bold `700`, tight tracking `-0.025em` to `-0.03em`).
- **Code, URLs & Metrics**: `"JetBrains Mono", "SF Mono", "Cascadia Code", ui-monospace, monospace` with `font-variant-numeric: tabular-nums`.

## 4. Brand Voice & Messaging Pillars

- **Tone**: Direct, grounded, receipt-backed, zero hype. Show real numbers (`5.21 ms`, `~11–13 MB RAM`, `59%–72% fewer tokens`) and real workflows instead of buzzwords.
- **One-Line Tagline**: *"Give any AI agent full Computer Use + Signed-In Chrome via one HTTPS URL."*
- **4 Core Pillars**:
  1. **1-URL Zero-Step Remote MCP** (works in Gemini, ChatGPT, Claude.ai, Cursor, VS Code — no OAuth wizard, no `stdio` bridge).
  2. **Your Real Signed-In Chrome + Human 2FA Handoff** (isolated color-coded Tab Groups + `ask_user` `/ui` approval banner).
  3. **6.2x Faster & 59%–94% Fewer Tokens** (single 7.8 MB safe Rust binary, `1.58 ms` / `~65 tok` diff snapshots).
  4. **Local-First Safety & Per-Agent RBAC** (`unsafe_code = "forbid"`, loopback `/ui`, Protected Path Guard, 64 MB rollback store).

## 5. Creative Prompt Guardrails (Google Flow / Pomelli / Veo / Imagen)

When generating new banners, thumbnails, or video clips:
1. Always pass `docs/assets/icon.png` (or the master squircle key art) as the visual reference.
2. Anchor every scene on Deep Obsidian (`#0B1120`) with Electric Cobalt (`#2563EB`) and Cyan Pulse (`#22D3EE`) edge lighting.
3. Never invent alternate product names — always use exact lowercase `computer-use-mini` or `mini-mcpd`.
4. Keep text overlays short (`≤ 5 words` per card) and back every performance claim with numbers from `benchmarks/RESULTS.md`.
