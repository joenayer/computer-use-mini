# Brand Identity & Design Language

`computer-use-mini` (`mini-mcpd`) intentionally rejects generic "dark navy + glowing cyan neon + floating glassmorphism" AI templates. Instead, its visual system is rooted in **tactile Swiss industrial design** — inspired by Dieter Rams / Braun, Teenage Engineering hardware manuals, and Stripe Press editorial print.

## 1. Logo & Icon System ("The Carbon Keycap")

- **Master SVG**: `docs/assets/icon.svg`
- **Horizontal Lockup**: `docs/assets/logo.svg`
- **Embedded MCP Tool Icon (`/icon.png`)**: `docs/assets/icon.png` (`256×256` RGBA, compiled directly into `mini-mcpd` with optional override at `~/.config/computer-use-mini/icon.png`)
- **Chrome Extension Icons**: `extension/icons/icon16.png`, `icon32.png`, `icon48.png`, `icon128.png`
- **Control Center Favicon (`/favicon.ico`)**: Inline SVG in `src/admin_ui/mod.rs`

**Geometry & Symbolism:**
- **Chassis**: Matte Carbon Ink (`#141413`) rounded-square hardware keycap (`rx="52"` on `256×256`) with subtle graphite edge (`#2C2C2A`).
- **Tactile Status LED**: One vivid **International Rust-Vermilion (`#E84A27`)** circular dot in the upper-right — paying homage to Rust and classic Braun/Teenage Engineering hardware indicators.
- **Inner Mark**: A crisp, flat Warm Bone (`#F5F3EE`) geometric terminal-window frame with a clean prompt chevron (`>`). Legible down to `16×16` px in the Chrome toolbar and unmistakable in both light and dark UIs.

## 2. Color Palette & Design Tokens

| Token | Hex | Role |
| :--- | :---: | :--- |
| `--brand-bone` | `#F5F3EE` | Primary archival warm paper canvas, editorial illustrations, high-contrast glyph ink on dark |
| `--brand-paper-alt` | `#EDEAE2` | Secondary warm card fill & diagram callout surfaces |
| `--brand-grid` | `#D6D3CD` | Architectural fine gridlines & hairline structural rules |
| `--brand-carbon` | `#141413` | Primary ink, keycap chassis, terminal panels, burned-in video captions |
| `--brand-graphite` | `#2C2C2A` | Elevated dark borders & subtle hardware bevels |
| `--brand-slate` | `#625F59` | Secondary captions, technical labels, muted competitor benchmark bars |
| `--brand-vermilion` | `#E84A27` | Single signature accent: Rust-Vermilion LED dot, patch cable, CTA buttons, winning benchmark bars |
| `--brand-emerald` | `#15803D` | Verified / Connected / Agent Resumed confirmation state |

## 3. Typography

- **Headlines & UI**: `DM Sans` / `-apple-system` / `Inter` (Bold `700`, tight tracking `-0.025em` to `-0.03em`).
- **Terminal, URLs, Metrics & Catalog Stamps**: `Courier Prime` / `JetBrains Mono` / `SF Mono` with `tabular-nums`.

## 4. Anti-Slop Creative Guardrails (Google Flow / Pomelli / Veo / Imagen)

When generating new illustrations, launch videos, thumbnails, or social posts:
1. **Always use the Warm Bone (`#F5F3EE`) + Carbon (`#141413`) + Rust-Vermilion (`#E84A27`) palette** with crisp architectural grid lines (`#D6D3CD`) and subtle risograph/print texture.
2. **Strictly ban**: glowing cyan/purple/blue neon, dark navy sci-fi backgrounds, floating translucent glassmorphism cards, 3D metallic lightning bolts, and generic robot/brain clichés.
3. **Visual metaphor**: Physical precision hardware connected by a **single vivid Rust-Vermilion cable** (representing 1 HTTPS MCP URL) or a **tactile mechanical pause/approve switch** (representing human-in-the-loop `ask_user` 2FA handoff).
4. **Always use exact lowercase `computer-use-mini` or `mini-mcpd`** — never invent alternate product names.
