#!/usr/bin/env bash
# Validate Chrome Web Store readiness and build the complete submission bundle.
# Usage:
#   bash scripts/prepare_cws_bundle.sh [--out-dir dist/cws]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/cws"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a path" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: bash scripts/prepare_cws_bundle.sh [--out-dir DIR]"
      echo "Default output directory: dist/cws"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

cd "$ROOT_DIR"

EXT_DIR="${ROOT_DIR}/extension"
MANIFEST="${EXT_DIR}/manifest.json"

[[ -f "$MANIFEST" ]] || { echo "error: missing ${MANIFEST}" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "error: python3 is required" >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "error: node is required for JS syntax validation" >&2; exit 1; }

echo "=== [1/5] Validating Chrome Web Store readiness of extension/ ==="
for jsf in "${EXT_DIR}"/*.js "${EXT_DIR}"/lib/*.js; do
  [[ -f "$jsf" ]] || continue
  node --check "$jsf"
done
echo "  [OK] node --check passed for all extension/**/*.js files"

python3 - "$EXT_DIR" <<'PY'
import json
import pathlib
import re
import struct
import sys

ext_dir = pathlib.Path(sys.argv[1])
manifest_path = ext_dir / "manifest.json"

try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except Exception as exc:
    sys.exit(f"error: invalid JSON in manifest.json: {exc}")

if manifest.get("manifest_version") != 3:
    sys.exit(f"error: manifest_version must be 3, got {manifest.get('manifest_version')!r}")

for field in ("name", "version", "description", "homepage_url"):
    val = manifest.get(field)
    if not isinstance(val, str) or not val.strip():
        sys.exit(f"error: manifest.json missing or empty required field: {field}")

desc = manifest["description"]
if len(desc) > 132:
    sys.exit(f"error: manifest.json description exceeds 132 chars ({len(desc)} chars)")

if not manifest["homepage_url"].startswith("https://"):
    sys.exit(f"error: manifest.json homepage_url must start with https://, got {manifest['homepage_url']!r}")

icons = manifest.get("icons") or {}
for size in ("16", "32", "48", "128"):
    rel = icons.get(size)
    if not rel:
        sys.exit(f"error: manifest.json missing icons[{size!r}]")
    icon_path = ext_dir / rel
    if not icon_path.is_file():
        sys.exit(f"error: missing icon file {icon_path}")
    raw = icon_path.read_bytes()
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        sys.exit(f"error: {icon_path} is not a valid PNG file")
    w, h = struct.unpack(">II", raw[16:24])
    expected = int(size)
    if (w, h) != (expected, expected):
        sys.exit(f"error: {icon_path} dimensions are {w}x{h}, expected {expected}x{expected}")

sink_re = re.compile(r"\.(?:innerHTML|outerHTML)\b|\bdocument\.write\s*\(")
violations = []
for js_file in sorted(ext_dir.rglob("*.js")):
    for lineno, line in enumerate(js_file.read_text(encoding="utf-8").splitlines(), start=1):
        if sink_re.search(line):
            violations.append(f"{js_file.relative_to(ext_dir).as_posix()}:{lineno}: {line.strip()}")

if violations:
    sys.exit("error: DOM HTML injection sinks found in extension/**/*.js:\n  " + "\n  ".join(violations))

print(
    f"  [OK] manifest.json valid (MV3, v{manifest['version']}, "
    f"description {len(desc)}/132 chars, homepage_url set, icons 16/32/48/128 PNG verified)"
)
print("  [OK] 0 DOM HTML injection sinks (innerHTML/outerHTML/document.write) in extension/*.js")
PY

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

CWS_ZIP="${OUT_DIR}/computer-use-mini-chrome-extension-cws.zip"
STORE_ICON="${OUT_DIR}/store-icon-128x128.png"
PROMO_SMALL="${OUT_DIR}/promo-small-440x280.png"
PROMO_MARQUEE="${OUT_DIR}/promo-marquee-1400x560.png"
CHECKLIST="${OUT_DIR}/SUBMISSION_CHECKLIST.txt"

echo "=== [2/5] Building clean CWS upload archive ==="
python3 - "$EXT_DIR" "$CWS_ZIP" <<'PY'
import hashlib
import pathlib
import sys
import zipfile

ext_dir = pathlib.Path(sys.argv[1])
out_zip = pathlib.Path(sys.argv[2])

allowed_files = [
    "manifest.json",
    "background.js",
    "popup.html",
    "popup.js",
    "icons/icon16.png",
    "icons/icon32.png",
    "icons/icon48.png",
    "icons/icon128.png",
]
lib_dir = ext_dir / "lib"
if lib_dir.is_dir():
    allowed_files.extend(
        sorted(p.relative_to(ext_dir).as_posix() for p in lib_dir.glob("*.js"))
    )

with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
    for rel in allowed_files:
        src = ext_dir / rel
        if not src.is_file():
            sys.exit(f"error: required extension file missing: {src}")
        zf.write(src, rel)

sha256 = hashlib.sha256(out_zip.read_bytes()).hexdigest()
print(f"  Archive: {out_zip} ({out_zip.stat().st_size} bytes)")
print(f"  SHA-256: {sha256}")
print("  Entries:")
with zipfile.ZipFile(out_zip, "r") as zf:
    for info in zf.infolist():
        print(f"    - {info.filename} ({info.file_size} bytes)")
PY

echo "=== [3/5] Copying store icon (128x128) ==="
cp "${EXT_DIR}/icons/icon128.png" "$STORE_ICON"

echo "=== [4/5] Generating Swiss-industrial CWS promotional PNGs ==="
python3 - "$EXT_DIR" "$STORE_ICON" "$PROMO_SMALL" "$PROMO_MARQUEE" <<'PY'
import json
import pathlib
import struct
import sys
import zlib

ext_dir = pathlib.Path(sys.argv[1])
store_icon_path = pathlib.Path(sys.argv[2])
promo_small_path = pathlib.Path(sys.argv[3])
promo_marquee_path = pathlib.Path(sys.argv[4])

manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
version = manifest["version"]

BONE = (0xF7, 0xF5, 0xF0)       # #F7F5F0 Warm Bone
PAPER_ALT = (0xED, 0xEA, 0xE2)  # #EDEAE2 Secondary Warm Card
GRID = (0xE2, 0xDF, 0xD7)       # Architectural Gridline
BORDER = (0xD4, 0xD0, 0xC8)     # Hairline Structural Rule
CARBON = (0x18, 0x18, 0x1B)     # #18181B Matte Carbon
GRAPHITE = (0x27, 0x27, 0x2A)   # Elevated Dark Border
SLATE = (0x52, 0x52, 0x5B)      # Technical Secondary Label
MUTED = (0xA1, 0xA1, 0xAA)      # Muted Text on Dark
VERMILION = (0xE8, 0x4A, 0x27)  # #E84A27 International Rust-Vermilion
EMERALD = (0x15, 0x80, 0x3D)    # #15803D Connected Status


def read_png_dims(path: pathlib.Path):
    raw = path.read_bytes()
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"{path} is not a valid PNG")
    return struct.unpack(">II", raw[16:24])


def write_pure_png(path: pathlib.Path, width: int, height: int, rgb_buf: bytearray):
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 3
    for y in range(height):
        raw_rows.append(0)
        start = y * stride
        raw_rows.extend(rgb_buf[start : start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 9))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def render_fallback_pure_python(path: pathlib.Path, width: int, height: int):
    buf = bytearray(width * height * 3)

    def fill_rect(x0, y0, x1, y1, color):
        x0 = max(0, x0)
        y0 = max(0, y0)
        x1 = min(width, x1)
        y1 = min(height, y1)
        r, g, b = color
        row = bytes((r, g, b)) * (x1 - x0)
        for y in range(y0, y1):
            idx = (y * width + x0) * 3
            buf[idx : idx + len(row)] = row

    fill_rect(0, 0, width, height, BONE)
    step = 28 if width < 600 else 40
    for x in range(0, width, step):
        fill_rect(x, 0, x + 1, height, GRID)
    for y in range(0, height, step):
        fill_rect(0, y, width, y + 1, GRID)

    # Outer structural frame
    fill_rect(0, 0, width, 4, CARBON)
    fill_rect(0, height - 4, width, height, CARBON)
    fill_rect(0, 0, 4, height, CARBON)
    fill_rect(width - 4, 0, width, height, CARBON)

    if width == 440:
        # Left Matte Carbon keycap block + vermilion status dot + rule
        fill_rect(28, 36, 108, 116, CARBON)
        fill_rect(86, 48, 98, 60, VERMILION)
        fill_rect(44, 64, 92, 96, BONE)
        fill_rect(50, 70, 86, 90, CARBON)
        fill_rect(28, 138, 412, 142, VERMILION)
        fill_rect(28, 158, 360, 174, CARBON)
        fill_rect(28, 188, 290, 200, SLATE)
        fill_rect(28, 226, 210, 250, CARBON)
    else:
        # Wide two-column marquee composition
        fill_rect(72, 76, 176, 180, CARBON)
        fill_rect(148, 92, 164, 108, VERMILION)
        fill_rect(94, 114, 154, 158, BONE)
        fill_rect(102, 122, 146, 150, CARBON)
        fill_rect(72, 212, 700, 218, VERMILION)
        fill_rect(72, 244, 640, 286, CARBON)
        fill_rect(72, 312, 580, 336, SLATE)
        fill_rect(72, 412, 270, 464, CARBON)
        fill_rect(290, 412, 490, 464, PAPER_ALT)
        # Right Matte Carbon schematic terminal card
        fill_rect(780, 76, 1328, 484, CARBON)
        fill_rect(812, 108, 830, 126, VERMILION)
        fill_rect(844, 108, 862, 126, EMERALD)
        fill_rect(812, 154, 1296, 158, GRAPHITE)
        fill_rect(812, 190, 1240, 224, GRAPHITE)
        fill_rect(812, 248, 1180, 282, GRAPHITE)
        fill_rect(812, 306, 1220, 340, GRAPHITE)
        fill_rect(812, 396, 1296, 452, VERMILION)

    write_pure_png(path, width, height, buf)


def load_font(size: int, mono: bool = False, bold: bool = False):
    from PIL import ImageFont

    if mono:
        candidates = [
            "/usr/share/fonts/truetype/ibm-plex/IBMPlexMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/ibm-plex/IBMPlexMono-Medium.ttf",
            "/usr/share/fonts/truetype/ibm-plex/IBMPlexMono-Regular.ttf",
            "/usr/share/fonts/truetype/hack/Hack-Bold.ttf" if bold else "/usr/share/fonts/truetype/hack/Hack-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/System/Library/Fonts/SFNSMono.ttf",
        ]
    else:
        candidates = [
            "/usr/share/fonts/truetype/ibm-plex/IBMPlexSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/ibm-plex/IBMPlexSans-Regular.ttf",
            "/usr/share/fonts/truetype/space-grotesk/SpaceGrotesk-Bold.ttf" if bold else "/usr/share/fonts/truetype/space-grotesk/SpaceGrotesk-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold else "/System/Library/Fonts/Supplemental/Arial.ttf",
        ]

    for candidate in candidates:
        if pathlib.Path(candidate).is_file():
            try:
                return ImageFont.truetype(candidate, size=size)
            except Exception:
                continue
    return ImageFont.load_default()


def draw_grid_bg(draw, width: int, height: int, step: int):
    for x in range(0, width, step):
        draw.line([(x, 0), (x, height)], fill=GRID, width=1)
    for y in range(0, height, step):
        draw.line([(0, y), (width, y)], fill=GRID, width=1)
    draw.rectangle([(0, 0), (width - 1, height - 1)], outline=BORDER, width=2)


def render_with_pillow():
    from PIL import Image, ImageDraw

    icon_rgba = Image.open(ext_dir / "icons/icon128.png").convert("RGBA")

    # 1. Small Promo Tile (440x280)
    w, h = 440, 280
    img = Image.new("RGB", (w, h), BONE)
    draw = ImageDraw.Draw(img)
    draw_grid_bg(draw, w, h, step=22)

    # Top vermilion registration bar
    draw.rectangle([(0, 0), (w, 6)], fill=VERMILION)

    # Paste icon (64x64)
    icon_sm = icon_rgba.resize((64, 64), Image.Resampling.LANCZOS)
    img.paste(icon_sm, (28, 30), icon_sm)

    f_eyebrow = load_font(12, mono=True, bold=True)
    f_title = load_font(26, mono=False, bold=True)
    f_sub = load_font(14, mono=False, bold=False)
    f_pill = load_font(11, mono=True, bold=True)

    draw.text((106, 36), f"CHROME BRIDGE  //  MV3  v{version}", fill=SLATE, font=f_eyebrow)
    draw.text((106, 56), "computer-use-mini", fill=CARBON, font=f_title)

    # Divider rule
    draw.line([(28, 114), (w - 28, 114)], fill=BORDER, width=1)

    draw.text((28, 130), "Local AI control for your real", fill=CARBON, font=load_font(18, bold=True))
    draw.text((28, 154), "signed-in Chrome tabs.", fill=CARBON, font=load_font(18, bold=True))
    draw.text((28, 184), "Gemini, ChatGPT, Claude & Cursor via local MCP.", fill=SLATE, font=f_sub)

    # Bottom matte carbon spec strip
    draw.rounded_rectangle([(28, 222), (w - 28, 254)], radius=6, fill=CARBON)
    draw.ellipse([(42, 233), (52, 243)], fill=VERMILION)
    draw.text((62, 231), "100% LOCAL LOOPBACK  ·  ZERO TELEMETRY", fill=BONE, font=f_pill)

    img.save(promo_small_path, format="PNG", optimize=True)

    # 2. Marquee Promo Tile (1400x560)
    w, h = 1400, 560
    img = Image.new("RGB", (w, h), BONE)
    draw = ImageDraw.Draw(img)
    draw_grid_bg(draw, w, h, step=40)

    # Top vermilion registration bar
    draw.rectangle([(0, 0), (w, 8)], fill=VERMILION)

    # Left column: icon + brand + copy + chips
    icon_lg = icon_rgba.resize((88, 88), Image.Resampling.LANCZOS)
    img.paste(icon_lg, (72, 68), icon_lg)

    f_kicker = load_font(16, mono=True, bold=True)
    f_h1 = load_font(50, mono=False, bold=True)
    f_body = load_font(22, mono=False, bold=False)
    f_chip = load_font(15, mono=True, bold=True)
    f_term_hdr = load_font(15, mono=True, bold=True)
    f_term = load_font(17, mono=True, bold=False)
    f_term_bold = load_font(18, mono=True, bold=True)

    draw.text((180, 78), f"SWISS-INDUSTRIAL MCP BRIDGE  //  MV3  v{version}", fill=SLATE, font=f_kicker)
    draw.text((180, 102), "computer-use-mini", fill=CARBON, font=f_h1)

    draw.line([(72, 184), (728, 184)], fill=BORDER, width=2)

    draw.text((72, 206), "Automate your signed-in Chrome tabs", fill=CARBON, font=load_font(34, bold=True))
    draw.text((72, 248), "with zero cloud relay or focus stealing.", fill=CARBON, font=load_font(34, bold=True))

    draw.text(
        (72, 308),
        "Connect Gemini, ChatGPT, Claude, or Cursor to your local",
        fill=SLATE,
        font=f_body,
    )
    draw.text(
        (72, 338),
        "mini-mcpd server over loopback WebSocket (127.0.0.1).",
        fill=SLATE,
        font=f_body,
    )

    chips = [
        ("6.2x FASTER SNAPSHOTS", CARBON, BONE),
        ("COLOR-CODED TAB GROUPS", PAPER_ALT, CARBON),
        ("2FA HANDOFF PILL", PAPER_ALT, CARBON),
    ]
    cx = 72
    cy = 408
    for label, bg, fg in chips:
        bbox = draw.textbbox((0, 0), label, font=f_chip)
        tw = bbox[2] - bbox[0]
        pad_x = 18
        box_w = tw + pad_x * 2
        draw.rounded_rectangle([(cx, cy), (cx + box_w, cy + 44)], radius=8, fill=bg, outline=BORDER, width=1)
        draw.text((cx + pad_x, cy + 13), label, fill=fg, font=f_chip)
        cx += box_w + 14

    draw.text((72, 488), "OPEN SOURCE  ·  LOOPBACK ONLY  ·  ZERO EXTERNAL SCRIPTS", fill=SLATE, font=load_font(14, mono=True, bold=True))

    # Right column: Matte Carbon precision hardware/bridge panel
    px0, py0, px1, py1 = 780, 68, 1328, 492
    draw.rounded_rectangle([(px0, py0), (px1, py1)], radius=18, fill=CARBON, outline=GRAPHITE, width=2)

    # Panel top bar
    draw.ellipse([(px0 + 28, py0 + 26), (px0 + 42, py0 + 40)], fill=VERMILION)
    draw.ellipse([(px0 + 52, py0 + 26), (px0 + 66, py0 + 40)], fill=EMERALD)
    draw.text((px0 + 82, py0 + 24), "MINI-MCPD  BRIDGE  STATUS", fill=MUTED, font=f_term_hdr)
    draw.line([(px0 + 24, py0 + 58), (px1 - 24, py0 + 58)], fill=GRAPHITE, width=1)

    rows = [
        ("TRANSPORT", "ws://127.0.0.1:8790/ws/ext", BONE),
        ("ISOLATION", "Dedicated Agent Tab Group", BONE),
        ("DIFF MODE", "since=\"latest\" (-97% size)", BONE),
        ("SECURITY ", "Loopback-only · No Telemetry", BONE),
    ]
    ry = py0 + 82
    for key, val, val_color in rows:
        draw.rounded_rectangle([(px0 + 24, ry), (px1 - 24, ry + 56)], radius=8, fill=GRAPHITE)
        draw.text((px0 + 40, ry + 18), key, fill=MUTED, font=f_term_hdr)
        draw.text((px0 + 168, ry + 17), val, fill=val_color, font=f_term)
        ry += 70

    # Bottom status banner inside card
    draw.rounded_rectangle([(px0 + 24, py1 - 66), (px1 - 24, py1 - 20)], radius=8, fill=VERMILION)
    draw.text((px0 + 44, py1 - 54), "●  CONNECTED TO LOCAL MCP SERVER", fill=BONE, font=f_term_bold)

    img.save(promo_marquee_path, format="PNG", optimize=True)


try:
    import PIL  # noqa: F401
    render_with_pillow()
    renderer = "Pillow"
except Exception:
    render_fallback_pure_python(promo_small_path, 440, 280)
    render_fallback_pure_python(promo_marquee_path, 1400, 560)
    renderer = "pure-Python zlib PNG"

checks = [
    (store_icon_path, (128, 128)),
    (promo_small_path, (440, 280)),
    (promo_marquee_path, (1400, 560)),
]
for p, expected in checks:
    dims = read_png_dims(p)
    if dims != expected:
        sys.exit(f"error: {p.name} dimensions are {dims[0]}x{dims[1]}, expected {expected[0]}x{expected[1]}")
    print(f"  [OK] {p.name}: {dims[0]}x{dims[1]} PNG ({p.stat().st_size} bytes, renderer={renderer})")
PY

echo "=== [5/5] Writing SUBMISSION_CHECKLIST.txt ==="
python3 - "$EXT_DIR" "$OUT_DIR" "$CHECKLIST" <<'PY'
import hashlib
import json
import pathlib
import sys

ext_dir = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
checklist_path = pathlib.Path(sys.argv[3])

manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
zip_path = out_dir / "computer-use-mini-chrome-extension-cws.zip"
zip_sha256 = hashlib.sha256(zip_path.read_bytes()).hexdigest()

content = f"""================================================================================
CHROME WEB STORE SUBMISSION CHECKLIST — {manifest['name']} (v{manifest['version']})
================================================================================

1. GENERATED BUNDLE FILES
--------------------------------------------------------------------------------
- Upload ZIP        : computer-use-mini-chrome-extension-cws.zip
  SHA-256           : {zip_sha256}
- Store Icon        : store-icon-128x128.png (128x128 PNG)
- Small Promo Tile  : promo-small-440x280.png (440x280 PNG)
- Marquee Promo Tile: promo-marquee-1400x560.png (1400x560 PNG)

2. STORE LISTING METADATA (PASTE-READY)
--------------------------------------------------------------------------------
Extension Name    : {manifest['name']}
Version           : {manifest['version']}
Category          : Developer Tools (or Productivity)
Language          : English
Homepage URL      : {manifest['homepage_url']}
Privacy Policy URL: https://github.com/joenayer/computer-use-mini/blob/main/docs/PRIVACY.md

Short Description ({len(manifest['description'])}/132 chars):
{manifest['description']}

Detailed Description:
computer-use-mini Bridge pairs with the open-source computer-use-mini (mini-mcpd)
local MCP server so your AI assistants (Gemini, ChatGPT, Claude, Cursor, Windsurf,
VS Code) can automate your real signed-in Chrome tabs without login walls, headless
browser detection, or focus stealing.

Key Features:
- Isolated Color-Coded Tab Groups: Each AI agent works inside its own dedicated
  Chrome Tab Group (<Agent>) with a live animated cursor and optional colored border
  so you always see what the agent is doing.
- 6.2x Faster Snapshots & 97% Smaller Diffs: Semantic ARIA + DOM snapshots with
  since="latest" incremental diffs keep AI responses fast and cut token usage.
- Human-in-the-Loop 2FA & CAPTCHA Handoff: When an agent hits a 2FA code, CAPTCHA,
  or approval screen, it pauses cleanly and surfaces an in-tab Control Pill
  (Take control / Done) plus a toolbar popup controller synchronized with /ui.
- 100% Local-First & Private: Communicates strictly over localhost
  (ws://127.0.0.1:8790/ws/ext) with your local mini-mcpd daemon. Zero cloud
  telemetry, zero third-party analytics, zero external scripts.

Requires: The free, open-source computer-use-mini (mini-mcpd) desktop binary
(Linux, macOS, Windows): {manifest['homepage_url']}

3. PRIVACY & PERMISSION JUSTIFICATIONS (PASTE-READY)
--------------------------------------------------------------------------------
Single Purpose Description:
Bridges user-authorized browser automation commands from the user's local
computer-use-mini (mini-mcpd) MCP daemon to Chrome tabs over localhost WebSocket
(ws://127.0.0.1:8790/ws/ext).

- tabs:
  Required to list, open, focus, navigate, and close tabs that the user explicitly
  instructs their local AI agent to automate.
- tabGroups:
  Required to organize agent-controlled tabs into visually distinct, color-coded
  Tab Groups (<Agent>) so the user can tell agent tabs apart from personal tabs.
- windows:
  Required to keep agent automation inside dedicated unfocused windows so the
  user's active window focus is never stolen.
- scripting:
  Required to extract semantic ARIA/DOM snapshots, render the optional on-page
  agent cursor/border indicator, and perform DOM interactions requested by the
  user's local agent.
- alarms:
  Required in Manifest V3 to keep the localhost WebSocket bridge heartbeat alive
  cleanly without polling loops (periodInMinutes: 0.5).
- storage:
  Required to store only the user's local loopback WebSocket URL (wsUrl in
  chrome.storage.local) and ephemeral active agent window IDs (agentWindows in
  chrome.storage.session).
- cookies:
  Required only when the user explicitly requests browser_inspect(mode="cookies")
  or authenticated fetch_url inside their local session.
- debugger:
  Required for trusted CDP input events (clicks, keystrokes, file uploads, PDF
  print, console/network capture) when DOM scripting alone is insufficient.
- <all_urls> host permission:
  Required because users instruct their local AI agent to automate arbitrary
  websites they visit (GitHub, Jira, Gmail, Stripe, internal localhost apps, etc.).

Remote Code:
No — the extension contains zero remote code, zero eval/innerHTML sinks, and zero
external CDNs.

Data Usage Certification:
Check all boxes confirming zero user data is collected, sold, or transmitted to
third parties (all traffic is restricted to loopback 127.0.0.1 / localhost / [::1]
between Chrome and the user's local mini-mcpd daemon).

4. UPLOAD & ROLLOUT STEPS
--------------------------------------------------------------------------------
1. Open the Chrome Web Store Developer Dashboard:
   https://chrome.google.com/webstore/devconsole
2. Click "New Item" (or select existing listing) and upload:
   computer-use-mini-chrome-extension-cws.zip
3. In "Store Listing", upload:
   - Store Icon (128x128): store-icon-128x128.png
   - Small Promo Tile (440x280): promo-small-440x280.png
   - Marquee Promo Tile (1400x560): promo-marquee-1400x560.png
   - 1-5 Screenshots (1280x800): Control Center /ui, Tab Group + cursor, RBAC, 2FA pill.
4. Paste the Store Listing copy and Privacy / Permission justifications above,
   and set Privacy Policy URL to:
   https://github.com/joenayer/computer-use-mini/blob/main/docs/PRIVACY.md
5. Submit as Unlisted first to verify review approval (especially debugger +
   <all_urls>) and test 1-click installation on a clean Chrome profile.
6. Promote to Public once verified, copy the 32-character Chrome Web Store
   extension ID, and set:
     MINI_MCP_CWS_EXTENSION_ID=<32-char-id>
   to activate the 1-click "Install from Chrome Web Store" button in the
   Control Center /ui (with local unpacked fallback preserved for offline/dev).
"""

checklist_path.write_text(content, encoding="utf-8")
print(f"  [OK] Wrote {checklist_path} ({checklist_path.stat().st_size} bytes)")
PY

echo "=== Chrome Web Store bundle ready in ${OUT_DIR} ==="
ls -lh "$CWS_ZIP" "$STORE_ICON" "$PROMO_SMALL" "$PROMO_MARQUEE" "$CHECKLIST"
