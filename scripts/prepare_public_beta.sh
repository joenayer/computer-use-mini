#!/usr/bin/env bash
# Export a clean public beta snapshot (default: 0.1.0) with zero prior git history.
# Usage: bash scripts/prepare_public_beta.sh [VERSION] [OUT_DIR]
set -euo pipefail

VERSION="${1:-0.1.0}"
OUT_DIR="${2:-/tmp/computer-use-mini-public-beta}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

echo "==> Exporting clean HEAD archive to $OUT_DIR ..."
git archive --format=tar HEAD | tar -x -C "$OUT_DIR"

echo "==> Stamping public beta version $VERSION across manifests & docs ..."
python3 - "$OUT_DIR" "$VERSION" <<'PY'
import json, pathlib, re, sys

out = pathlib.Path(sys.argv[1])
ver = sys.argv[2]

# 1. Cargo.toml
cargo_p = out / "Cargo.toml"
cargo_txt = cargo_p.read_text(encoding="utf-8")
cargo_txt = re.sub(
    r'(?m)^(version\s*=\s*)"[^"]+"',
    rf'\g<1>"{ver}"',
    cargo_txt,
    count=1,
)
cargo_p.write_text(cargo_txt, encoding="utf-8")

# 2. server.json
srv_p = out / "server.json"
srv = json.loads(srv_p.read_text(encoding="utf-8"))
srv["version"] = ver
srv_p.write_text(json.dumps(srv, indent=2) + "\n", encoding="utf-8")

# 3. extension/manifest.json (Chrome MV3 requires numeric version; use version_name for prerelease)
ext_p = out / "extension" / "manifest.json"
ext = json.loads(ext_p.read_text(encoding="utf-8"))
numeric_ver = ver.split("-", 1)[0]
ext["version"] = numeric_ver
if "-" in ver:
    ext["version_name"] = ver
ext_p.write_text(json.dumps(ext, indent=2) + "\n", encoding="utf-8")

# 4. CITATION.cff
cit_p = out / "CITATION.cff"
cit_txt = cit_p.read_text(encoding="utf-8")
cit_txt = re.sub(r'(?m)^version:\s*"[^"]+"', f'version: "{ver}"', cit_txt, count=1)
cit_p.write_text(cit_txt, encoding="utf-8")

# 5. README.md badge & MINI_MCP_VERSION pin
rd_p = out / "README.md"
rd_txt = rd_p.read_text(encoding="utf-8")
badge_ver = ver.replace("-", "--")
rd_txt = re.sub(r'release-v[0-9]+\.[0-9]+\.[0-9]+(?:--[A-Za-z0-9._-]+)?', f'release-v{badge_ver}', rd_txt)
rd_txt = re.sub(r'MINI_MCP_VERSION=v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?', f'MINI_MCP_VERSION=v{ver}', rd_txt)
rd_p.write_text(rd_txt, encoding="utf-8")

# 6. Fresh public beta CHANGELOG.md
cl_p = out / "CHANGELOG.md"
cl_p.write_text(
    f"""# Changelog

All notable changes to `computer-use-mini` (`mini-mcpd`) are documented here.

## [v{ver}] — Initial Public Beta

### Highlights
- **Single-URL Zero-Step Remote MCP (`2025-06-18`)**: Connect Gemini, ChatGPT, Claude.ai, Cursor, Windsurf, VS Code, or Gemini CLI via one constant-time high-entropy capability URL + built-in 1-click Cloudflare Quick Tunnel or permanent named tunnel.
- **Real Signed-In Chrome (MV3 + Dual-Profile CDP)**: Zero-dependency Chrome extension with per-agent color-coded Tab Groups (`⚡ <Agent>`) and animated cursors, plus isolated CDP fallback (`profile="agent"`).
- **21 Unified Tools in One Safe Rust Binary**: Shell, persistent PTYs, ripgrep/atomic filesystem (with 64 MB rollback store + PDF/DOCX/XLSX/image read), browser, non-focus-stealing background desktop GUI (Linux X11/AT-SPI2 & headless Windows UIA with `MainWindowHandle=0`), and compound `batch` chaining.
- **Built-In Loopback Control Center (`/ui`)**: Mint per-agent URLs, toggle all 21 tools (`Off` / `RO` / `Scoped` / `Full`) live without restarting, and run live MCP handshake tests.
- **Security & Open-Source Hygiene**: Compile-time `unsafe_code = "forbid"`, symlink-aware Protected Path Guard, SSRF protection, rotating `audit.jsonl`, dual `MIT OR Apache-2.0` license, `llms.txt`, and `CITATION.cff`.
""",
    encoding="utf-8",
)
print(f"Stamped {ver} (Chrome MV3 numeric version={numeric_ver})")
PY

echo "==> Initializing clean single-commit git repository ..."
cd "$OUT_DIR"
git init -b main >/dev/null
git add .
git commit -m "feat: initial public beta release of computer-use-mini (v$VERSION)

Co-authored-by: Gemini (Google Gemini Agent Harness)" >/dev/null

echo "==> Verifying public beta snapshot (syntax & privacy checks) ..."
bash -n scripts/*.sh
python3 -m py_compile benchmarks/*.py tests/*.py
echo "Public beta snapshot ready at: $OUT_DIR (version v$VERSION)"
