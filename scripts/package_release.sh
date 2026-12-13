#!/usr/bin/env bash
# Package the 4 canonical computer-use-mini release assets and verify SHA-256 checksums.
# Usage:
#   bash scripts/package_release.sh [--out-dir dist] [--skip-build]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
SKIP_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      [[ $# -ge 2 ]] || { echo "error: --out-dir requires a path" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    -h|--help)
      echo "Usage: bash scripts/package_release.sh [--out-dir DIR] [--skip-build]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

cd "$ROOT_DIR"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  echo "=== [1/3] Building Linux x86_64 release binary ==="
  cargo build --release --locked
  echo "=== [2/3] Building Windows x86_64-pc-windows-gnu release binary ==="
  cargo build --release --locked --target x86_64-pc-windows-gnu
fi

LINUX_BIN="${ROOT_DIR}/target/release/mini-mcpd"
WIN_BIN="${ROOT_DIR}/target/x86_64-pc-windows-gnu/release/mini-mcpd.exe"

[[ -f "$LINUX_BIN" ]] || { echo "error: missing Linux release binary: $LINUX_BIN" >&2; exit 1; }
[[ -f "$WIN_BIN" ]] || { echo "error: missing Windows release binary: $WIN_BIN" >&2; exit 1; }
[[ -f "${ROOT_DIR}/extension/manifest.json" ]] || { echo "error: missing extension/manifest.json" >&2; exit 1; }

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

LINUX_ARCHIVE="${OUT_DIR}/computer-use-mini-linux-x86_64.tar.gz"
WIN_ARCHIVE="${OUT_DIR}/computer-use-mini-windows-x86_64.zip"
EXT_ARCHIVE="${OUT_DIR}/computer-use-mini-chrome-extension.zip"
SUMS_FILE="${OUT_DIR}/SHA256SUMS.txt"

echo "=== [3/3] Packaging canonical release assets into ${OUT_DIR} ==="
tar -C "${ROOT_DIR}/target/release" -czf "$LINUX_ARCHIVE" mini-mcpd

python3 - "$WIN_BIN" "$WIN_ARCHIVE" "${ROOT_DIR}/extension" "$EXT_ARCHIVE" <<'PY'
import pathlib, sys, zipfile

win_bin = pathlib.Path(sys.argv[1])
win_zip = pathlib.Path(sys.argv[2])
ext_root = pathlib.Path(sys.argv[3])
ext_zip = pathlib.Path(sys.argv[4])

with zipfile.ZipFile(win_zip, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.write(win_bin, "mini-mcpd.exe")

skip_dirs = {"__pycache__"}
with zipfile.ZipFile(ext_zip, "w", zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(ext_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ext_root)
        if any(part.startswith(".") or part in skip_dirs for part in rel.parts):
            continue
        if p.name.endswith(("~", ".tmp", ".swp", ".bak")):
            continue
        zf.write(p, rel.as_posix())
PY

(
  cd "$OUT_DIR"
  sha256sum \
    computer-use-mini-linux-x86_64.tar.gz \
    computer-use-mini-windows-x86_64.zip \
    computer-use-mini-chrome-extension.zip \
    > SHA256SUMS.txt
  sha256sum -c SHA256SUMS.txt
)

ls -lh "$LINUX_ARCHIVE" "$WIN_ARCHIVE" "$EXT_ARCHIVE" "$SUMS_FILE"
