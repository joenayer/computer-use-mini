#!/usr/bin/env bash
# Package the canonical computer-use-mini release assets and verify SHA-256 checksums.
# Usage:
#   bash scripts/package_release.sh [--out-dir dist] [--skip-build] [--macos]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
SKIP_BUILD=0
MACOS_MODE=0

if [[ "$(uname -s)" == "Darwin" ]]; then
  MACOS_MODE=1
fi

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
    --macos)
      MACOS_MODE=1
      shift
      ;;
    -h|--help)
      echo "Usage: bash scripts/package_release.sh [--out-dir DIR] [--skip-build] [--macos]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

cd "$ROOT_DIR"

if [[ "$MACOS_MODE" -eq 1 ]]; then
  HOST_OS="$(uname -s)"
  if [[ "$HOST_OS" != "Darwin" ]]; then
    echo "error: --macos packaging must be run on macOS (Darwin); detected ${HOST_OS}" >&2
    exit 1
  fi

  ARCH="$(uname -m)"
  case "$ARCH" in
    arm64|aarch64) MACOS_ASSET="computer-use-mini-macos-aarch64.tar.gz" ;;
    x86_64)        MACOS_ASSET="computer-use-mini-macos-x86_64.tar.gz" ;;
    *)
      echo "error: unsupported macOS architecture: ${ARCH}" >&2
      exit 1
      ;;
  esac

  if [[ "$SKIP_BUILD" -eq 0 ]]; then
    echo "=== [1/2] Building macOS (${ARCH}) release binary ==="
    cargo build --release --locked
  fi

  MACOS_BIN="${ROOT_DIR}/target/release/mini-mcpd"
  [[ -f "$MACOS_BIN" ]] || { echo "error: missing macOS release binary: $MACOS_BIN" >&2; exit 1; }

  mkdir -p "$OUT_DIR"
  OUT_DIR="$(cd "$OUT_DIR" && pwd)"

  MACOS_ARCHIVE="${OUT_DIR}/${MACOS_ASSET}"
  SUMS_FILE="${OUT_DIR}/SHA256SUMS.txt"

  echo "=== [2/2] Packaging ${MACOS_ASSET} into ${OUT_DIR} ==="
  tar -C "${ROOT_DIR}/target/release" -czf "$MACOS_ARCHIVE" mini-mcpd

  if command -v sha256sum >/dev/null 2>&1; then
    SHA_CMD="sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    SHA_CMD="shasum"
  else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
  fi

  (
    cd "$OUT_DIR"
    if [[ "$SHA_CMD" == "sha256sum" ]]; then
      ENTRY="$(sha256sum "$MACOS_ASSET")"
    else
      ENTRY="$(shasum -a 256 "$MACOS_ASSET")"
    fi

    if [[ -f SHA256SUMS.txt ]]; then
      TMP_SUMS="$(mktemp)"
      awk -v file="$MACOS_ASSET" '{ sub(/\r$/, "") } !($2 == file || $2 == "*" file) { print }' SHA256SUMS.txt > "$TMP_SUMS"
      printf '%s\n' "$ENTRY" >> "$TMP_SUMS"
      mv "$TMP_SUMS" SHA256SUMS.txt
    else
      printf '%s\n' "$ENTRY" > SHA256SUMS.txt
    fi

    if [[ "$SHA_CMD" == "sha256sum" ]]; then
      printf '%s\n' "$ENTRY" | sha256sum -c -
    else
      printf '%s\n' "$ENTRY" | shasum -a 256 -c -
    fi
  )

  ls -lh "$MACOS_ARCHIVE" "$SUMS_FILE"
  exit 0
fi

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
tar -czf "$LINUX_ARCHIVE" -C "${ROOT_DIR}/target/release" mini-mcpd -C "${ROOT_DIR}" LICENSE README.md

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
