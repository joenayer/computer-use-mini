#!/usr/bin/env bash
if [ -n "${BASH_VERSION:-}" ]; then
  set -euo pipefail
else
  set -eu
fi

REPO="joenayer/computer-use-mini"
BIN_NAME="mini-mcpd"
INSTALL_DIR="${MINI_MCP_INSTALL_DIR:-${HOME}/.local/bin}"

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64) ASSET="computer-use-mini-linux-x86_64.tar.gz" ;;
      *) err "unsupported Linux architecture '${ARCH}'. Build from source: cargo install --locked --git https://github.com/${REPO}" ;;
    esac
    ;;
  Darwin)
    case "${ARCH}" in
      arm64|aarch64) ASSET="computer-use-mini-macos-aarch64.tar.gz" ;;
      x86_64) ASSET="computer-use-mini-macos-x86_64.tar.gz" ;;
      *) err "unsupported macOS architecture '${ARCH}'. Build from source: cargo install --locked --git https://github.com/${REPO}" ;;
    esac
    ;;
  MINGW*|MSYS*|CYGWIN*)
    err "Windows detected (${OS}). Use scripts/install.ps1 or build from source with: cargo install --locked --path ."
    ;;
  *)
    err "unsupported OS '${OS}'. Build from source with: cargo install --locked --git https://github.com/${REPO}"
    ;;
esac

need_cmd curl
need_cmd tar
need_cmd mktemp
need_cmd awk

if command -v sha256sum >/dev/null 2>&1; then
  SHA_CMD="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_CMD="shasum"
else
  err "required checksum tool not found: install sha256sum or shasum"
fi

TAG="${MINI_MCP_VERSION:-}"
if [ -z "${TAG}" ] || [ "${TAG}" = "latest" ]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  TAG="$(
    curl -fsSL \
      -H "Accept: application/vnd.github+json" \
      -H "User-Agent: computer-use-mini-installer" \
      "${API_URL}" 2>/dev/null \
      | awk -F'"' '/"tag_name"[[:space:]]*:/ { print $4; exit }' || true
  )"
  if [ -z "${TAG}" ] && command -v gh >/dev/null 2>&1; then
    TAG="$(gh release view -R "${REPO}" --json tagName -q '.tagName' 2>/dev/null || true)"
  fi
  [ -n "${TAG}" ] || err "failed to resolve latest release tag from ${API_URL} (set MINI_MCP_VERSION=v0.10.16 to pin a version)"
else
  case "${TAG}" in
    v*) ;;
    *) TAG="v${TAG}" ;;
  esac
fi

ARCHIVE="${ASSET}"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

printf 'Downloading %s (%s)...\n' "${BIN_NAME}" "${TAG}"
if ! (curl -fsSL -o "${TMPDIR}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}" \
  && curl -fsSL -o "${TMPDIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"); then
  if command -v gh >/dev/null 2>&1; then
    printf 'Direct download failed; falling back to authenticated GitHub CLI (gh)...\n'
    if ! gh release download "${TAG}" -R "${REPO}" -D "${TMPDIR}" --clobber \
      -p "${ARCHIVE}" -p "SHA256SUMS.txt"; then
      if [ "${OS}" = "Darwin" ]; then
        err "release ${TAG} does not include prebuilt macOS asset '${ARCHIVE}'. Install from source with: cargo install --locked --git https://github.com/${REPO} (or package on macOS with: bash scripts/package_release.sh --macos)"
      fi
      err "failed to download ${ARCHIVE} from ${BASE_URL}"
    fi
  else
    if [ "${OS}" = "Darwin" ]; then
      err "failed to download macOS asset '${ARCHIVE}' from ${BASE_URL} (release ${TAG} may not include prebuilt macOS binaries yet). Install from source with: cargo install --locked --git https://github.com/${REPO} (or package on macOS with: bash scripts/package_release.sh --macos)"
    fi
    err "failed to download ${ARCHIVE} from ${BASE_URL}"
  fi
fi

if ! awk -v file="${ARCHIVE}" '{ sub(/\r$/, "") } $2 == file || $2 == "*" file { print; found=1 } END { exit !found }' \
  "${TMPDIR}/SHA256SUMS.txt" > "${TMPDIR}/expected.sha256"; then
  if [ "${OS}" = "Darwin" ]; then
    err "checksum entry for macOS asset '${ARCHIVE}' not found in SHA256SUMS.txt (release ${TAG} may not include prebuilt macOS binaries yet). Install from source with: cargo install --locked --git https://github.com/${REPO} (or package on macOS with: bash scripts/package_release.sh --macos)"
  fi
  err "checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt"
fi

printf 'Verifying SHA256 checksum...\n'
if [ "${SHA_CMD}" = "sha256sum" ]; then
  (cd "${TMPDIR}" && sha256sum -c expected.sha256 >/dev/null) \
    || err "SHA256 verification failed for ${ARCHIVE}"
else
  (cd "${TMPDIR}" && shasum -a 256 -c expected.sha256 >/dev/null) \
    || err "SHA256 verification failed for ${ARCHIVE}"
fi

mkdir -p "${TMPDIR}/extract"
tar -xzf "${TMPDIR}/${ARCHIVE}" -C "${TMPDIR}/extract"

BIN_SRC=""
if [ -f "${TMPDIR}/extract/${BIN_NAME}" ]; then
  BIN_SRC="${TMPDIR}/extract/${BIN_NAME}"
else
  BIN_SRC="$(find "${TMPDIR}/extract" -type f -name "${BIN_NAME}" | head -n 1)"
fi
[ -n "${BIN_SRC}" ] && [ -f "${BIN_SRC}" ] || err "${BIN_NAME} binary not found inside ${ARCHIVE}"

mkdir -p "${INSTALL_DIR}"
if command -v install >/dev/null 2>&1; then
  install -m 0755 "${BIN_SRC}" "${INSTALL_DIR}/${BIN_NAME}"
else
  cp "${BIN_SRC}" "${INSTALL_DIR}/${BIN_NAME}"
  chmod 0755 "${INSTALL_DIR}/${BIN_NAME}"
fi

printf 'Installed %s to %s/%s\n' "${TAG}" "${INSTALL_DIR}" "${BIN_NAME}"

EXT_ARCHIVE="computer-use-mini-chrome-extension.zip"
EXT_DIR="${MINI_MCP_EXT_DIR:-${HOME}/.local/share/computer-use-mini/extension}"
EXT_DL_OK=0
if curl -fsSL -o "${TMPDIR}/${EXT_ARCHIVE}" "${BASE_URL}/${EXT_ARCHIVE}" 2>/dev/null; then
  EXT_DL_OK=1
elif command -v gh >/dev/null 2>&1 && gh release download "${TAG}" -R "${REPO}" -D "${TMPDIR}" --clobber -p "${EXT_ARCHIVE}" >/dev/null 2>&1; then
  EXT_DL_OK=1
fi
if [ "${EXT_DL_OK}" = "1" ] && [ -f "${TMPDIR}/${EXT_ARCHIVE}" ]; then
  if awk -v file="${EXT_ARCHIVE}" '{ sub(/\r$/, "") } $2 == file || $2 == "*" file { print; found=1 } END { exit !found }' "${TMPDIR}/SHA256SUMS.txt" > "${TMPDIR}/ext.sha256" 2>/dev/null; then
    if [ "${SHA_CMD}" = "sha256sum" ]; then
      (cd "${TMPDIR}" && sha256sum -c ext.sha256 >/dev/null) || err "SHA256 verification failed for ${EXT_ARCHIVE}"
    else
      (cd "${TMPDIR}" && shasum -a 256 -c ext.sha256 >/dev/null) || err "SHA256 verification failed for ${EXT_ARCHIVE}"
    fi
  fi
  mkdir -p "${EXT_DIR}"
  if command -v unzip >/dev/null 2>&1; then
    unzip -oq "${TMPDIR}/${EXT_ARCHIVE}" -d "${EXT_DIR}"
    printf 'Extracted MV3 Chrome extension to %s\n' "${EXT_DIR}"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -m zipfile -e "${TMPDIR}/${EXT_ARCHIVE}" "${EXT_DIR}"
    printf 'Extracted MV3 Chrome extension to %s\n' "${EXT_DIR}"
  else
    cp "${TMPDIR}/${EXT_ARCHIVE}" "${EXT_DIR}/${EXT_ARCHIVE}"
    printf 'Saved MV3 Chrome extension zip to %s/%s (unzip it to load in chrome://extensions)\n' "${EXT_DIR}" "${EXT_ARCHIVE}"
  fi
fi

if [ "${OS}" = "Linux" ] && [ "${MINI_MCP_INSTALL_DESKTOP:-0}" = "1" ]; then
  APP_DIR="${HOME}/.local/share/applications"
  mkdir -p "${APP_DIR}"
  cat > "${APP_DIR}/computer-use-mini.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=computer-use-mini Control Center
Comment=Localhost Control Center for mini-mcpd
Exec=${INSTALL_DIR}/${BIN_NAME} --gui
Icon=computer-use-mini
Terminal=false
Categories=Development;Utility;
EOF
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${APP_DIR}" >/dev/null 2>&1 || true
  printf 'Installed desktop launcher at %s/computer-use-mini.desktop\n' "${APP_DIR}"
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf '\nNote: %s is not on your PATH. Add it with:\n' "${INSTALL_DIR}"
    printf '  export PATH="%s:$PATH"\n' "${INSTALL_DIR}"
    ;;
esac

printf '\nNext steps:\n'
printf '  %s --doctor                                            # verify install & host health\n' "${BIN_NAME}"
printf '  %s --gui                                               # open Control Center & 1-click Chrome extension setup\n' "${BIN_NAME}"
printf '  %s --mcp-config --client claude|cursor|vscode|gemini   # print client config snippet\n' "${BIN_NAME}"
printf '  %s --update --check                                    # check for SHA-256 verified updates\n' "${BIN_NAME}"
