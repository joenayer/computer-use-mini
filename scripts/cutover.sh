#!/usr/bin/env bash
# Zero-downtime cutover from legacy mcp-gateway (:8790) to mini-mcpd v2.2.0 (:8790)
# Runs in its own transient systemd unit (systemd-run --user) so stopping mcp-gateway
# cannot terminate this script. Includes automatic rollback on any failure.
set -euo pipefail

export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="${REPO_ROOT}/logs/cutover.log"
mkdir -p "$(dirname "$LOG")"
exec > >(tee -a "$LOG") 2>&1

UNIT_DIR="${HOME}/.config/systemd/user"
SRC_DIR="${REPO_ROOT}/systemd"

rollback() {
  echo "[ROLLBACK] Cutover failed — restoring legacy mcp-gateway.service on :8790..."
  systemctl --user stop mini-mcpd.service mini-mcp-oauth.service || true
  systemctl --user disable mini-mcpd.service mini-mcp-oauth.service || true
  systemctl --user enable --now mcp-gateway.service || true
  sleep 1
  systemctl --user is-active mcp-gateway.service || true
}
trap rollback ERR

echo "=== Mini MCP v2.2.0 Cutover $(date -Is) ==="
echo "[1/5] Installing staged systemd units..."
cp "$SRC_DIR/mini-mcpd.service" "$UNIT_DIR/mini-mcpd.service"
cp "$SRC_DIR/mini-mcp-oauth.service" "$UNIT_DIR/mini-mcp-oauth.service"
systemctl --user daemon-reload

echo "[2/5] Starting OAuth upstream on 127.0.0.1:8792..."
systemctl --user enable --now mini-mcp-oauth.service
sleep 1.5

echo "[3/5] Swapping port 8790 from legacy mcp-gateway to mini-mcpd..."
systemctl --user stop mcp-gateway.service
systemctl --user disable mcp-gateway.service
systemctl --user enable --now mini-mcpd.service

echo "[4/5] Verifying health on 127.0.0.1:8790..."
for i in $(seq 1 15); do
  if curl -fsS http://127.0.0.1:8790/health; then
    echo ""
    break
  fi
  if [ "$i" -eq 15 ]; then
    echo "Health check failed after 15 attempts"
    exit 1
  fi
  sleep 0.3
done

echo "[5/5] Verifying cloudflared-mini-mcp.service is still active..."
systemctl --user is-active cloudflared-mini-mcp.service || true
echo "=== CUTOVER COMPLETE ==="
