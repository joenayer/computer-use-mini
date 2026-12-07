#!/usr/bin/env bash
# Instant (<2s) rollback from mini-mcpd back to legacy mcp-gateway on :8790
set -euo pipefail

systemctl --user stop mini-mcpd.service mini-mcp-oauth.service || true
systemctl --user disable mini-mcpd.service mini-mcp-oauth.service || true
systemctl --user enable --now mcp-gateway.service
sleep 1
systemctl --user is-active mcp-gateway.service
echo "Rollback to legacy mcp-gateway complete."
