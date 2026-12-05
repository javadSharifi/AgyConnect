#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="${SCRIPT_DIR}/agyconnect"

if [ ! -f "$BIN" ]; then
  echo "Error: agyconnect binary not found next to Start-Mac.command"
  read -r -p "Press Enter to close..."
  exit 1
fi

xattr -cr "$SCRIPT_DIR" 2>/dev/null || true
chmod +x "$BIN"
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$BIN" 2>/dev/null || true
fi

exec "$BIN"
