#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="${SCRIPT_DIR}/agyconnect"

if [ ! -f "$BIN" ]; then
  echo "Error: agyconnect binary not found next to Start-Linux.sh" >&2
  exit 1
fi

chmod +x "$BIN"
exec "$BIN"
