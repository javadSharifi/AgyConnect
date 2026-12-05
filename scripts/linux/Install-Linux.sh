#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_SRC="${SCRIPT_DIR}/agyconnect"

if [ ! -f "$BIN_SRC" ]; then
  echo "Error: agyconnect binary not found next to Install-Linux.sh" >&2
  exit 1
fi

INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "$INSTALL_DIR"
cp -f "$BIN_SRC" "${INSTALL_DIR}/agyconnect"
chmod +x "${INSTALL_DIR}/agyconnect"

# Create desktop entry so AgyConnect can be launched with one click from app menu
DESKTOP_DIR="${HOME}/.local/share/applications"
mkdir -p "$DESKTOP_DIR"
cat > "${DESKTOP_DIR}/agyconnect.desktop" << DESKTOP
[Desktop Entry]
Type=Application
Name=AgyConnect
Comment=Selective MITM Proxy, Built-in VPN & Account Switcher
Exec=${INSTALL_DIR}/agyconnect
Terminal=false
Categories=Network;Utility;
StartupNotify=false
DESKTOP
chmod +x "${DESKTOP_DIR}/agyconnect.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DESKTOP_DIR" 2>/dev/null || true
fi

echo "Installed AgyConnect to ${INSTALL_DIR}/agyconnect"
echo "Desktop shortcut created at ${DESKTOP_DIR}/agyconnect.desktop"

if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
  echo "Starting AgyConnect Web UI..."
  nohup "${INSTALL_DIR}/agyconnect" >/dev/null 2>&1 &
  sleep 1
else
  echo "Headless environment detected. Run: ${INSTALL_DIR}/agyconnect up"
fi
