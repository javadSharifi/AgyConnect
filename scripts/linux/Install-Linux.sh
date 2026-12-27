#!/usr/bin/env bash
set -euo pipefail

# Escape the Desktop Entry string layer and the quoted Exec argument.
desktop_exec_path() {
  local path="$1"
  path="${path//\\/\\\\\\\\}"
  path="${path//\"/\\\\\"}"
  path="${path//\`/\\\\\`}"
  path="${path//\$/\\\\\$}"
  path="${path//%/%%}"
  path="${path//$'\n'/\\n}"
  path="${path//$'\r'/\\r}"
  path="${path//$'\t'/\\t}"
  printf '"%s"' "$path"
}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_SRC="${SCRIPT_DIR}/agyconnect"

if [ ! -f "$BIN_SRC" ]; then
  echo "Error: agyconnect binary not found next to Install-Linux.sh" >&2
  exit 1
fi

INSTALL_DIR="${HOME}/.local/bin"
DEST_BIN="${INSTALL_DIR}/agyconnect"
BACKUP_BIN="${DEST_BIN}.bak"
mkdir -p "$INSTALL_DIR"

TMP_DEST=""
WAS_RUNNING=0
cleanup() {
  if [ -n "$TMP_DEST" ] && [ -e "$TMP_DEST" ]; then
    rm -f "$TMP_DEST"
  fi
}
on_err() {
  local rc=$?
  if [ -e "$BACKUP_BIN" ] && [ ! -e "$DEST_BIN" ]; then
    mv -f "$BACKUP_BIN" "$DEST_BIN" || true
  fi
  if [ "$WAS_RUNNING" -eq 1 ] && [ -x "$DEST_BIN" ]; then
    nohup "$DEST_BIN" >/dev/null 2>&1 &
  fi
  exit "$rc"
}
trap cleanup EXIT
trap on_err ERR

# Gracefully stop any running instance before replacing the binary atomically.
if pgrep -x agyconnect >/dev/null 2>&1; then
  WAS_RUNNING=1
  pkill -x agyconnect || true
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    pgrep -x agyconnect >/dev/null 2>&1 || break
    sleep 0.1
  done
fi

# Atomic install on the same filesystem with previous-version backup and rollback.
TMP_DEST="$(mktemp "${INSTALL_DIR}/.agyconnect-install.XXXXXX")"
cp -f "$BIN_SRC" "$TMP_DEST"
chmod 0755 "$TMP_DEST"
if [ -e "$DEST_BIN" ]; then
  cp -f "$DEST_BIN" "$BACKUP_BIN"
fi
mv -f "$TMP_DEST" "$DEST_BIN"
TMP_DEST=""
WAS_RUNNING=0

# Ensure ~/.local/bin is in PATH for bash/zsh/profile
for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
  if [ -f "$rc" ] && ! grep -q '\.local/bin' "$rc"; then
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$rc"
  fi
done

# Install application icon
ICON_DIR="${HOME}/.local/share/icons/hicolor/512x512/apps"
mkdir -p "$ICON_DIR"
if [ -f "${SCRIPT_DIR}/icon.png" ]; then
  cp -f "${SCRIPT_DIR}/icon.png" "${ICON_DIR}/agyconnect.png"
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" || echo "Warning: gtk-update-icon-cache failed" >&2
  fi
fi

# Create desktop entry so AgyConnect can be launched from app menu
DESKTOP_DIR="${HOME}/.local/share/applications"
mkdir -p "$DESKTOP_DIR"
EXEC_PATH="$(CDPATH= cd -P -- "${INSTALL_DIR}" && desktop_exec_path "$PWD/agyconnect")"
cat > "${DESKTOP_DIR}/agyconnect.desktop" << DESKTOP
[Desktop Entry]
Type=Application
Name=AgyConnect
Comment=Selective MITM Proxy, Built-in VPN & Account Switcher
Exec=${EXEC_PATH}
Icon=agyconnect
Terminal=false
Categories=Network;Utility;
StartupNotify=false
DESKTOP
chmod +x "${DESKTOP_DIR}/agyconnect.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$DESKTOP_DIR" || echo "Warning: update-desktop-database failed" >&2
fi

# Also place a shortcut on the user's Desktop if a Desktop directory exists
USER_DESKTOP=""
if command -v xdg-user-dir >/dev/null 2>&1; then
  USER_DESKTOP="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
fi
if [ -z "$USER_DESKTOP" ] || [ "$USER_DESKTOP" = "$HOME" ]; then
  USER_DESKTOP="${HOME}/Desktop"
fi
if [ -d "$USER_DESKTOP" ]; then
  if cp -f "${DESKTOP_DIR}/agyconnect.desktop" "${USER_DESKTOP}/agyconnect.desktop" &&
    chmod +x "${USER_DESKTOP}/agyconnect.desktop"; then
    if command -v gio >/dev/null 2>&1; then
      gio set "${USER_DESKTOP}/agyconnect.desktop" metadata::trusted true || echo "Warning: could not mark desktop shortcut trusted" >&2
    fi
    echo "Desktop shortcut created at ${USER_DESKTOP}/agyconnect.desktop"
  else
    echo "Warning: could not create an executable shortcut in ${USER_DESKTOP}" >&2
  fi
fi

echo "Installed AgyConnect to ${DEST_BIN}"
if ! "${DEST_BIN}" shim install >/dev/null; then
  echo "Warning: failed to install agy CLI shim (run '${DEST_BIN} shim install' manually)." >&2
fi
echo "Application menu entry created at ${DESKTOP_DIR}/agyconnect.desktop"

if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
  echo "Starting AgyConnect Web UI..."
  nohup "${DEST_BIN}" >/dev/null 2>&1 &
  sleep 1
else
  echo "Headless environment detected. Run: ${DEST_BIN} up"
fi
