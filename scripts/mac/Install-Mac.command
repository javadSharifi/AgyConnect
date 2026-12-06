#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_SRC="${SCRIPT_DIR}/agyconnect"

if [ ! -f "$BIN_SRC" ]; then
  echo "Error: agyconnect binary not found next to Install-Mac.command"
  read -r -p "Press Enter to close..."
  exit 1
fi

echo "==> Removing macOS Gatekeeper quarantine attributes..."
xattr -cr "$SCRIPT_DIR" 2>/dev/null || true
chmod +x "$BIN_SRC"

if command -v codesign >/dev/null 2>&1; then
  echo "==> Applying ad-hoc signature..."
  codesign --force --deep --sign - "$BIN_SRC" 2>/dev/null || true
fi

# Install CLI binary to PATH
INSTALL_DIR="/usr/local/bin"
if [ ! -w "$INSTALL_DIR" ]; then
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
fi

cp -f "$BIN_SRC" "${INSTALL_DIR}/agyconnect"
chmod +x "${INSTALL_DIR}/agyconnect"
xattr -d com.apple.quarantine "${INSTALL_DIR}/agyconnect" 2>/dev/null || true
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "${INSTALL_DIR}/agyconnect" 2>/dev/null || true
fi

# Ensure ~/.local/bin is in PATH for zsh/bash if used
if [ "$INSTALL_DIR" = "${HOME}/.local/bin" ]; then
  for rc in "${HOME}/.zshrc" "${HOME}/.bash_profile"; do
    if [ -f "$rc" ] && ! grep -q '\.local/bin' "$rc"; then
      echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$rc"
    elif [ ! -f "$rc" ] && [ "$rc" = "${HOME}/.zshrc" ]; then
      echo 'export PATH="$HOME/.local/bin:$PATH"' > "$rc"
    fi
  done
fi

# Create ~/Applications/AgyConnect.app for one-click launch from Finder / Spotlight
APP_DIR="${HOME}/Applications/AgyConnect.app"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

cat > "${APP_DIR}/Contents/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>AgyConnect</string>
  <key>CFBundleIdentifier</key>
  <string>com.agyconnect.app</string>
  <key>CFBundleName</key>
  <string>AgyConnect</string>
  <key>CFBundleDisplayName</key>
  <string>AgyConnect</string>
  <key>CFBundleIconFile</key>
  <string>AgyConnect</string>
  <key>CFBundleVersion</key>
  <string>2.0.0</string>
  <key>CFBundleShortVersionString</key>
  <string>2.0.0</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
PLIST

cat > "${APP_DIR}/Contents/MacOS/AgyConnect" << LAUNCHER
#!/usr/bin/env bash
UI_URL="http://127.0.0.1:8990"

if curl -sf --max-time 1 "\${UI_URL}/" >/dev/null 2>&1; then
  open "\${UI_URL}"
  exit 0
fi

nohup "${INSTALL_DIR}/agyconnect" </dev/null >/dev/null 2>&1 &
for _ in {1..20}; do
  if curl -sf --max-time 1 "\${UI_URL}/" >/dev/null 2>&1; then
    exit 0
  fi
  sleep 0.25
done
open "\${UI_URL}"
LAUNCHER
chmod +x "${APP_DIR}/Contents/MacOS/AgyConnect"
if [ -f "${SCRIPT_DIR}/icon.icns" ]; then
  cp -f "${SCRIPT_DIR}/icon.icns" "${APP_DIR}/Contents/Resources/AgyConnect.icns"
fi
touch "$APP_DIR"
xattr -cr "$APP_DIR" 2>/dev/null || true
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP_DIR" 2>/dev/null || true
fi

echo ""
echo "Installed successfully!"
echo "  - CLI: ${INSTALL_DIR}/agyconnect"
echo "  - App: ${APP_DIR}"
echo ""
echo "Starting AgyConnect..."
open "$APP_DIR" 2>/dev/null || "${INSTALL_DIR}/agyconnect" &
sleep 1
