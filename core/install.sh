#!/usr/bin/env bash
# Cross-platform installer for macOS and Linux (invoked by Start-Mac.command / Start-Linux.sh).
# - Checks & auto-installs Python 3.8+ and OpenSSL if missing
# - Copies core Python modules to ~/.config/agy-proxy/
# - Creates native app/desktop shortcuts & background auto-attach services
set -u

CORE_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(dirname "$CORE_DIR")"
if [ ! -f "$CORE_DIR/agy_proxy.py" ] && [ -f "$ROOT_DIR/core/agy_proxy.py" ]; then
  CORE_DIR="$ROOT_DIR/core"
fi
PROXY_DIR="${AGY_PROXY_DIR:-$HOME/.config/agy-proxy}"
mkdir -p "$PROXY_DIR" >/dev/null 2>&1 || true
KIT_LOG="$ROOT_DIR/agy-kit.log"
PROXY_LOG="$PROXY_DIR/agy-kit.log"
if [ ! -w "$ROOT_DIR" ]; then
  KIT_LOG="$PROXY_LOG"
fi

NO_LAUNCH=0
for arg in "$@"; do
  case "$arg" in
    --no-launch) NO_LAUNCH=1 ;;
  esac
done

log_line() {
  local level="$1"
  local en_msg="$2"
  local stamp
  stamp="$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo 'now')"
  printf '[%s] [%s] [install.sh] %s\n' "$stamp" "$level" "$en_msg" >> "$KIT_LOG" 2>/dev/null || true
  if [ "$PROXY_LOG" != "$KIT_LOG" ]; then
    printf '[%s] [%s] [install.sh] %s\n' "$stamp" "$level" "$en_msg" >> "$PROXY_LOG" 2>/dev/null || true
  fi
}

run_logged() {
  local desc="$1"
  shift
  local tmp_err
  tmp_err="$(mktemp /tmp/agy_inst.XXXXXX 2>/dev/null || echo /tmp/agy_inst.err)"
  if "$@" 2>"$tmp_err"; then
    rm -f "$tmp_err"
    return 0
  else
    local rc=$?
    local err_txt=""
    if [ -s "$tmp_err" ]; then
      err_txt="$(tail -n 15 "$tmp_err" | tr '\r' ' ')"
    fi
    rm -f "$tmp_err"
    log_line "ERROR" "$desc failed (exit $rc): $err_txt"
    return "$rc"
  fi
}

show_error() {
  local title="$1"
  local en_msg="$2"
  log_line "ERROR" "$title: $en_msg"
  printf '\n[ERROR] %s\n%s\n' "$title" "$en_msg" >&2
  printf '\nLog file: %s\n\n' "$KIT_LOG" >&2

  local alert_body="$en_msg\n\nLog: $KIT_LOG"
  if [ "$(uname -s)" = "Darwin" ] && command -v osascript >/dev/null 2>&1; then
    osascript -e "display alert \"$title\" message \"$alert_body\" as critical" >/dev/null 2>&1 || true
  elif command -v zenity >/dev/null 2>&1; then
    zenity --error --title="$title" --text="$alert_body" --width=480 >/dev/null 2>&1 || true
  elif command -v kdialog >/dev/null 2>&1; then
    kdialog --error "$alert_body" --title "$title" >/dev/null 2>&1 || true
  fi
}

export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

find_python() {
  local cand
  local is_darwin=0
  [ "$(uname -s)" = "Darwin" ] && is_darwin=1
  for cand in \
    "$PROXY_DIR/python/bin/python3" \
    "$CORE_DIR/python/bin/python3" \
    "$ROOT_DIR/python/bin/python3" \
    /opt/homebrew/bin/python3 \
    /usr/local/bin/python3 \
    /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
    python3 \
    /usr/bin/python3; do
    if [ -x "$cand" ] || command -v "$cand" >/dev/null 2>&1; then
      local resolved
      resolved="$(command -v "$cand" 2>/dev/null || printf '%s' "$cand")"
      # Avoid triggering the macOS Xcode Command Line Tools GUI popup on /usr/bin/python3 stub.
      if [ "$is_darwin" -eq 1 ] && [ "$resolved" = "/usr/bin/python3" ]; then
        xcode-select -p >/dev/null 2>&1 || continue
      fi
      if "$resolved" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>/dev/null; then
        printf '%s\n' "$resolved"
        return 0
      fi
    fi
  done
  return 1
}

run_priv() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    return 1
  fi
}

install_linux_pkg() {
  local pkgs=("$@")
  if command -v apt-get >/dev/null 2>&1; then
    run_logged "apt-get update" run_priv apt-get update && run_logged "apt-get install ${pkgs[*]}" run_priv apt-get install -y "${pkgs[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    run_logged "dnf install ${pkgs[*]}" run_priv dnf install -y "${pkgs[@]}"
  elif command -v yum >/dev/null 2>&1; then
    run_logged "yum install ${pkgs[*]}" run_priv yum install -y "${pkgs[@]}"
  elif command -v pacman >/dev/null 2>&1; then
    run_logged "pacman install ${pkgs[*]}" run_priv pacman -Sy --noconfirm "${pkgs[@]}"
  elif command -v zypper >/dev/null 2>&1; then
    run_logged "zypper install ${pkgs[*]}" run_priv zypper install -y "${pkgs[@]}"
  elif command -v apk >/dev/null 2>&1; then
    run_logged "apk add ${pkgs[*]}" run_priv apk add --no-cache "${pkgs[@]}"
  else
    log_line "ERROR" "No supported Linux package manager found (apt/dnf/yum/pacman/zypper/apk)."
    return 1
  fi
}

install_portable_python() {
  local os_name arch target_triple url tmp_tgz
  os_name="$(uname -s)"
  arch="$(uname -m)"

  case "$os_name:$arch" in
    Darwin:arm64|Darwin:aarch64) target_triple="aarch64-apple-darwin" ;;
    Darwin:x86_64)               target_triple="x86_64-apple-darwin" ;;
    Linux:x86_64|Linux:amd64)    target_triple="x86_64-unknown-linux-gnu" ;;
    Linux:aarch64|Linux:arm64)   target_triple="aarch64-unknown-linux-gnu" ;;
    *)
      log_line "WARN" "Unsupported platform for portable Python: $os_name/$arch"
      return 1
      ;;
  esac

  # Skip musl-based Linux (e.g., Alpine) for gnu builds
  if [ "$os_name" = "Linux" ] && { ls /lib/ld-musl-*.so.* >/dev/null 2>&1 || ldd --version 2>&1 | grep -qi musl; }; then
    log_line "INFO" "musl libc detected; skipping gnu portable Python."
    return 1
  fi

  local tag="20261201"
  local py_ver="3.12.16"
  local filename="cpython-${py_ver}%2B${tag}-${target_triple}-install_only_stripped.tar.gz"
  url="https://github.com/astral-sh/python-build-standalone/releases/download/${tag}/${filename}"
  tmp_tgz="/tmp/agy-portable-python-$$.tar.gz"

  if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
    log_line "WARN" "curl or tar missing; cannot download portable Python."
    return 1
  fi

  printf '[*] Downloading portable Python %s (%s) — no system install or sudo needed...\n' "$py_ver" "$target_triple"
  log_line "INFO" "Downloading portable Python from $url"
  if ! run_logged "curl portable python" curl -fSL --connect-timeout 15 --max-time 300 "$url" -o "$tmp_tgz"; then
    rm -f "$tmp_tgz"
    return 1
  fi

  mkdir -p "$PROXY_DIR"
  rm -rf "$PROXY_DIR/python.tmp"
  mkdir -p "$PROXY_DIR/python.tmp"
  if ! run_logged "extract portable python" tar -xzf "$tmp_tgz" -C "$PROXY_DIR/python.tmp"; then
    rm -rf "$tmp_tgz" "$PROXY_DIR/python.tmp"
    return 1
  fi
  rm -f "$tmp_tgz"

  if [ -x "$PROXY_DIR/python.tmp/python/bin/python3" ]; then
    rm -rf "$PROXY_DIR/python"
    mv "$PROXY_DIR/python.tmp/python" "$PROXY_DIR/python"
    rm -rf "$PROXY_DIR/python.tmp"
    if [ "$os_name" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
      xattr -cr "$PROXY_DIR/python" >/dev/null 2>&1 || true
    fi
    if "$PROXY_DIR/python/bin/python3" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>/dev/null; then
      log_line "INFO" "Portable Python ready at $PROXY_DIR/python/bin/python3"
      return 0
    fi
  fi

  rm -rf "$PROXY_DIR/python.tmp"
  return 1
}

install_python_auto() {
  local os_name
  os_name="$(uname -s)"
  printf '[*] Python 3.8+ not found. Setting up portable Python (no system install required)...\n'
  log_line "INFO" "Python 3.8+ missing; attempting portable Python setup on $os_name."

  if install_portable_python; then
    return 0
  fi

  if [ "$os_name" = "Darwin" ]; then
    if command -v brew >/dev/null 2>&1; then
      printf '[*] Falling back to Homebrew Python 3...\n'
      run_logged "brew install python3" brew install python3 && return 0
    fi
    return 1
  fi

  # Linux fallback via system package manager
  if command -v pacman >/dev/null 2>&1; then
    install_linux_pkg python openssl
  else
    install_linux_pkg python3 openssl
  fi
}

install_openssl_auto() {
  local os_name
  os_name="$(uname -s)"
  printf '[*] OpenSSL not found. Attempting automatic installation...\n'
  log_line "INFO" "OpenSSL missing; starting automatic installation on $os_name."
  if [ "$os_name" = "Darwin" ]; then
    if command -v brew >/dev/null 2>&1; then
      run_logged "brew install openssl@3" brew install openssl@3 && return 0
    fi
    return 1
  fi
  install_linux_pkg openssl
}

PYTHON_BIN=""
if ! PYTHON_BIN="$(find_python)"; then
  install_python_auto || true
  PYTHON_BIN="$(find_python || true)"
fi

if [ -z "$PYTHON_BIN" ]; then
  if [ "$(uname -s)" = "Darwin" ]; then
    show_error "Python 3.8+ is required" \
      "Automatic Python installation did not complete.\n1. Install Python 3 via Homebrew (brew install python3) or https://www.python.org/downloads/\n2. Run Start-Mac.command again."
  else
    show_error "Python 3.8+ is required" \
      "Automatic Python installation did not complete.\nInstall Python 3 using your package manager (e.g. sudo apt install python3 openssl) and run Start-Linux.sh again."
  fi
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  install_openssl_auto || true
  if ! command -v openssl >/dev/null 2>&1; then
    show_error "OpenSSL is required" \
      "OpenSSL could not be installed automatically. Please install 'openssl' via your package manager and run again."
    exit 1
  fi
fi

if [ ! -f "$CORE_DIR/agy_proxy.py" ] || [ ! -f "$CORE_DIR/agy_launcher.py" ]; then
  show_error "Missing kit files" \
    "agy_proxy.py or agy_launcher.py was not found under $CORE_DIR. Extract the entire AgyConnect folder and try again."
  exit 1
fi

mkdir -p "$PROXY_DIR"
for bundled_py in "$CORE_DIR/python" "$ROOT_DIR/python"; do
  if [ -x "$bundled_py/bin/python3" ] && [ ! -x "$PROXY_DIR/python/bin/python3" ]; then
    cp -R "$bundled_py" "$PROXY_DIR/python"
    if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
      xattr -cr "$PROXY_DIR/python" >/dev/null 2>&1 || true
    fi
    if [ -x "$PROXY_DIR/python/bin/python3" ]; then
      PYTHON_BIN="$PROXY_DIR/python/bin/python3"
    fi
    break
  fi
done
_extract_ver() {
  [ -f "$1" ] || return 0
  sed -n 's/^[[:space:]]*VERSION[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -n 1
}

SRC_VER="$(_extract_ver "$CORE_DIR/agy_version.py")"
DST_VER="$(_extract_ver "$PROXY_DIR/agy_version.py")"
ALL_CORE_PRESENT=1
for req in agy_proxy.py agy_launcher.py agy_accounts.py agy_panel.py agy_tui.py agy_checker.py agy_browser_region.py agy_version.py agy_vpn.py; do
  if [ -f "$CORE_DIR/$req" ] && [ ! -f "$PROXY_DIR/$req" ]; then
    ALL_CORE_PRESENT=0
    break
  fi
done
VERSION_MATCHES=0
if [ -n "$SRC_VER" ] && [ "$SRC_VER" = "$DST_VER" ] && [ "$ALL_CORE_PRESENT" -eq 1 ]; then
  VERSION_MATCHES=1
fi

if [ "$VERSION_MATCHES" -eq 0 ]; then
  cp "$CORE_DIR/agy_proxy.py" "$PROXY_DIR/agy_proxy.py"
  cp "$CORE_DIR/agy_launcher.py" "$PROXY_DIR/agy_launcher.py"
  chmod +x "$PROXY_DIR/agy_proxy.py" "$PROXY_DIR/agy_launcher.py"
  for extra in agy_accounts.py agy_panel.py agy_tui.py agy_checker.py agy_browser_region.py agy_version.py agy_vpn.py; do
    if [ -f "$CORE_DIR/$extra" ]; then
      cp "$CORE_DIR/$extra" "$PROXY_DIR/$extra"
      chmod +x "$PROXY_DIR/$extra"
    fi
  done
fi

if [ -d "$CORE_DIR/vendor" ] && { [ "$VERSION_MATCHES" -eq 0 ] || [ ! -d "$PROXY_DIR/vendor" ]; }; then
  rm -rf "$PROXY_DIR/vendor"
  cp -R "$CORE_DIR/vendor" "$PROXY_DIR/vendor"
fi

PANEL_PY="$PYTHON_BIN"

if [ -n "$ROOT_DIR" ] && [ -d "$ROOT_DIR" ]; then
  printf '%s\n' "$ROOT_DIR" > "$PROXY_DIR/kit_dir.txt"
fi

if [ -f "$ROOT_DIR/configs.txt" ] && [ ! -f "$PROXY_DIR/configs.txt" ]; then
  cp "$ROOT_DIR/configs.txt" "$PROXY_DIR/configs.txt"
fi

if [ -f "$PROXY_DIR/agy_panel.py" ]; then
  mkdir -p "$HOME/.local/bin"
  cat > "$HOME/.local/bin/agy-panel" <<PANELWRAP
#!/usr/bin/env bash
exec "$PANEL_PY" "$PROXY_DIR/agy_panel.py" "\$@"
PANELWRAP
  chmod +x "$HOME/.local/bin/agy-panel"
fi

OS_NAME="$(uname -s)"

if [ "$OS_NAME" = "Darwin" ]; then
  APP_DEST="/Applications/Antigravity (Proxy).app"
  if [ ! -w "/Applications" ]; then
    mkdir -p "$HOME/Applications"
    APP_DEST="$HOME/Applications/AgyConnect.app"
  fi
  rm -rf "$APP_DEST" "$HOME/Applications/Antigravity (Proxy).app"
  mkdir -p "$APP_DEST/Contents/MacOS" "$APP_DEST/Contents/Resources"

  cat > "$APP_DEST/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>AgyConnect</string>
  <key>CFBundleDisplayName</key>
  <string>AgyConnect</string>
  <key>CFBundleIdentifier</key>
  <string>com.agy-proxy.launcher</string>
  <key>CFBundleVersion</key>
  <string>1.0</string>
  <key>CFBundleExecutable</key>
  <string>AntigravityProxy</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleIconFile</key>
  <string>app.icns</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
PLIST

  cat > "$APP_DEST/Contents/MacOS/AntigravityProxy" <<'WRAPPER'
#!/usr/bin/env bash
set -u
export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
PROXY_DIR="${AGY_PROXY_DIR:-$HOME/.config/agy-proxy}"
LAUNCHER="$PROXY_DIR/agy_launcher.py"
PY=""
for cand in \
  "$PROXY_DIR/python/bin/python3" \
  /opt/homebrew/bin/python3 \
  /usr/local/bin/python3 \
  /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
  python3 \
  /usr/bin/python3; do
  if [ -x "$cand" ] || command -v "$cand" >/dev/null 2>&1; then
    resolved="$(command -v "$cand" 2>/dev/null || printf '%s' "$cand")"
    if [ "$resolved" = "/usr/bin/python3" ]; then
      xcode-select -p >/dev/null 2>&1 || continue
    fi
    if "$resolved" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>/dev/null; then
      PY="$resolved"
      break
    fi
  fi
done
if [ -z "$PY" ]; then
  osascript -e 'display alert "Python 3 not found" message "Problem: python3 is missing.\n\nHow to fix:\nRun Start-Mac.command to set up portable Python automatically." as critical' >/dev/null 2>&1 || true
  exit 1
fi
exec "$PY" "$LAUNCHER" "$@"
WRAPPER
  chmod +x "$APP_DEST/Contents/MacOS/AntigravityProxy"

  for agy_app in "/Applications/Antigravity.app" "$HOME/Applications/Antigravity.app"; do
    if [ -d "$agy_app/Contents/Resources" ]; then
      icns="$(find "$agy_app/Contents/Resources" -maxdepth 1 -name '*.icns' | head -n 1)"
      if [ -n "${icns:-}" ] && [ -f "$icns" ]; then
        cp "$icns" "$APP_DEST/Contents/Resources/app.icns"
        break
      fi
    fi
  done

  mkdir -p "$HOME/Library/LaunchAgents"
  PROXY_PLIST="$HOME/Library/LaunchAgents/com.agy-proxy.plist"
  if [ -f "$CORE_DIR/com.agy-proxy.plist" ] && [ ! -f "$PROXY_PLIST.disabled" ]; then
    sed "s|/usr/bin/env python3|\"$PYTHON_BIN\"|g" "$CORE_DIR/com.agy-proxy.plist" > "$PROXY_PLIST"
    launchctl bootout "gui/$(id -u)/com.agy-proxy" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$(id -u)" "$PROXY_PLIST" >/dev/null 2>&1 || true
  fi

  WATCH_PLIST="$HOME/Library/LaunchAgents/com.agy-proxy.watchdog.plist"
  if [ ! -f "$WATCH_PLIST.disabled" ]; then
    cat > "$WATCH_PLIST" <<WATCHPLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.agy-proxy.watchdog</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
    <key>ProgramArguments</key>
    <array>
        <string>$PYTHON_BIN</string>
        <string>$PROXY_DIR/agy_launcher.py</string>
        <string>--watch</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>3</integer>
</dict>
</plist>
WATCHPLIST
    launchctl bootout "gui/$(id -u)/com.agy-proxy.watchdog" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$(id -u)" "$WATCH_PLIST" >/dev/null 2>&1 || true
  fi

elif [ "$OS_NAME" = "Linux" ]; then
  APPS_DIR="$HOME/.local/share/applications"
  mkdir -p "$APPS_DIR"
  ICON_PATH=""
  for cand in /usr/share/icons/hicolor/256x256/apps/antigravity.png \
              /usr/share/pixmaps/antigravity.png \
              /opt/Antigravity/resources/app/icon.png; do
    if [ -f "$cand" ]; then
      ICON_PATH="$cand"
      break
    fi
  done

  DESKTOP_FILE="$APPS_DIR/antigravity-proxy.desktop"
  cat > "$DESKTOP_FILE" <<DESKTOP
[Desktop Entry]
Type=Application
Name=AgyConnect
Comment=Launch Antigravity through AgyConnect (1-click)
Exec="$PYTHON_BIN" "$PROXY_DIR/agy_launcher.py"
${ICON_PATH:+Icon=$ICON_PATH}
Terminal=false
Categories=Development;IDE;
Actions=Doctor;

[Desktop Action Doctor]
Name=Run AgyConnect Diagnostics
Exec="$PYTHON_BIN" "$PROXY_DIR/agy_launcher.py" --doctor
DESKTOP
  chmod +x "$DESKTOP_FILE"

  PANEL_DESKTOP="$APPS_DIR/agyconnect-panel.desktop"
  cat > "$PANEL_DESKTOP" <<PANELDESKTOP
[Desktop Entry]
Version=1.0
Type=Application
Name=AgyConnect Control Center
Comment=Manage AgyConnect proxy, accounts, and V2Ray checker
Exec="$PANEL_PY" "$PROXY_DIR/agy_panel.py"
Icon=${ICON_PATH:-utilities-terminal}
Terminal=true
Categories=Development;Network;
StartupNotify=true
PANELDESKTOP
  chmod +x "$PANEL_DESKTOP"

  if [ -f "$CORE_DIR/agy-proxy.service" ] && command -v systemctl >/dev/null 2>&1; then
    SYSTEMD_DIR="$HOME/.config/systemd/user"
    mkdir -p "$SYSTEMD_DIR"
    PROXY_SVC="$SYSTEMD_DIR/agy-proxy.service"
    WATCH_SVC="$SYSTEMD_DIR/agy-proxy-watch.service"
    PROXY_WAS_DISABLED=0
    WATCH_WAS_DISABLED=0
    if [ -f "$PROXY_SVC.disabled" ] || { [ -f "$PROXY_SVC" ] && [ "$(systemctl --user is-enabled agy-proxy.service 2>/dev/null || true)" = "disabled" ]; }; then
      PROXY_WAS_DISABLED=1
    fi
    if [ -f "$WATCH_SVC.disabled" ] || { [ -f "$WATCH_SVC" ] && [ "$(systemctl --user is-enabled agy-proxy-watch.service 2>/dev/null || true)" = "disabled" ]; }; then
      WATCH_WAS_DISABLED=1
    fi
    sed "s|/usr/bin/env python3|\"$PYTHON_BIN\"|g" "$CORE_DIR/agy-proxy.service" > "$PROXY_SVC"
    cat > "$WATCH_SVC" <<WATCHSVC
[Unit]
Description=Antigravity auto-attach proxy watcher
After=default.target

[Service]
Type=simple
ExecStart="$PYTHON_BIN" "$PROXY_DIR/agy_launcher.py" --watch
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
WATCHSVC
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    if [ "$PROXY_WAS_DISABLED" -eq 0 ]; then
      systemctl --user enable --now agy-proxy.service >/dev/null 2>&1 || true
    fi
    if [ "$WATCH_WAS_DISABLED" -eq 0 ]; then
      systemctl --user enable --now agy-proxy-watch.service >/dev/null 2>&1 || true
    fi
  fi

  if [ -f "/usr/share/applications/antigravity.desktop" ]; then
    cp "$DESKTOP_FILE" "$APPS_DIR/antigravity.desktop"
    chmod +x "$APPS_DIR/antigravity.desktop"
  fi
fi
