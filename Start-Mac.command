#!/usr/bin/env bash
# Double-click on macOS to auto-install missing dependencies, sync AgyConnect,
# and open the Control Center.
cd "$(dirname "$0")" || exit 1
export AGY_KIT_DIR="$(pwd)"
export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

bash ./core/install.sh --no-launch || {
  printf '\nSetup failed. See agy-kit.log for details.\nPress Enter to close...\n'
  read -r _
  exit 1
}

PROXY_DIR="${AGY_PROXY_DIR:-$HOME/.config/agy-proxy}"
PY=""
for cand in "$PROXY_DIR/python/bin/python3" /opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 python3 /usr/bin/python3; do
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

exec "${PY:-python3}" "$PROXY_DIR/agy_panel.py" "$@"
