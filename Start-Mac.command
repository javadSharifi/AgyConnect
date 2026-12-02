#!/usr/bin/env bash
# Double-click on macOS to auto-install missing dependencies, sync AgyConnect,
# and open the Control Center.
cd "$(dirname "$0")" || exit 1
export AGY_KIT_DIR="$(pwd)"
export PATH="/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/Current/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

bash ./core/install.sh --no-launch || {
  printf '\nSetup failed / نصب با خطا مواجه شد. See agy-kit.log for details.\nPress Enter to close...\n'
  read -r _
  exit 1
}

PY=""
for cand in python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /usr/bin/python3; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>/dev/null; then
      PY="$(command -v "$cand")"
      break
    fi
  fi
done

PROXY_DIR="${AGY_PROXY_DIR:-$HOME/.config/agy-proxy}"
exec "${PY:-python3}" "$PROXY_DIR/agy_panel.py" "$@"
