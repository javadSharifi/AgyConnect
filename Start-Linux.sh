#!/usr/bin/env bash
# Single launcher for Linux: auto-installs missing dependencies (Python 3 / OpenSSL),
# syncs AgyConnect, and opens the Control Center.
SCRIPT_PATH="$(readlink -f "$0" 2>/dev/null || printf '%s' "$0")"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"

if [ ! -t 0 ] && [ ! -t 1 ] && [ -z "${AGY_IN_TERM:-}" ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
  export AGY_IN_TERM=1
  for term in x-terminal-emulator gnome-terminal konsole xfce4-terminal mate-terminal kitty alacritty xterm; do
    if command -v "$term" >/dev/null 2>&1; then
      case "$term" in
        gnome-terminal) exec "$term" -- bash "$SCRIPT_PATH" "$@" ;;
        *) exec "$term" -e bash "$SCRIPT_PATH" "$@" ;;
      esac
    fi
  done
fi

cd "$SCRIPT_DIR" || exit 1
export AGY_KIT_DIR="$SCRIPT_DIR"
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

bash ./core/install.sh --no-launch || {
  printf '\nSetup failed / نصب با خطا مواجه شد. See agy-kit.log for details.\nPress Enter to close...\n'
  read -r _
  exit 1
}

PY=""
for cand in python3 /usr/local/bin/python3 /usr/bin/python3; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>/dev/null; then
      PY="$(command -v "$cand")"
      break
    fi
  fi
done

PROXY_DIR="${AGY_PROXY_DIR:-$HOME/.config/agy-proxy}"
exec "${PY:-python3}" "$PROXY_DIR/agy_panel.py" "$@"
