#!/usr/bin/env bash
# Launch Antigravity.app through the local agy-proxy (strips ineligibleTiers).
# The app is a single Electron process: env must be injected at launch, so an
# already-running instance is quit first (pass --keep to abort instead).
set -u

APP="Antigravity"
BID="com.google.antigravity"
HOST=127.0.0.1
PORT="${AGY_PROXY_PORT:-8899}"
DIR="${AGY_PROXY_DIR:-$HOME/.config/agy-proxy}"
SCRIPT="$(cd "$(dirname "$0")" && pwd)/agy_proxy.py"
CA="$DIR/ca/ca.pem"
BUNDLE="$DIR/ca/ca-bundle.pem"
LOG="$DIR/proxy.log"

if [ ! -f "$SCRIPT" ]; then SCRIPT="$DIR/agy_proxy.py"; fi
if [ ! -f "$SCRIPT" ]; then echo "agy-proxy: agy_proxy.py not found" >&2; exit 1; fi

healthy() {
  curl -fsS -m 1 "http://$HOST:$PORT/_agy_proxy_health" >/dev/null 2>&1
}

PY_BIN="$DIR/python/bin/python3"
[ -x "$PY_BIN" ] || PY_BIN="python3"

if ! healthy; then
  mkdir -p "$DIR"
  nohup "$PY_BIN" "$SCRIPT" --port "$PORT" >>"$LOG" 2>&1 </dev/null &
  for _ in $(seq 1 40); do healthy && break; sleep 0.15; done
  healthy || { echo "agy-proxy: failed to start on $HOST:$PORT" >&2; tail -n 5 "$LOG" >&2; exit 1; }
  echo "agy-proxy: started on $HOST:$PORT"
else
  echo "agy-proxy: already running on $HOST:$PORT"
fi

[ -s "$CA" ] || { echo "agy-proxy: missing CA at $CA" >&2; exit 1; }
CERT_FILE="$CA"
[ -s "$BUNDLE" ] && CERT_FILE="$BUNDLE"

if pgrep -x "$APP" >/dev/null 2>&1; then
  if [ "${1:-}" = "--keep" ]; then
    echo "Antigravity is running without the proxy; quit it and rerun." >&2
    exit 1
  fi
  echo "Antigravity running: quitting to relaunch with proxy env"
  osascript -e "tell application \"$APP\" to quit" >/dev/null 2>&1 || true
  for _ in $(seq 1 40); do pgrep -x "$APP" >/dev/null 2>&1 || break; sleep 0.25; done
  pkill -x "$APP" 2>/dev/null || true
fi

PROXY="http://$HOST:$PORT"
exec open -b "$BID" \
  --env "HTTPS_PROXY=$PROXY" \
  --env "https_proxy=$PROXY" \
  --env "HTTP_PROXY=$PROXY" \
  --env "http_proxy=$PROXY" \
  --env "SSL_CERT_FILE=$CERT_FILE" \
  --env "NODE_EXTRA_CA_CERTS=$CA" \
  --env "AGY_CA_CERT=$CA" \
  --env "AGY_PROXY_ATTACHED=1" \
  --env "AG_LS_PROXY="
