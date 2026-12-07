#!/usr/bin/env bash
set -euo pipefail

AGY_REPO="${AGY_REPO:-javadSharifi/AgyConnect}"
AGY_VERSION="${AGY_VERSION:-latest}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
  darwin|linux) ;;
  *) echo "Unsupported OS: $OS (use Windows .exe release directly)" >&2; exit 1 ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [ -z "${AGY_INSTALL_DIR:-}" ]; then
  if [ "$(id -u)" -eq 0 ]; then
    AGY_INSTALL_DIR="/usr/local/bin"
  else
    AGY_INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

ASSET="agyconnect-${OS}-${ARCH}"
if [ "$AGY_VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${AGY_REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${AGY_REPO}/releases/download/${AGY_VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED="$(awk -v name="$ASSET" '{ f=$2; sub(/^(\*|\.\/)+/, "", f); if (f == name) { print $1; exit } }' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED" ]; then
  echo "Checksum entry for ${ASSET} not found in checksums.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "Neither sha256sum nor shasum found" >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "SHA-256 mismatch: expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi

mkdir -p "$AGY_INSTALL_DIR"
chmod +x "${TMP_DIR}/${ASSET}"
if [ "$OS" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "${TMP_DIR}/${ASSET}" >/dev/null 2>&1 || true
fi
if [ "$OS" = "darwin" ] && [ -d "/Applications/AgyConnect.app/Contents/MacOS" ] && [ -w "/Applications/AgyConnect.app/Contents/MacOS" ]; then
  APP_BIN="/Applications/AgyConnect.app/Contents/MacOS/agyconnect"
  mv -f "${TMP_DIR}/${ASSET}" "$APP_BIN"
  if command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - "$APP_BIN" >/dev/null 2>&1 || true
  fi
  rm -f "${AGY_INSTALL_DIR}/agyconnect"
  ln -sf "$APP_BIN" "${AGY_INSTALL_DIR}/agyconnect"
  rm -f "${HOME}/.config/agy-proxy/app.stamp"
  echo "Updated /Applications/AgyConnect.app and linked ${AGY_INSTALL_DIR}/agyconnect"
else
  mv -f "${TMP_DIR}/${ASSET}" "${AGY_INSTALL_DIR}/agyconnect"
  if [ "$OS" = "darwin" ] && command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - "${AGY_INSTALL_DIR}/agyconnect" >/dev/null 2>&1 || true
  fi
  echo "Installed agyconnect to ${AGY_INSTALL_DIR}/agyconnect"
fi
case ":${PATH}:" in
  *":${AGY_INSTALL_DIR}:"*) ;;
  *) echo "Note: Add ${AGY_INSTALL_DIR} to your PATH: export PATH=\"${AGY_INSTALL_DIR}:\$PATH\"" ;;
esac
if [ "$OS" = "linux" ] && [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ]; then
  echo "Next: agyconnect up && agyconnect exec -- agy"
else
  echo "Next: agyconnect"
fi
