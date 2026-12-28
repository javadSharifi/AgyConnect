#!/usr/bin/env bash
set -euo pipefail

# Embedded Ed25519 release signing public key (must match internal/config/version.go).
RELEASE_PUBKEY_B64="xido6+c1HoVCGzMNEN3Dpay61X3mEYrJZE0wR2+rU1g="
DEFAULT_REPO="javadSharifi/AgyConnect"
DEFAULT_VERSION="latest"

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

# Ignore AGY_REPO / AGY_VERSION overrides when run non-interactively via curl | bash.
if [ ! -t 0 ]; then
  if [ -n "${AGY_REPO:-}" ] && [ "$AGY_REPO" != "$DEFAULT_REPO" ]; then
    echo "Ignoring AGY_REPO override in piped (curl|bash) execution." >&2
  fi
  if [ -n "${AGY_VERSION:-}" ] && [ "$AGY_VERSION" != "$DEFAULT_VERSION" ]; then
    echo "Ignoring AGY_VERSION override in piped (curl|bash) execution." >&2
  fi
  AGY_REPO="$DEFAULT_REPO"
  AGY_VERSION="$DEFAULT_VERSION"
else
  AGY_REPO="${AGY_REPO:-$DEFAULT_REPO}"
  AGY_VERSION="${AGY_VERSION:-$DEFAULT_VERSION}"
fi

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
MANIFEST_KEY="${OS}/${ARCH}"
if [ "$AGY_VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${AGY_REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${AGY_REPO}/releases/download/${AGY_VERSION}"
fi

TMP_DIR="$(mktemp -d)"
TMP_DEST=""
APP_WAS_RUNNING=0
APP_BUNDLE=""
APP_BIN=""
cleanup() {
  local rc=$?
  rm -rf "$TMP_DIR"
  if [ -n "$TMP_DEST" ] && [ -e "$TMP_DEST" ]; then
    rm -f "$TMP_DEST"
  fi
  if [ "$rc" -ne 0 ] && [ "$APP_WAS_RUNNING" -eq 1 ] && [ -n "$APP_BUNDLE" ] && [ -d "$APP_BUNDLE" ]; then
    echo "Install failed (exit ${rc}); attempting to restart previous ${APP_BUNDLE}..." >&2
    open "$APP_BUNDLE" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

decode_b64() {
  if printf 'eA==' | base64 -d >/dev/null 2>&1; then
    base64 -d
  else
    base64 -D
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    echo "Neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

find_ed25519_openssl() {
  local cand ver
  for cand in "$(command -v openssl || true)" "/opt/homebrew/opt/openssl@3/bin/openssl" "/usr/local/opt/openssl@3/bin/openssl"; do
    [ -n "$cand" ] && [ -x "$cand" ] || continue
    ver="$("$cand" version 2>/dev/null || true)"
    case "$ver" in
      "OpenSSL "[3-9]*|"OpenSSL "[1-9][0-9]*) ;;
      *) continue ;;
    esac
    if "$cand" pkey -pubin -inform DER -in "${TMP_DIR}/pub.der" -out "${TMP_DIR}/pub.pem" >/dev/null 2>&1; then
      if "$cand" pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
        printf '%s' "$cand"
        return 0
      fi
    fi
  done
  return 1
}

verify_manifest_signature() {
  local manifest_file="$1"
  local sig_b64_file="$2"

  decode_b64 < "$sig_b64_file" > "${TMP_DIR}/manifest.sig.bin"
  printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > "${TMP_DIR}/pub.der"
  printf '%s' "$RELEASE_PUBKEY_B64" | decode_b64 >> "${TMP_DIR}/pub.der"

  local ossl
  if ossl="$(find_ed25519_openssl)"; then
    if ! "$ossl" pkeyutl -verify -pubin -inkey "${TMP_DIR}/pub.pem" -rawin -in "$manifest_file" -sigfile "${TMP_DIR}/manifest.sig.bin" >/dev/null 2>&1; then
      echo "ERROR: Ed25519 signature verification failed for release-manifest.json!" >&2
      exit 1
    fi
    return 0
  fi

  if command -v python3 >/dev/null 2>&1 && python3 -c "import cryptography.hazmat.primitives.asymmetric.ed25519" >/dev/null 2>&1; then
    if ! python3 - "$manifest_file" "${TMP_DIR}/manifest.sig.bin" "$RELEASE_PUBKEY_B64" <<'PY'
import base64, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
raw = open(sys.argv[1], "rb").read()
sig = open(sys.argv[2], "rb").read()
pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(sys.argv[3]))
pub.verify(sig, raw)
PY
    then
      echo "ERROR: Ed25519 signature verification failed for release-manifest.json!" >&2
      exit 1
    fi
    return 0
  fi

  if [ "${AGY_ALLOW_UNVERIFIED_MANIFEST:-0}" = "1" ]; then
    echo "WARNING: Proceeding without Ed25519 verification because AGY_ALLOW_UNVERIFIED_MANIFEST=1." >&2
    return 1
  fi

  echo "ERROR: Cannot verify Ed25519 signature on release-manifest.json (stock macOS LibreSSL lacks Ed25519)." >&2
  echo "Install OpenSSL 3 (e.g. 'brew install openssl@3') or download the DMG/archive directly from:" >&2
  echo "  https://github.com/${AGY_REPO}/releases" >&2
  exit 1
}

extract_manifest_sha256() {
  local manifest_file="$1"
  local key="$2"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("artifacts",{}).get(sys.argv[2],{}).get("sha256") or "").lower())' "$manifest_file" "$key"
  elif command -v jq >/dev/null 2>&1; then
    jq -r --arg k "$key" '.artifacts[$k].sha256 // "" | ascii_downcase' "$manifest_file"
  else
    awk -v k="\"${key}\"" '
      $0 ~ k { in_art=1; next }
      in_art && /"sha256"/ {
        gsub(/.*"sha256"[[:space:]]*:[[:space:]]*"/, "");
        gsub(/".*/, "");
        print tolower($0);
        exit
      }
      in_art && /\}/ { in_art=0 }
    ' "$manifest_file"
  fi
}

echo "Downloading ${ASSET} and signed manifest from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/release-manifest.json" -o "${TMP_DIR}/release-manifest.json"
curl -fsSL "${BASE_URL}/release-manifest.json.sig" -o "${TMP_DIR}/release-manifest.json.sig"

MANIFEST_VERIFIED=0
if verify_manifest_signature "${TMP_DIR}/release-manifest.json" "${TMP_DIR}/release-manifest.json.sig"; then
  MANIFEST_VERIFIED=1
  echo "Verified Ed25519 signature on release-manifest.json."
fi

EXPECTED="$(extract_manifest_sha256 "${TMP_DIR}/release-manifest.json" "$MANIFEST_KEY")"
if [[ ! "$EXPECTED" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Valid SHA-256 entry for ${MANIFEST_KEY} not found in release-manifest.json" >&2
  exit 1
fi

ACTUAL="$(sha256_file "${TMP_DIR}/${ASSET}")"
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "SHA-256 mismatch against release-manifest.json: expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi

# Cross-check checksums.txt when available as an additional consistency check.
if curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"; then
  CHK_EXPECTED="$(awk -v name="$ASSET" '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f); if (f == name) { print tolower($1); exit } }' "${TMP_DIR}/checksums.txt")"
  if [[ "$CHK_EXPECTED" =~ ^[0-9a-f]{64}$ ]] && [ "$CHK_EXPECTED" != "$ACTUAL" ]; then
    echo "SHA-256 mismatch against checksums.txt: expected ${CHK_EXPECTED}, got ${ACTUAL}" >&2
    exit 1
  fi
elif [ "$MANIFEST_VERIFIED" -eq 0 ]; then
  echo "ERROR: Neither verified manifest nor checksums.txt could be validated." >&2
  exit 1
fi

mkdir -p "$AGY_INSTALL_DIR"

# Stage into the target filesystem, keep a previous-version backup, and atomically rename.
install_atomic() {
  local src="$1"
  local dst="$2"
  local dst_dir backup
  dst_dir="$(dirname "$dst")"
  backup="${dst}.bak"
  TMP_DEST="$(mktemp "${dst_dir}/.agyconnect-install.XXXXXX")"
  cp -f "$src" "$TMP_DEST"
  chmod 0755 "$TMP_DEST"
  if [ "$OS" = "darwin" ]; then
    if command -v xattr >/dev/null 2>&1; then
      if xattr -p com.apple.quarantine "$TMP_DEST" >/dev/null 2>&1; then
        xattr -d com.apple.quarantine "$TMP_DEST"
      fi
    fi
    if command -v codesign >/dev/null 2>&1; then
      if ! codesign --force --sign - "$TMP_DEST"; then
        echo "ERROR: ad-hoc codesign failed for ${TMP_DEST}" >&2
        exit 1
      fi
    fi
  fi
  if [ -e "$dst" ]; then
    cp -f "$dst" "$backup"
  fi
  if ! mv -f "$TMP_DEST" "$dst"; then
    if [ -e "$backup" ]; then
      mv -f "$backup" "$dst"
    fi
    exit 1
  fi
  TMP_DEST=""
}

if [ "$OS" = "darwin" ]; then
  for candidate in "/Applications/AgyConnect.app" "${HOME}/Applications/AgyConnect.app"; do
    if [ -d "${candidate}/Contents/MacOS" ] && [ -w "${candidate}/Contents/MacOS" ]; then
      APP_BUNDLE="$candidate"
      break
    fi
  done
fi

if [ -n "$APP_BUNDLE" ]; then
  APP_BIN="${APP_BUNDLE}/Contents/MacOS/agyconnect"
  if pgrep -x agyconnect >/dev/null 2>&1; then
    APP_WAS_RUNNING=1
    pkill -x agyconnect || true
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
      pgrep -x agyconnect >/dev/null 2>&1 || break
      sleep 0.1
    done
  fi
  install_atomic "${TMP_DIR}/${ASSET}" "$APP_BIN"
  if command -v codesign >/dev/null 2>&1; then
    if ! codesign --force --deep --sign - "$APP_BUNDLE"; then
      echo "ERROR: ad-hoc codesign failed for ${APP_BUNDLE}; restoring backup" >&2
      if [ -e "${APP_BIN}.bak" ]; then
        mv -f "${APP_BIN}.bak" "$APP_BIN"
      fi
      exit 1
    fi
  fi
  rm -f "${AGY_INSTALL_DIR}/agyconnect"
  ln -sf "$APP_BIN" "${AGY_INSTALL_DIR}/agyconnect"
  rm -f "${HOME}/.config/agy-proxy/app.stamp"
  if ! "$APP_BIN" shim install >/dev/null; then
    echo "Warning: failed to install agy CLI shim (run 'agyconnect shim install' manually)." >&2
  fi
  APP_WAS_RUNNING=0
  echo "Updated ${APP_BUNDLE} and linked ${AGY_INSTALL_DIR}/agyconnect (previous binary saved as ${APP_BIN}.bak)"
else
  install_atomic "${TMP_DIR}/${ASSET}" "${AGY_INSTALL_DIR}/agyconnect"
  if ! "${AGY_INSTALL_DIR}/agyconnect" shim install >/dev/null; then
    echo "Warning: failed to install agy CLI shim (run 'agyconnect shim install' manually)." >&2
  fi
  echo "Installed agyconnect to ${AGY_INSTALL_DIR}/agyconnect (previous binary saved as ${AGY_INSTALL_DIR}/agyconnect.bak if upgraded)"
  if [ "$OS" = "linux" ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ] || [ -d "${HOME}/Desktop" ]; }; then
    if [ "$(id -u)" -eq 0 ]; then
      ICON_DIR="/usr/local/share/icons/hicolor/512x512/apps"
      DESKTOP_DIR="/usr/local/share/applications"
    else
      ICON_DIR="${HOME}/.local/share/icons/hicolor/512x512/apps"
      DESKTOP_DIR="${HOME}/.local/share/applications"
    fi
    mkdir -p "$ICON_DIR" "$DESKTOP_DIR"
    ICON_TMP="${TMP_DIR}/icon.png"
    ICON_REF="main"
    if [ "$AGY_VERSION" != "latest" ]; then
      ICON_REF="$AGY_VERSION"
    fi
    if curl -fsSL "https://raw.githubusercontent.com/${AGY_REPO}/${ICON_REF}/assets/icon.png" -o "$ICON_TMP" && [ "$(head -c 4 "$ICON_TMP" | od -An -tx1 | tr -d ' \n')" = "89504e47" ]; then
      cp -f "$ICON_TMP" "${ICON_DIR}/agyconnect.png"
    else
      echo "Warning: could not fetch verified PNG icon; skipping desktop icon update." >&2
    fi
    EXEC_PATH="$(CDPATH= cd -P -- "${AGY_INSTALL_DIR}" && desktop_exec_path "$PWD/agyconnect")"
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
    USER_DESKTOP=""
    if command -v xdg-user-dir >/dev/null 2>&1; then
      USER_DESKTOP="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
    fi
    if [ -z "$USER_DESKTOP" ] || [ "$USER_DESKTOP" = "$HOME" ]; then
      USER_DESKTOP="${HOME}/Desktop"
    fi
    if [ "$(id -u)" -ne 0 ] && [ -d "$USER_DESKTOP" ]; then
      if cp -f "${DESKTOP_DIR}/agyconnect.desktop" "${USER_DESKTOP}/agyconnect.desktop" &&
        chmod +x "${USER_DESKTOP}/agyconnect.desktop"; then
        if command -v gio >/dev/null 2>&1; then
          gio set "${USER_DESKTOP}/agyconnect.desktop" metadata::trusted true || echo "Warning: could not mark desktop shortcut trusted" >&2
        fi
      else
        echo "Warning: could not create an executable shortcut in ${USER_DESKTOP}" >&2
      fi
    fi
    echo "Application menu entry created at ${DESKTOP_DIR}/agyconnect.desktop"
  fi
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
