#!/bin/sh
# Install the latest static derecho binary from https://dl.derecho.dev (or GitHub Releases).
# Usage:
#   curl -fsSL https://dl.derecho.dev/install.sh | sh
#   DERECHO_VERSION=v0.3.1 INSTALL_DIR="$HOME/.local/bin" sh install.sh
set -eu

BASE_HOST="${DERECHO_BASE_URL:-https://dl.derecho.dev}"
SOURCE="${DERECHO_SOURCE:-r2}"
REPO="${DERECHO_REPO:-derecho-dev/derecho}"
VERSION="${DERECHO_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
MINISIGN_PUBKEY="RWT8dXA4/njl9tHs0BOVi3HDSI5IJFrBwfCBg0quA3GS5VR5T6JPi5h5"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}/${ARCH}" in
  Linux/x86_64|Linux/amd64)
    ARTIFACT="derecho-linux-x86_64-musl"
    ;;
  Darwin/arm64|Darwin/aarch64)
    ARTIFACT="derecho-darwin-aarch64"
    ;;
  *)
    echo "error: unsupported platform ${OS}/${ARCH} (prebuilt binaries: Linux x86_64 musl, macOS arm64)" >&2
    exit 1
    ;;
esac

if [ "$SOURCE" = "github" ]; then
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi
else
  if [ "$VERSION" = "latest" ]; then
    VERSION="$(curl -fsSL "${BASE_HOST}/manifest.json" | sed -n 's/.*"stable"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "$VERSION" ]; then
      echo "error: failed to resolve latest stable version from ${BASE_HOST}/manifest.json" >&2
      exit 1
    fi
  fi
  BASE_URL="${BASE_HOST}/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARTIFACT} (${VERSION}) from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${ARTIFACT}" -o "${TMP_DIR}/${ARTIFACT}"
curl -fsSL "${BASE_URL}/${ARTIFACT}.sha256" -o "${TMP_DIR}/${ARTIFACT}.sha256"

echo "Verifying SHA-256 checksum..."
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && sha256sum -c "${ARTIFACT}.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && shasum -a 256 -c "${ARTIFACT}.sha256")
elif [ "${DERECHO_SKIP_CHECKSUM:-0}" = "1" ]; then
  echo "warning: sha256sum/shasum not found; DERECHO_SKIP_CHECKSUM=1 set, skipping checksum check" >&2
else
  echo "error: sha256sum or shasum is required to verify download integrity (set DERECHO_SKIP_CHECKSUM=1 to override)" >&2
  exit 1
fi

if command -v minisign >/dev/null 2>&1; then
  echo "Verifying minisign signature..."
  curl -fsSL "${BASE_URL}/${ARTIFACT}.minisig" -o "${TMP_DIR}/${ARTIFACT}.minisig"
  minisign -Vm "${TMP_DIR}/${ARTIFACT}" -P "$MINISIGN_PUBKEY" -x "${TMP_DIR}/${ARTIFACT}.minisig"
fi

mkdir -p "$INSTALL_DIR" 2>/dev/null || sudo mkdir -p "$INSTALL_DIR"
if [ -w "$INSTALL_DIR" ]; then
  install -m 755 "${TMP_DIR}/${ARTIFACT}" "${INSTALL_DIR}/derecho"
else
  sudo install -m 755 "${TMP_DIR}/${ARTIFACT}" "${INSTALL_DIR}/derecho"
fi

echo "Installed derecho -> ${INSTALL_DIR}/derecho"
"${INSTALL_DIR}/derecho" --version
