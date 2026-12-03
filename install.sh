#!/bin/sh
# One-line installer for shellveil prebuilt binaries (Linux x86_64 musl/gnu, macOS arm64/x86_64)
# Usage: curl -fsSL https://raw.githubusercontent.com/F0Rextasy/shellveil/main/install.sh | sh
set -eu

REPO="F0Rextasy/shellveil"
VERSION="${SHELLVEIL_VERSION:-v0.3.0}"
INSTALL_DIR="${SHELLVEIL_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64)
        # Prefer static musl binary for maximum distro portability (Alpine, Debian, Ubuntu, Fedora)
        TARGET="x86_64-unknown-linux-musl"
        ;;
      *)
        echo "error: unsupported Linux architecture '$ARCH' (build from source with 'cargo install shellveil')" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64)
        TARGET="aarch64-apple-darwin"
        ;;
      x86_64|amd64)
        TARGET="x86_64-apple-darwin"
        ;;
      *)
        echo "error: unsupported macOS architecture '$ARCH'" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "error: unsupported OS '$OS' (on Windows, use 'cargo install shellveil', 'cargo binstall shellveil', or Scoop)" >&2
    exit 1
    ;;
esac

ARCHIVE="shellveil-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
URL="${BASE_URL}/${ARCHIVE}"
SUMS_URL="${BASE_URL}/SHA256SUMS.txt"

TMPDIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMPDIR"
}
trap cleanup EXIT INT TERM

echo "Downloading shellveil ${VERSION} (${TARGET})..."
curl -fsSL "$URL" -o "${TMPDIR}/${ARCHIVE}"

if curl -fsSL "$SUMS_URL" -o "${TMPDIR}/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED="$(grep "  ${ARCHIVE}\$" "${TMPDIR}/SHA256SUMS.txt" | awk '{print $1}' || true)"
  if [ -n "$EXPECTED" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      ACTUAL="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{print $1}')"
    else
      ACTUAL=""
    fi
    if [ -n "$ACTUAL" ] && [ "$ACTUAL" != "$EXPECTED" ]; then
      echo "error: SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED}, got ${ACTUAL})" >&2
      exit 1
    fi
    if [ -n "$ACTUAL" ]; then
      echo "Verified SHA-256 checksum."
    fi
  fi
fi

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "${TMPDIR}"
mkdir -p "$INSTALL_DIR"
install -m 755 "${TMPDIR}/shellveil" "${INSTALL_DIR}/shellveil"

echo "Installed shellveil ${VERSION} to ${INSTALL_DIR}/shellveil"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
