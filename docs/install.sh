#!/bin/sh
# Zero-prerequisite installer for tapy (https://github.com/UmairBaig8/tapy)
# Usage: curl -fsSL https://umairbaig8.github.io/tapy/install.sh | sh
set -eu

REPO="UmairBaig8/tapy"
INSTALL_DIR="${TAPY_INSTALL_DIR:-$HOME/.local/bin}"

say() {
  printf '%s\n' "$*"
}

err() {
  printf 'tapy install error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "required command '$1' not found"
}

need_cmd curl
need_cmd tar
need_cmd uname

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      x86_64)        TARGET="x86_64-apple-darwin" ;;
      *)             err "unsupported macOS architecture: $ARCH" ;;
    esac
    ;;
  Linux)
    case "$ARCH" in
      x86_64|amd64)  TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *)             err "unsupported Linux architecture: $ARCH" ;;
    esac
    ;;
  *)
    err "unsupported OS: $OS (build from source with: cargo install --git https://github.com/$REPO)"
    ;;
esac

if [ -n "${TAPY_VERSION:-}" ]; then
  TAG="$TAPY_VERSION"
else
  TAG="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
  [ -n "$TAG" ] || err "could not resolve latest release tag from GitHub"
fi

ARCHIVE="tapy-${TARGET}.tar.gz"
BASE_URL="https://github.com/$REPO/releases/download/$TAG"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

say "Installing tapy $TAG ($TARGET)..."
curl -fsSL "$BASE_URL/$ARCHIVE" -o "$TMP_DIR/$ARCHIVE"
curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"

EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1 }' "$TMP_DIR/SHA256SUMS.txt" | head -n 1)"
if [ -n "$EXPECTED" ]; then
  if command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "$TMP_DIR/$ARCHIVE" | awk '{print $1}')"
  elif command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "$TMP_DIR/$ARCHIVE" | awk '{print $1}')"
  else
    ACTUAL=""
  fi
  if [ -n "$ACTUAL" ] && [ "$ACTUAL" != "$EXPECTED" ]; then
    err "SHA-256 checksum mismatch for $ARCHIVE"
  fi
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR"
mv "$TMP_DIR/tapy" "$INSTALL_DIR/tapy"
chmod +x "$INSTALL_DIR/tapy"

say ""
say "✓ Installed tapy $TAG to $INSTALL_DIR/tapy"

case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    say ""
    say "Add $INSTALL_DIR to your PATH:"
    say "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

say ""
say "Get started:"
say "  tapy setup             # pick your AI brain (1 keypress)"
say "  tapy \"what is this project and how do I run it?\""
if [ "$OS" = "Darwin" ]; then
  say "  tapy dock              # launch macOS Menu Bar + ⌘⇧T floating sidecar"
  say "  tapy dock --autostart  # optional: auto-start Menu Bar on login"
fi
