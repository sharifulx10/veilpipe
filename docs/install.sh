#!/bin/sh
set -eu

REPO="sharifulx10/veilpipe"
BIN="veilpipe"
INSTALL_DIR="${VEILPIPE_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64)   ASSET="x86_64-unknown-linux-musl.tar.gz" ;;
      aarch64|arm64)  ASSET="aarch64-unknown-linux-musl.tar.gz" ;;
      *)
        echo "Unsupported Linux architecture: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64)  ASSET="aarch64-apple-darwin.tar.gz" ;;
      *)
        echo "No prebuilt macOS binary for $ARCH. Build with: cargo install --git https://github.com/$REPO" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS. Download Windows binary from https://github.com/$REPO/releases" >&2
    exit 1
    ;;
esac

URL="https://github.com/$REPO/releases/latest/download/$ASSET"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading $BIN ($ASSET)..."
curl -fsSL "$URL" -o "$TMP_DIR/$ASSET"
tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"

mkdir -p "$INSTALL_DIR"
mv "$TMP_DIR/$BIN" "$INSTALL_DIR/$BIN"
chmod +x "$INSTALL_DIR/$BIN"

echo "Installed $BIN to $INSTALL_DIR/$BIN"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) "$INSTALL_DIR/$BIN" --version ;;
  *)
    echo "Add to your PATH: export PATH=\"$INSTALL_DIR:\$PATH\""
    "$INSTALL_DIR/$BIN" --version
    ;;
esac
