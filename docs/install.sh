#!/bin/sh
set -eu

REPO="sharifulx10/veilpipe"
BIN="veilpipe"
VERSION="${VEILPIPE_VERSION:-}"
INSTALL_DIR="${VEILPIPE_INSTALL_DIR:-$HOME/.local/bin}"

for cmd in curl tar uname mktemp; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required tool '$cmd' not found in PATH." >&2
    exit 1
  fi
done

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64)   ASSET="x86_64-unknown-linux-musl.tar.gz" ;;
      aarch64|arm64)  ASSET="aarch64-unknown-linux-musl.tar.gz" ;;
      *)
        echo "Unsupported Linux architecture: $ARCH" >&2
        echo "Build from source instead: cargo install --git https://github.com/$REPO" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      arm64|aarch64)  ASSET="aarch64-apple-darwin.tar.gz" ;;
      *)
        echo "No prebuilt macOS binary for $ARCH." >&2
        echo "Install from source with Cargo: cargo install --git https://github.com/$REPO" >&2
        exit 1
        ;;
    esac
    ;;
  MINGW*|MSYS*|CYGWIN*)
    echo "Windows detected. Download the Windows x64 zip from:" >&2
    echo "  https://github.com/$REPO/releases/latest/download/x86_64-pc-windows-msvc.zip" >&2
    exit 1
    ;;
  *)
    echo "Unsupported OS: $OS. See https://github.com/$REPO/releases/latest" >&2
    exit 1
    ;;
esac

if [ -n "$VERSION" ]; then
  URL="https://github.com/$REPO/releases/download/$VERSION/$ASSET"
  LABEL="$VERSION"
else
  URL="https://github.com/$REPO/releases/latest/download/$ASSET"
  LABEL="latest"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

echo "Downloading $BIN ($LABEL: $ASSET)..."
if ! curl -fsSL "$URL" -o "$TMP_DIR/$ASSET"; then
  echo "Download failed for $URL." >&2
  echo "Fallback: cargo install --git https://github.com/$REPO" >&2
  exit 1
fi

tar -xzf "$TMP_DIR/$ASSET" -C "$TMP_DIR"
if [ ! -f "$TMP_DIR/$BIN" ]; then
  echo "Error: archive did not contain expected '$BIN' binary." >&2
  exit 1
fi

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
