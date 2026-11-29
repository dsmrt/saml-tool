#!/bin/sh
# Install the saml-tool CLI from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/dsmrt/saml-tool/main/scripts/install.sh | sh
#
# Environment variables:
#   SAML_TOOL_VERSION      Release to install, e.g. v0.1.0 (default: latest)
#   SAML_TOOL_INSTALL_DIR  Where to put the binary (default: ~/.local/bin)
set -eu

REPO="dsmrt/saml-tool"
VERSION="${SAML_TOOL_VERSION:-latest}"
INSTALL_DIR="${SAML_TOOL_INSTALL_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' is required but not installed"; }

need curl
need tar
need uname

# --- Detect platform ---------------------------------------------------------
os="$(uname -s)"
arch="$(uname -m)"

case "$os" in
  Darwin) os="darwin" ;;
  Linux) os="linux" ;;
  MINGW* | MSYS* | CYGWIN*)
    die "on Windows, download saml-tool-windows-x64.zip from https://github.com/$REPO/releases" ;;
  *) die "unsupported OS: $os" ;;
esac

case "$arch" in
  x86_64 | amd64) arch="x64" ;;
  arm64 | aarch64) arch="arm64" ;;
  *) die "unsupported architecture: $arch" ;;
esac

# An x64 shell under Rosetta on Apple Silicon should still get the native binary.
if [ "$os" = "darwin" ] && [ "$arch" = "x64" ] &&
  [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
  arch="arm64"
fi

# Alpine and other musl-based distros need the musl build.
libc=""
if [ "$os" = "linux" ]; then
  if [ -f /etc/alpine-release ] || ldd --version 2>&1 | grep -qi musl; then
    libc="-musl"
  fi
fi

asset="saml-tool-${os}-${arch}${libc}.tar.gz"

if [ "$VERSION" = "latest" ]; then
  base_url="https://github.com/$REPO/releases/latest/download"
else
  case "$VERSION" in v*) ;; *) VERSION="v$VERSION" ;; esac
  base_url="https://github.com/$REPO/releases/download/$VERSION"
fi

# --- Download and verify -----------------------------------------------------
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading $asset ($VERSION)..."
curl -fSL --progress-bar -o "$tmp/$asset" "$base_url/$asset" ||
  die "download failed: $base_url/$asset"
curl -fsSL -o "$tmp/checksums.txt" "$base_url/checksums.txt" ||
  die "could not download checksums.txt"

expected="$(grep " $asset\$" "$tmp/checksums.txt" | cut -d' ' -f1)"
[ -n "$expected" ] || die "no checksum listed for $asset"

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$tmp/$asset" | cut -d' ' -f1)"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "$tmp/$asset" | cut -d' ' -f1)"
else
  die "need sha256sum or shasum to verify the download"
fi
[ "$expected" = "$actual" ] || die "checksum mismatch for $asset (expected $expected, got $actual)"

# --- Install -----------------------------------------------------------------
tar -xzf "$tmp/$asset" -C "$tmp"
mkdir -p "$INSTALL_DIR"
mv "$tmp/saml-tool" "$INSTALL_DIR/saml-tool"
chmod +x "$INSTALL_DIR/saml-tool"

say "Installed saml-tool $("$INSTALL_DIR/saml-tool" --version) to $INSTALL_DIR/saml-tool"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) say "Run 'saml-tool --help' to get started." ;;
  *)
    say ""
    say "$INSTALL_DIR is not on your PATH. Add it by putting this in your shell profile:"
    say "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac
