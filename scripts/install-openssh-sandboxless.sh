#!/usr/bin/env bash
set -euo pipefail

OPENSSH_VERSION="10.5p1"
OPENSSH_SHA256="d44d28a839ea9daf969cc69150fde59910b2b39361dad81a3bd6cbd19218db11"
OPENSSH_URL="https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
TOOLS_DIR="$REPO_ROOT/.tools"
PREFIX="$TOOLS_DIR/openssh"
MARKER="$PREFIX/.surfus-build"
BUILD_DIR="$TOOLS_DIR/openssh-build"

if [ "$(uname -s)" != "Darwin" ]; then
    echo "Skipping sandboxless OpenSSH build: not on macOS (using system/conda OpenSSH)."
    exit 0
fi

if [ -x "$PREFIX/bin/sshd" ] && [ -f "$MARKER" ] && [ "$(cat "$MARKER")" = "$OPENSSH_VERSION sandbox=no" ]; then
    echo "OpenSSH $OPENSSH_VERSION (sandbox disabled) already installed in $PREFIX"
    exit 0
fi

if ! command -v clang >/dev/null 2>&1 || ! command -v make >/dev/null 2>&1 || ! command -v xcrun >/dev/null 2>&1; then
    echo "Missing macOS build toolchain (clang, make and xcrun are required)." >&2
    echo "Install the Xcode Command Line Tools once with: xcode-select --install" >&2
    exit 1
fi

sdk_path="$(xcrun --show-sdk-path 2>/dev/null || true)"
if [ -z "$sdk_path" ] || [ ! -d "$sdk_path/usr/include" ]; then
    echo "macOS SDK headers were not found through xcrun." >&2
    echo "Install the Xcode Command Line Tools once with: xcode-select --install" >&2
    exit 1
fi

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR" "$PREFIX"

TARBALL="$BUILD_DIR/openssh-${OPENSSH_VERSION}.tar.gz"
echo "Downloading OpenSSH $OPENSSH_VERSION from $OPENSSH_URL"
curl -fL --retry 3 -o "$TARBALL" "$OPENSSH_URL"

actual_sha256="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"
if [ "$actual_sha256" != "$OPENSSH_SHA256" ]; then
    echo "SHA256 mismatch for $TARBALL: expected $OPENSSH_SHA256, got $actual_sha256" >&2
    exit 1
fi

tar -xzf "$TARBALL" -C "$BUILD_DIR"
SOURCE_DIR="$BUILD_DIR/openssh-${OPENSSH_VERSION}"

configure_args=(
    "--prefix=$PREFIX"
    "--bindir=$PREFIX/bin"
    "--sbindir=$PREFIX/bin"
    "--with-sandbox=no"
)

ssl_prefix=""
if [ -d /opt/homebrew/opt/openssl@3 ]; then
    ssl_prefix="/opt/homebrew/opt/openssl@3"
elif [ -d /usr/local/opt/openssl@3 ]; then
    ssl_prefix="/usr/local/opt/openssl@3"
elif command -v pkg-config >/dev/null 2>&1 && pkg-config --exists openssl 2>/dev/null; then
    ssl_prefix="$(pkg-config --variable=prefix openssl)"
fi
if [ -n "$ssl_prefix" ]; then
    configure_args+=("--with-ssl-dir=$ssl_prefix")
fi

echo "Configuring OpenSSH with sandbox disabled"
(
    cd "$SOURCE_DIR"
    ./configure "${configure_args[@]}" > "$BUILD_DIR/configure.log" 2>&1 || {
        tail -n 50 "$BUILD_DIR/configure.log" >&2
        exit 1
    }

    if grep -q '^#define SANDBOX_DARWIN 1' config.h; then
        echo "SANDBOX_DARWIN is defined; refusing to install sshd that calls sandbox_init." >&2
        exit 1
    fi
    if ! grep -q '^#define SANDBOX_NULL 1' config.h; then
        echo "SANDBOX_NULL is not defined; unexpected sandbox configuration." >&2
        exit 1
    fi

    jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
    make -j"$jobs" > "$BUILD_DIR/make.log" 2>&1 || {
        tail -n 50 "$BUILD_DIR/make.log" >&2
        exit 1
    }
    make install > "$BUILD_DIR/install.log" 2>&1 || {
        tail -n 50 "$BUILD_DIR/install.log" >&2
        exit 1
    }
)

printf '%s sandbox=no\n' "$OPENSSH_VERSION" > "$MARKER"
rm -rf "$BUILD_DIR"
echo "Installed OpenSSH $OPENSSH_VERSION (sandbox disabled) into $PREFIX"
"$PREFIX/bin/sshd" -V 2>&1 | head -n 1
