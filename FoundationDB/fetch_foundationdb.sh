#!/usr/bin/env bash
set -euo pipefail

# Downloads and extracts the open-source Apple FoundationDB runtime
# (Apache License 2.0) into FoundationDB/{lib,bin,include} so it ships
# directly with Heartstrings.

FDB_VERSION="${FDB_VERSION:-7.3.69}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS="$(uname -s)"
ARCH="$(uname -m)"

mkdir -p "$SCRIPT_DIR/lib" "$SCRIPT_DIR/bin" "$SCRIPT_DIR/include/foundationdb"

if [[ "$OS" == "Darwin" ]]; then
    if [[ "$ARCH" == "arm64" ]]; then
        PKG_NAME="FoundationDB-${FDB_VERSION}_arm64.pkg"
    else
        PKG_NAME="FoundationDB-${FDB_VERSION}_x86_64.pkg"
    fi
    URL="https://github.com/apple/foundationdb/releases/download/${FDB_VERSION}/${PKG_NAME}"
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT

    echo "Downloading Apple FoundationDB ${FDB_VERSION} (${ARCH})..."
    curl -fSL -o "$TMP_DIR/$PKG_NAME" "$URL"
    pkgutil --expand "$TMP_DIR/$PKG_NAME" "$TMP_DIR/expanded"
    mkdir -p "$TMP_DIR/clients" "$TMP_DIR/server"
    tar -xzf "$TMP_DIR/expanded/FoundationDB-clients.pkg/Payload" -C "$TMP_DIR/clients"
    tar -xzf "$TMP_DIR/expanded/FoundationDB-server.pkg/Payload" -C "$TMP_DIR/server"

    cp "$TMP_DIR/clients/usr/local/lib/libfdb_c.dylib" "$SCRIPT_DIR/lib/"
    cp "$TMP_DIR/clients/usr/local/bin/fdbcli" "$SCRIPT_DIR/bin/"
    cp "$TMP_DIR/server/usr/local/libexec/fdbserver" "$SCRIPT_DIR/bin/"
    cp "$TMP_DIR/server/usr/local/libexec/fdbmonitor" "$SCRIPT_DIR/bin/"
    cp "$TMP_DIR/clients/usr/local/include/foundationdb/"* "$SCRIPT_DIR/include/foundationdb/"
    echo "Bundled FoundationDB ${FDB_VERSION} into $SCRIPT_DIR"
elif [[ "$OS" == "Linux" ]]; then
    if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
        LIB_NAME="libfdb_c.aarch64.so"
    else
        LIB_NAME="libfdb_c.x86_64.so"
    fi
    URL="https://github.com/apple/foundationdb/releases/download/${FDB_VERSION}/${LIB_NAME}"
    echo "Downloading Apple FoundationDB C client ${FDB_VERSION} (${ARCH})..."
    curl -fSL -o "$SCRIPT_DIR/lib/libfdb_c.so" "$URL"
    chmod +x "$SCRIPT_DIR/lib/libfdb_c.so"
    echo "Bundled libfdb_c.so into $SCRIPT_DIR/lib/libfdb_c.so"
else
    echo "Unsupported OS: $OS" >&2
    exit 1
fi
