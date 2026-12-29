#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

cargo build --locked --release --target wasm32-unknown-unknown

VERSION="$(node -p "require('./pack.json').version")"
PKG_DIR="dist/pkg"
ZIP_NAME="scnet-lite-agent2api-${VERSION}-wasm32-unknown-unknown.zip"

mkdir -p dist
cp target/wasm32-unknown-unknown/release/scnet.wasm dist/scnet.wasm
rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR/assets" "$PKG_DIR/licenses"
cp pack.json wasm.json "$PKG_DIR/"
cp dist/scnet.wasm "$PKG_DIR/"
cp assets/* "$PKG_DIR/assets/"
cp LICENSE THIRD_PARTY_NOTICES.md "$PKG_DIR/"
cp licenses/* "$PKG_DIR/licenses/"
rm -f "dist/$ZIP_NAME"
(cd "$PKG_DIR" && zip -qr "../$ZIP_NAME" .)
(cd dist && sha256sum "$ZIP_NAME" > "${ZIP_NAME}.sha256")
echo "built dist/$ZIP_NAME"
