#!/usr/bin/env bash
# Build release assets and publish a GitHub release for phoenix-patcher.
#
# Usage: scripts/release.sh <version>   e.g. scripts/release.sh 0.2.0
#
# Asset names must match crates/updater/src/lib.rs `release_file_name`:
#   phoenix-patcher-<os>-<arch>[.exe]
#   libphoenix_mod_loader-<os>-<arch>.so|.dll|.dylib
# plus a `<asset>.sha256` sidecar (`<hex>  <name>`) for each.
#
# Linux assets build natively, Windows assets cross-compile with
# x86_64-pc-windows-gnu. macOS assets must be built on a Mac with the same
# layout and uploaded to the same release (see docs/updater.md).
set -euo pipefail

VERSION="${1:?usage: release.sh <version>}"
TAG="v${VERSION}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/target/release-assets/$TAG"
rm -rf "$OUT"
mkdir -p "$OUT"

stage() {
    local bin_src="$1" asset="$2"
    cp "$bin_src" "$OUT/$asset"
    (cd "$OUT" && sha256sum "$asset" > "$asset.sha256")
}

cd "$ROOT"

echo "== linux x86_64 =="
cargo build --release -p phoenix-patcher-cli -p phoenix-mod-loader
stage target/release/phoenix-patcher phoenix-patcher-linux-x86_64
stage target/release/libphoenix_mod_loader.so libphoenix_mod_loader-linux-x86_64.so

echo "== windows x86_64 =="
cargo build --release -p phoenix-patcher-cli -p phoenix-mod-loader --target x86_64-pc-windows-gnu
stage target/x86_64-pc-windows-gnu/release/phoenix-patcher.exe phoenix-patcher-windows-x86_64.exe
stage target/x86_64-pc-windows-gnu/release/phoenix_mod_loader.dll libphoenix_mod_loader-windows-x86_64.dll

ls -la "$OUT"

if command -v gh >/dev/null 2>&1; then
    echo "== publishing $TAG =="
    gh release create "$TAG" "$OUT"/* \
        --repo cmdr-chara/phoenix-patcher \
        --title "$TAG" \
        --generate-notes \
        --target determination
else
    echo "gh CLI not found; assets are in $OUT - upload them to release $TAG manually"
fi
