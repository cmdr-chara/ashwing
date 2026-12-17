#!/usr/bin/env bash
# Build macOS release assets and upload them to an existing or new GitHub release.
# Usage: scripts/release-macos.sh <version>
set -euo pipefail

VERSION="${1:?usage: release-macos.sh <version>}"
TAG="v${VERSION}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/target/release-assets/$TAG-macos"
rm -rf "$OUT"
mkdir -p "$OUT"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
    echo "release-macos.sh must run on Apple Silicon macOS" >&2
    exit 1
fi

stage() {
    local bin_src="$1" asset="$2"
    cp "$bin_src" "$OUT/$asset"
    (cd "$OUT" && shasum -a 256 "$asset" > "$asset.sha256")
}

cd "$ROOT"
cargo build --release -p phoenix-patcher-cli -p phoenix-mod-loader
stage target/release/phoenix-patcher phoenix-patcher-macos-aarch64
stage target/release/libphoenix_mod_loader.dylib libphoenix_mod_loader-macos-aarch64.dylib

ls -la "$OUT"

if command -v gh >/dev/null 2>&1; then
    if gh release view "$TAG" --repo cmdr-chara/phoenix-patcher >/dev/null 2>&1; then
        gh release upload "$TAG" "$OUT"/* --repo cmdr-chara/phoenix-patcher --clobber
    else
        gh release create "$TAG" "$OUT"/* \
            --repo cmdr-chara/phoenix-patcher \
            --title "$TAG" \
            --generate-notes \
            --target determination
    fi
else
    echo "gh CLI not found; assets are in $OUT" >&2
fi
