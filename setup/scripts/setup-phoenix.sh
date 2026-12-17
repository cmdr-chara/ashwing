#!/usr/bin/env bash
set -euo pipefail

PATCHER_REPO="${PATCHER_REPO:-https://github.com/Vendicated/DiscordPhoenixPatcher.git}"
# Phoenix 2.0.101497 account-grant fix, pending upstream in PR #41.
PATCHER_REF="${PATCHER_REF:-834cb68f0fd95a581ef660f4f493f68240009ba9}"
PATCHER_DIR="${PATCHER_DIR:-$HOME/repos/DiscordPhoenixPatcher}"
OUTPUT_DIR="${OUTPUT_DIR:-$HOME/discord-phoenix}"
NODE_LOCAL_DIR="${NODE_LOCAL_DIR:-$HOME/.local/node24}"
NODE_VERSION="${NODE_VERSION:-24.13.1}"
MANIFEST_URL="https://updates.discord.com/distributions/phoenix/manifests/latest?platform=linux&arch=x64&channel=development"

FORCE=0
NO_EXPERIMENTS=0

while [ $# -gt 0 ]; do
    case "$1" in
        --force|-f)
            FORCE=1
            ;;
        --no-experiments)
            NO_EXPERIMENTS=1
            ;;
        --output)
            shift
            OUTPUT_DIR="$1"
            ;;
        -h|--help)
            cat <<'EOF'
Usage: setup-phoenix.sh [--force|-f] [--no-experiments] [--output PATH]

Clones Vendicated/DiscordPhoenixPatcher (shallow), ensures Node.js 24+ locally,
verifies the official Discord Phoenix Linux x64 manifest, and builds ~/discord-phoenix
without Sunbird or plugins.
EOF
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
    shift
done

ensure_node24() {
    if command -v node >/dev/null 2>&1; then
        local major
        major="$(node -p 'process.versions.node.split(".")[0]')"
        if [ "$major" -ge 24 ]; then
            echo "Using Node.js $(node -v) ($(command -v node))"
            return 0
        fi
    fi

    if [ -x "$NODE_LOCAL_DIR/bin/node" ]; then
        export PATH="$NODE_LOCAL_DIR/bin:$PATH"
        echo "Using local Node.js $(node -v) ($NODE_LOCAL_DIR/bin/node)"
        return 0
    fi

    echo "Installing Node.js v${NODE_VERSION} locally into $NODE_LOCAL_DIR..."
    local tmpdir tarball
    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' RETURN
    tarball="node-v${NODE_VERSION}-linux-x64.tar.xz"
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/${tarball}" -o "$tmpdir/$tarball"
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt" -o "$tmpdir/SHASUMS256.txt"
    (cd "$tmpdir" && grep " ${tarball}\$" SHASUMS256.txt | sha256sum -c -)
    mkdir -p "$NODE_LOCAL_DIR"
    tar -xJf "$tmpdir/$tarball" --strip-components=1 -C "$NODE_LOCAL_DIR"
    export PATH="$NODE_LOCAL_DIR/bin:$PATH"
    echo "Installed local Node.js $(node -v)"
}

ensure_patcher_repo() {
    mkdir -p "$(dirname "$PATCHER_DIR")"
    if [ ! -d "$PATCHER_DIR/.git" ]; then
        git clone --no-checkout --depth 1 "$PATCHER_REPO" "$PATCHER_DIR"
    fi
    git -C "$PATCHER_DIR" fetch --depth 1 origin "$PATCHER_REF"
    git -C "$PATCHER_DIR" checkout -q -f --detach FETCH_HEAD
    echo "DiscordPhoenixPatcher commit: $(git -C "$PATCHER_DIR" rev-parse HEAD)"
}

verify_manifest() {
    local manifest
    manifest="$(curl -fsSL "$MANIFEST_URL")"
    node -e '
        const data = JSON.parse(process.argv[1]);
        const full = data.full;
        const version = full.host_version.join(".");
        const url = new URL(full.url);
        const expectedPrefix = `/distro/phoenix/development/linux/x64/${version}/full.distro`;
        if (url.origin !== "https://development.dl2.discordapp.net" || url.pathname !== expectedPrefix) {
            throw new Error(`Unexpected package URL: ${full.url}`);
        }
        console.log(`Manifest version: ${version}`);
        console.log(`Package URL:      ${full.url}`);
        console.log(`Package SHA-256:  ${full.package_sha256}`);
        console.log(`Package size:     ${full.package_size} bytes`);
    ' "$manifest"
}

ensure_node24
ensure_patcher_repo
verify_manifest

patch_args=(scripts/patchDesktop.ts --platform linux --architecture x64 --output "$OUTPUT_DIR")
if [ "$FORCE" -eq 1 ]; then
    patch_args+=(--force)
fi
if [ "$NO_EXPERIMENTS" -eq 1 ]; then
    patch_args+=(--no-experiments)
fi

(cd "$PATCHER_DIR" && node "${patch_args[@]}")

echo "Patched binary SHA-256:"
sha256sum "$OUTPUT_DIR/bin/discord-phoenix"
