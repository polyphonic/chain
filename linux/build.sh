#!/bin/sh
# Build one Rust host for both interactive use and MCP over stdio.
set -eu
cd "$(dirname "$0")/.."
target=${1:-$(rustc +1.89.0 -vV | sed -n 's/^host: //p')}
case "$target" in
    x86_64-unknown-linux-gnu) platform=linux-x64 ;;
    aarch64-unknown-linux-gnu) platform=linux-arm64 ;;
    *) echo "Build Chain on x86-64 or ARM64 Linux with glibc, or set LINUX_TARGET and a cross-linker." >&2; exit 1 ;;
esac

OPENTUI_LIB_DIR=$(sh scripts/opentui-native.sh "$platform")
export OPENTUI_LIB_DIR
cargo +1.89.0 build --locked --release --target "$target" --target-dir target -p chain-tui
mkdir -p dist/linux/licenses/opentui
cp LICENSE core/THIRD_PARTY_NOTICES.md dist/linux/licenses/
cp "$OPENTUI_LIB_DIR"/LICENSE* "$OPENTUI_LIB_DIR"/FFMPEG-SOURCE.md \
    "$OPENTUI_LIB_DIR"/AUTHORS-LIBWEBP "$OPENTUI_LIB_DIR"/PATENTS-LIBWEBP \
    dist/linux/licenses/opentui/
install -m 755 "target/$target/release/chain-tui" dist/linux/chain
echo "Built dist/linux/chain ($target)"
