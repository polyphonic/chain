#!/bin/sh
# Print the directory Cargo should link. Keep the release's license notices alongside the library.
set -eu
version=0.9.17
platform=${1:-}
if [ -z "$platform" ]; then
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) platform=darwin-arm64 ;;
        Darwin-*) echo 'Chain for Mac requires Apple silicon.' >&2; exit 1 ;;
        Linux-x86_64) platform=linux-x64 ;;
        Linux-aarch64) platform=linux-arm64 ;;
        *) echo 'Specify the OpenTUI native release platform.' >&2; exit 1 ;;
    esac
    case "$platform" in linux-*) if ldd --version 2>&1 | grep -qi musl; then platform="$platform-musl"; fi ;; esac
fi
case "$platform" in
    darwin-arm64) exec python3 "$(dirname "$0")/opentui_macos.py" ;;
    # Only the notice generator needs the upstream bundle's license files.
    darwin-arm64-notices)
        platform=darwin-arm64
        hash=aabc662a451a102f143e726516de762c59f76625b5ca0bff530b31e30c49c5d9 ;;
    linux-arm64) hash=67849b3d9486bc63e0c9713cf1df270b9f4f907c11dffe5541dc4ccd0f94811b ;;
    linux-x64) hash=1b0b60821192abe843acba8559d453c62ddfbdf11680c2cbdf6d34290039fb19 ;;
    linux-arm64-musl) hash=60516000d133586318a06e31b87ce46f45a0d9766aed0966d445d928618a9722 ;;
    linux-x64-musl) hash=82db21eb5ee3acd8d0f39bcd159d6410e5b7a27fd016a2cf233f16ee2d0e4930 ;;
    *) echo 'Unknown release platform.' >&2; exit 1 ;;
esac
cache="$(cd "$(dirname "$0")/.." && pwd)/Artifacts/opentui/$version"
dest="$cache/$platform"
if [ ! -f "$dest/libopentui.a" ]; then
    mkdir -p "$cache"
    tmp=$(mktemp -d "$cache/download.XXXXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    curl --fail --silent --show-error --location --proto '=https' \
        "https://github.com/anomalyco/opentui/releases/download/v$version/opentui-native-v$version-$platform.zip" -o "$tmp/native.zip"
    (cd "$tmp" && printf '%s  native.zip\n' "$hash" | shasum -a 256 -c - >&2 && unzip -q native.zip -d lib)
    # Rename into place atomically. Concurrent builders may finish first.
    python3 - "$tmp/lib" "$dest" <<'PY'
import os, sys
try:
    os.rename(sys.argv[1], sys.argv[2])
except OSError:
    if not os.path.isfile(os.path.join(sys.argv[2], "libopentui.a")):
        raise
PY
fi
printf '%s\n' "$dest"
