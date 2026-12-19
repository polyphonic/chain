#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=${1:-dist/Codes}
helper=${2:-dist/Chain.app}
python3 scripts/verify-bundle.py "$helper"
for binary in chain chain-terminal; do
    path="$helper/Contents/MacOS/$binary"
    for arch in arm64 x86_64; do
        xcrun lipo "$path" -verify_arch "$arch"
    done
    codesign --verify --strict --all-architectures -R '=anchor apple generic and certificate leaf[subject.OU] = "492532F47M" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists' "$path"
done
app="$out/Chain Codes.app"
test ! -e "$app" || { echo "Choose a new output folder." >&2; exit 1; }
mkdir -p "$out"
work=$(mktemp -d "$out/.codes.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
bundle="$work/Chain Codes.app"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Helpers" "$bundle/Contents/Resources/Notices/rust"
ditto "$helper" "$bundle/Contents/Helpers/Chain.app"
cp Codes/Resources/*.png "$bundle/Contents/Resources/"
cp LICENSE NOTICE THIRD_PARTY_NOTICES.txt "$bundle/Contents/Resources/Notices/"
cp rust/THIRD_PARTY_NOTICES.md "$bundle/Contents/Resources/Notices/rust/"
cp Codes/Info.plist "$bundle/Contents/Info.plist"
xcrun actool --compile "$bundle/Contents/Resources" --platform macosx --target-device mac \
    --minimum-deployment-target 26.0 --app-icon AppIcon --output-partial-info-plist "$work/icons.plist" \
    "$PWD/Codes/Resources/AppIcon.icon"
for arch in arm64 x86_64; do
    xcrun swiftc -swift-version 6 -parse-as-library -O -target "$arch-apple-macosx26.0" \
        Codes/*.swift Codes/Shared/*.swift \
        -o "$work/$arch"
done
xcrun lipo -create "$work/arm64" "$work/x86_64" -output "$bundle/Contents/MacOS/ChainCodes"
codesign --sign "${CHAIN_CODES_IDENTITY:-Developer ID Application}" --options runtime --timestamp "$bundle"
codesign --verify --deep --strict --all-architectures -R '=anchor apple generic and identifier "io.polyphonic.chain.codes" and certificate leaf[subject.OU] = "492532F47M" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists' "$bundle"
"$bundle/Contents/MacOS/ChainCodes" --self-test
mv "$bundle" "$app"
