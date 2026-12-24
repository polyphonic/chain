# Rebuild the native CLI

Download `chain-<version>-source.tar.gz` from the same release as the installer. Extract it into a new directory. `SOURCE_COMMIT` identifies the Chain checkout. The archive includes the Rust crates from `rust/Cargo.lock`, both Swift dependencies at the revisions in `Package.resolved`, the OpenTUI native sources and the FFmpeg and zlib archives. The source for Chain's KeePass changes is in `rust/vendor/keepass`.

## Build on Apple silicon

Use macOS 15 or later with Xcode, Swift 6.4, arm64 Node.js 22 or later, Python 3 and rustup. Run these commands from the extracted source root. The first build needs network access for toolchains, package resolution and the pinned OpenTUI static library.

```sh
rustup toolchain install 1.89.0
rustup target add --toolchain 1.89.0 aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
export CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_DEBUG=1
export CARGO_PROFILE_RELEASE_STRIP=none
npm run build
dist/chain --version
dist/chain-tui --demo
```

The shared Rust library includes device and simulator slices. These commands build only the CLI and terminal executables. Local ad hoc signing lets you run them without Polyphonic credentials. The production Keychain group requires separate Apple entitlements. Use a disposable KeePass file or the demo for testing.

## Replace libusb

The Mac terminal links libusb 1.0.27 statically. Its source and LGPL terms are in the `libusb` directory of the bundled `libusb1-sys` crate. In a fresh extraction, unpack the crate and point Cargo at the local copy:

```sh
tar -xzf dependencies/crates/libusb1-sys-0.7.0.crate -C dependencies
cat >> rust/Cargo.toml <<'EOF'

[patch.crates-io]
libusb1-sys = { path = "../dependencies/libusb1-sys-0.7.0" }
EOF
cargo +1.89.0 update --manifest-path rust/Cargo.toml -p libusb1-sys
```

Make your changes under `dependencies/libusb1-sys-0.7.0/libusb`. Run `npm run build` with the environment above. Cargo should report the local path for `libusb1-sys`. For subsequent changes, run `cargo +1.89.0 clean --manifest-path rust/Cargo.toml` and `python3 scripts/build-rust-engine.py --apple` before rebuilding. The engine cache tracks the workspace sources and lockfile, so it can miss edits outside `rust/`.

## Replace FFmpeg in the terminal

OpenTUI 0.9.17 links FFmpeg 9.0.2 statically. Use Bun and Zig 0.17.1 as specified in `dependencies/opentui/packages/native/build.zig.zon`. The upstream notice still names zlib 1.3.2. The Apple silicon library and the tagged build script both use zlib 1.4.

```sh
root="$PWD"
cd dependencies/opentui/packages/native
sh scripts/prepare-zig-deps.sh
mkdir -p .cache/ffmpeg/downloads .cache/ffmpeg/sources
cp "$root"/dependencies/ffmpeg-9.0.2.tar.xz "$root"/dependencies/zlib-*.tar.gz .cache/ffmpeg/downloads/
tar -xf .cache/ffmpeg/downloads/ffmpeg-9.0.2.tar.xz -C .cache/ffmpeg/sources
```

Edit `.cache/ffmpeg/sources/ffmpeg-9.0.2` before building the prefix for the first time. Then run:

```sh
bun scripts/build-ffmpeg.ts --target=aarch64-macos
zig build -Doptimize=ReleaseFast -Dlibrary-target=aarch64-macos.13.0 -Drequire-video
cd "$root"
mkdir -p Artifacts/opentui/0.9.17/darwin-arm64
cp dependencies/opentui/packages/native/lib/aarch64-macos/libopentui.a Artifacts/opentui/0.9.17/darwin-arm64/
cargo +1.89.0 clean --manifest-path rust/Cargo.toml -p chain-tui --target aarch64-apple-darwin --release
npm run build
```

Use a separate source directory for modified builds. The build script reuses `libopentui.a` at that path. See `rust/THIRD_PARTY_NOTICES.md` for licensing and attribution.
