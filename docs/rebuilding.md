# Rebuild the native CLI

Extract `chain-<version>-source.tar.gz` from the release into a fresh directory. `SOURCE_COMMIT` identifies the Chain checkout. The archive includes the crates from `Cargo.lock`, the Swift packages from `Package.resolved` and OpenTUI's native sources. Chain's KeePass changes are in `core/vendor/keepass`.

## Build on Apple silicon

Use macOS 15 or later with Xcode, Swift 6.4, arm64 Node.js 22 or later, Python 3.12+, rustup and [Zig 0.17.1](https://ziglang.org/download/). Put `zig` on `PATH`. Run these commands from the extracted source root. The first build needs network access for toolchains and package resolution.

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

## Check native dependencies

The Mac build uses OpenTUI 0.9.17 at `cb9e089dc7df546336f04580886bb3277e4ac7bd`. A source download supplies `dependencies/opentui/packages/native` directly. In a Git checkout the build fetches that commit. To use a local Git repository containing the commit, set `CHAIN_OPENTUI_REPO` to its path.

`scripts/opentui_macos.py` verifies the native source tree before running the upstream preparation script and `zig build -Doptimize=ReleaseFast -Dlibrary-target=aarch64-macos.13.0 -Dvideo=false`. This excludes FFmpeg and its bundled zlib. For a modified OpenTUI build, review the changes, update `NATIVE_SHA256` in your own copy and build in a fresh directory. The digest covers each relative file path in sorted order, a zero byte and the 32-byte SHA-256 digest of that file.

The Mac app uses `nusb` for YubiKey support. Chain's copy of `challenge_response` in `core/vendor` uses the IOKit device ID on macOS. The terminal builds separately with USB disabled. The Mac linker drops the unused document code from `chain`. To check the target dependencies and both finished executables:

```sh
cargo +1.89.0 fetch --locked --manifest-path Cargo.toml
python3 Tests/terminal-dependencies.test.py
otool -L dist/chain dist/chain-tui
nm dist/chain dist/chain-tui | grep -E '_(libusb_|avcodec_|avformat_|av_frame_)'
```

Expect only macOS system libraries and no matching USB or video symbols. See [third-party notices](../core/THIRD_PARTY_NOTICES.md) for licenses and attribution.
