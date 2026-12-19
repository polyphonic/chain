# Chain Codes for Mac

Chain Codes is a free menu bar app for macOS 26 or later. Choose a Chain-owned Keychain vault or a KeePass file, unlock it and click a title to copy the current code. A checkmark stays beside the last code you copied until the clipboard changes. The signed helper clears its copy after 30 seconds or when the code expires, whichever comes first. It leaves any replacement alone.

Use the eye beside search to show the current codes. The helper sends the panel the digits and expiry for each displayed code. It keeps the seeds private. Closing the panel hides the codes and keeps the session open.

Right-click the link to set **Show Codes For** and **Lock After** separately. Both default to one minute. **Never** disables the idle timer. A manual lock, sleep, screen lock, user switch, vault switch or restart still requires another unlock.

With KeePass, the app passes the password and any key file path to its helper through a pipe. Locking discards the active session key. If you allow Touch ID, the Secure Enclave can reopen the password for up to seven days in the same process. You still need the key file. Quitting or switching vaults ends quick unlock. The standalone app does not offer YubiKey slots.

The companion uses `io.polyphonic.chain.codes`. When it finds the signed full app in Applications, it asks macOS to open it. Once Chain is running, the companion requests removal of its login item and quits. Both bundles stay installed.

## Build and check

Run these commands from the core checkout on a Mac with Xcode, Rust and a Developer ID Application certificate. Set `CHAIN_SIGNING_PROFILE` to the CLI distribution profile described in [Apple signing](../docs/apple-signing.md). Use fresh output directories.

```sh
npm run build:universal
python3 scripts/build-signed.py --output .build/codes-owner/Chain.app
scripts/build-codes.sh .build/codes .build/codes-owner/Chain.app
".build/codes/Chain Codes.app/Contents/MacOS/ChainCodes" --self-test
```

The session test runs the embedded CLI against a temporary KeePass vault. It simulates Keychain replies and clipboard receipts. Omit the last argument on a Mac without Chain. Passing the full app also checks its signature and handoff selection. Check Touch ID, login items and the live handoff separately.

```sh
xcrun swiftc -swift-version 6 -parse-as-library Codes/CodesSession.swift Codes/Shared/*.swift \
  Codes/ChainLinkMark.swift Codes/Tests/CodesSessionTests.swift -o .build/CodesSessionTests
.build/CodesSessionTests ".build/codes/Chain Codes.app" /Applications/Chain.app
CHAIN_CODES_TIMED_TEST=1 .build/CodesSessionTests ".build/codes/Chain Codes.app"
python3 scripts/package-codes.py ".build/codes/Chain Codes.app" .build/codes-rehearsal
```

## Direct downloads and Homebrew

Use `Codes/Info.plist` for the standalone app's version. Increment `CFBundleVersion` for every candidate. Bump the patch version for fixes, minor for new features and major for incompatible changes. Review changes since the last `codes-vX.Y.Z` tag, including changes to the embedded CLI. Record the signed source revision, CLI version and build number with each candidate.

The rehearsal makes a local ZIP, a checksum and a draft cask. It verifies the extracted app, both architectures, the embedded owner and notices. It sends nothing to Apple. Keep `-local.zip` and `.rb.draft` private.

After approval to submit the build to Apple, set `CODES_DOWNLOAD_URL` to the HTTPS directory for immutable releases and `NOTARY_PROFILE` to the name of the saved `notarytool` Keychain profile. Run:

```sh
python3 scripts/package-codes.py ".build/codes/Chain Codes.app" .build/codes-candidate \
  --notarize "$NOTARY_PROFILE" --base-url "$CODES_DOWNLOAD_URL"
```

The script staples a copy, rebuilds the ZIP and checks the extracted copy with Gatekeeper. It writes `SHA256SUMS` and `chain-codes.rb` for those exact bytes. It never uploads to the download host or changes a tap.

Test the downloaded app on a clean Mac, including launch with and without Chain installed. After separate distribution approval, sign the `codes-vX.Y.Z` tag, provide the corresponding source and notices with the binary, and verify the hosted ZIP against `SHA256SUMS`. Test the cask in a private tap before publishing it. Keep older versions available for rollback. An HTTPS object store works for both downloads and the cask.
