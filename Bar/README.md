# Chain Bar for Mac

Chain Bar is a free menu bar app for macOS 26 or later. Choose a Chain-owned Keychain vault or a KeePass file, unlock it and click a title to copy the current code. A checkmark stays beside the last code you copied until the clipboard changes. The signed helper clears its copy after 30 seconds or when the code expires, whichever comes first. It leaves any replacement alone.

Use the eye beside search to show the current codes. The helper sends the panel the digits and expiry for each displayed code. It keeps the seeds private. Closing the panel hides the codes and keeps the session open.

Right-click the link to set **Show Codes For** and **Lock After** separately. Both default to one minute. **Never** disables the idle timer. A manual lock, sleep, screen lock, user switch, vault switch or restart still requires another unlock.

With KeePass, the app passes the password and any key file path to its helper through a pipe. Locking discards the active session key. If you allow Touch ID, the Secure Enclave can reopen the password for up to seven days in the same process. You still need the key file. Quitting or switching vaults ends quick unlock. The standalone app does not offer YubiKey slots.

The companion uses `chain.bar`. When it finds the signed full app in Applications, it asks macOS to open it. Once Chain is running, the companion requests removal of its login item and quits. Both bundles stay installed.

## Build and check

Run these commands from the core checkout on a Mac with Xcode, Rust and a Developer ID Application certificate. Set `CHAIN_SIGNING_PROFILE` to the CLI distribution profile described in [Apple signing](../docs/apple-signing.md). Use fresh output directories.

```sh
npm run build:universal
python3 scripts/build-signed.py --output .build/bar-owner/Chain.app
scripts/build-bar.sh .build/bar .build/bar-owner/Chain.app
".build/bar/Chain Bar.app/Contents/MacOS/ChainBar" --self-test
```

The session test runs the embedded CLI against a temporary KeePass vault. It simulates Keychain replies and clipboard receipts. Omit the last argument on a Mac without Chain. Passing the full app also checks its signature and handoff selection. Check Touch ID, login items and the live handoff separately.

```sh
xcrun swiftc -swift-version 6 -parse-as-library Sources/ChainClient/BarOwner.swift \
  Bar/CodesSession.swift Bar/Shared/*.swift \
  Bar/ChainLinkMark.swift Bar/Tests/CodesSessionTests.swift -o .build/CodesSessionTests
.build/CodesSessionTests ".build/bar/Chain Bar.app" /Applications/Chain.app
CHAIN_BAR_TIMED_TEST=1 .build/CodesSessionTests ".build/bar/Chain Bar.app"
```

Chain Bar and the CLI share `Bar/Resources/AppIcon.icon`. Its transparent gold and silver layers come from the 4096 px [Chain brand artwork](../brand/GUIDE.md).
