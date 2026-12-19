# Signed Keychain build and acceptance

Use a logged-in Mac with Xcode, a Polyphonic Apple Development identity and an unexpired CLI provisioning profile for this device. The profile must authorize `chain.cli` and its shared Keychain group. If more than one profile matches, set `CHAIN_SIGNING_PROFILE` to the development profile. Keep certificates and profiles outside Git.

```sh
make build
python3 scripts/build-signed.py --dry-run --output .build/Acceptance.app
python3 scripts/build-signed.py --output .build/Acceptance.app
python3 scripts/verify-bundle.py .build/Acceptance.app
bin="$PWD/.build/Acceptance.app/Contents/MacOS"
"$bin/chain" engine self-test --require-rust
```

The signed `chain` command and Chain Bar check the Polyphonic signing team and the identifier `chain.tui` on the bundled `chain-tui` executable. The terminal has no separate provisioning profile or shared entitlements. It uses the signed `chain.cli` host to record encrypted history in `group.chain.hub`. Both the GUI and CLI display the name Chain and resolve `iCloud.chain`. Run `"$bin/chain" vault drive-folder` to check the folder on a Mac with iCloud Drive enabled.

Use a fresh output path for each run. `Tests/signed-host.test.py` creates a synthetic vault and retains it for the terminal and recovery checks. Approve the native macOS authentication dialogs. A signed Keychain owner uses its provisioned history location even when `CHAIN_HOME` points to a temporary terminal catalog. Use a disposable macOS account for these checks. Only an unentitled development binary can redirect Keychain test receipts to `CHAIN_HOME`.

```sh
python3 Tests/signed-host.test.py --binary "$bin/chain" --output .build/owner-proof
make test-tui
.build/tui-venv/bin/python Tests/signed-rust-tui.test.py --binary "$bin/chain-tui" --helper "$bin/chain" --manifest .build/owner-proof/evidence.json --output .build/terminal-proof
```

For the permitted MCP read, run the owner proof with `--enable-agent-in-app` and explicitly enable only its named disposable vault in the app. Restore that setting afterward. To verify app/CLI parity, open the same synthetic vault in the development-signed Mac app, edit an item, verify its new revision in the CLI, then lock both clients. A provisioned storage test does not establish AutoFill, iCloud delivery or app parity on its own.

## Signed KeePass checks

Run these tests in a disposable Mac account. The test files and terminal registrations are temporary. Their encrypted histories and catalog key stay in the account. The selector fixture provides a synthetic vault list and a clipboard guardian that leaves the general pasteboard alone. It links the same signed terminal check and history service as the CLI.

After `swift test` with the Xcode build system on Apple silicon, use a fresh fixture destination:

```sh
build=.build/debug
xcrun swiftc -swift-version 6 -parse-as-library -DCHAIN_SIGNED_SELECTOR_FIXTURE \
  -package-name chain -target arm64-apple-macos15.0 -I "$build" -I "$build/include" \
  Tests/OwnerFixture/main.swift Sources/ChainCLI/KeePassPolicy.swift \
  "$build/ChainTransport.o" "$build/ChainApple.o" "$build/ChainCore.o" "$build/Crypto.o" \
  "$build/libChainRustEngine.a" -framework IOKit -framework Security -o .build/SelectorFixture
python3 scripts/build-signed.py --binary .build/SelectorFixture --terminal "$bin/chain-tui" \
  --output .build/Selector.app
CHAIN_SIGNED_SELECTOR_FIXTURE="$PWD/.build/Selector.app" CHAIN_EXPECT_ENCRYPTED_HISTORY=1 \
  CHAIN_TERMINAL_BINARY="$bin/chain-tui" .build/tui-venv/bin/python Tests/rust-vault-selection.test.py
CHAIN_KEEPASSXC_CLI=/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli \
  CHAIN_EXPECT_ENCRYPTED_HISTORY=1 CHAIN_KDBX_BINARY="$bin/chain-tui" python3 Tests/kdbx-command.test.py
```
