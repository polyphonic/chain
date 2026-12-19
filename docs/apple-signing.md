# Signed Keychain build and acceptance

Use a logged-in Mac with Xcode, a Polyphonic Apple Development identity and an unexpired CLI provisioning profile for this device. The profile must authorize `chain.cli` and its shared Keychain group. If more than one profile matches, set `CHAIN_SIGNING_PROFILE` to the development profile. Keep certificates and profiles outside Git.

This build starts fresh. It cannot open Keychain vaults created under earlier development identities or migrate their permissions and history. Keep the original build and verify your backups before switching. You can register an existing KeePass file again with its original unlock factors.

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

The proof requires an unpaused test Mac. Check `"$bin/chain" agent access status --device` first. Approve the CLI prompts to enable and disable the synthetic vault. The test checks that an open MCP connection loses access before the grant expires. It leaves the device setting alone.

To verify app/CLI parity, open the same synthetic vault in the development-signed Mac app, edit an item, verify its new revision in the CLI, then lock both clients. Check AutoFill and iCloud delivery separately.

For signed KeePass tests, use a disposable Mac account and set `CHAIN_EXPECT_ENCRYPTED_HISTORY=1`. The history and its catalog key persist outside `CHAIN_HOME`. The signed selector fixture needs `Sources/ChainCLI/KeePassPolicy.swift` and `-DCHAIN_SIGNED_SELECTOR_FIXTURE` to serve the terminal's history requests.
