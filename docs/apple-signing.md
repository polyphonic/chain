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

The signed `chain` command checks the Polyphonic signing team and the identifier `chain.tui` on the bundled `chain-tui` executable. The terminal has no separate provisioning profile or shared entitlements. It asks `chain.cli` for the iCloud Drive folder and uses that host to record encrypted history in `group.chain.hub`. Run `"$bin/chain" vault drive-folder` to check the shared `iCloud.chain` location on a Mac with iCloud Drive enabled.

Increment `BUNDLE_BUILD` in `scripts/build-signed.py` for each shipping build. This sets `CFBundleVersion` independently of the npm version. [iCloud reads updated container metadata when it detects a newer build](https://developer.apple.com/library/archive/qa/qa1893/_index.html). Keep `CFBundleName`, `CFBundleDisplayName` and `NSUbiquitousContainerName` set to **Chain**. `python3 scripts/verify-bundle.py --release dist/Chain.app` checks the signed host against the current build and container declaration.

CloudDocs can retain a separate name for each bundle ID after an app leaves the Mac. Before retiring an ID, correct any previous display name with a higher signed build under that same ID. Confirm the metadata sync and verify the replacement apps have access before disabling the retired ID’s iCloud capability. Keep `iCloud.chain` registered.

Test a fresh install and an upgrade alongside Chain for Mac in both installation orders. Use a synthetic vault. Check that Finder displays **Chain** on the folder and in its window title after each client uses it, then check another device after sync. The folder path alone cannot establish what Finder displays. A different name blocks release.

Use a fresh output path for each run. `Tests/signed-host.test.py` creates a synthetic vault and retains it for the terminal and recovery checks. Approve the native macOS authentication dialogs. A signed Keychain owner uses its provisioned history location even when `CHAIN_HOME` points to a temporary terminal catalog. Use a disposable macOS account for these checks. Only an unentitled development binary can redirect Keychain test receipts to `CHAIN_HOME`.

```sh
python3 Tests/signed-host.test.py --binary "$bin/chain" --output .build/owner-proof
make test-tui
.build/tui-venv/bin/python Tests/signed-rust-tui.test.py --binary "$bin/chain-tui" --helper "$bin/chain" --manifest .build/owner-proof/evidence.json --output .build/terminal-proof
```

The proof requires an unpaused test Mac. Check `"$bin/chain" agent access status --device` first. Approve the CLI prompts to enable and disable the synthetic vault. The test checks that an open MCP connection loses access before the grant expires. It leaves the device setting alone.

To verify app/CLI parity, open the same synthetic vault in the development-signed Mac app, edit an item, verify its new revision in the CLI, then lock both clients. Check AutoFill and iCloud delivery separately.

For signed KeePass tests, use a disposable Mac account and set `CHAIN_EXPECT_ENCRYPTED_HISTORY=1`. The history and its catalog key persist outside `CHAIN_HOME`. The signed selector fixture needs `Sources/ChainCLI/KeePassPolicy.swift` and `-DCHAIN_SIGNED_SELECTOR_FIXTURE` to serve the terminal's history requests.

## OpenPGP signing checks

On an Apple silicon Mac with Homebrew GnuPG, use the signed CLI above for discovery and Git’s signing callback:

```sh
CHAIN_TEST_GPG_PROVIDER=homebrew CHAIN_TEST_GIT_RELAY="$bin/chain" swift test --force-resolved-versions --filter OpenPGPTests
```

Repeat with `CHAIN_TEST_GPG_PROVIDER=macgpg` if MacGPG is installed. Each run creates a temporary GnuPG home and Git repository. The Swift test supplies the approvals and keeps the link in memory. Git verifies the resulting commits and reports the signing subkey. For a separate passphrase-protected key, a test pinentry program cancels the request from the disposable GnuPG agent. The test checks that `HEAD` and the staged tree stay put.

The separate storage check requires the `chain.proof` profile and the debug objects from `swift test`. It stages one synthetic link in the Data Protection Keychain, checks that sync is off, reopens the link and removes the test row. It creates no vault descriptor.

```sh
xcrun swiftc -target arm64-apple-macos15.0 -I .build/debug -I .build/debug/include \
  -L .build/debug -lChainRustEngine -framework IOKit -framework Security \
  .build/debug/{Crypto,ChainCore,ChainApple,ChainTransport}.o \
  .build/debug/ExecutableModules/ChainCLI*testable.o Tests/Signing/OpenPGPProof.swift \
  -o .build/OpenPGPProof
python3 scripts/build-signed.py --test-probe proof --binary .build/OpenPGPProof --output .build/OpenPGPProof.app
python3 scripts/verify-bundle.py --storage-probe .build/OpenPGPProof.app
.build/OpenPGPProof.app/Contents/MacOS/chain
```

Before release, use the signed CLI with a disposable Keychain vault and a passphrase-protected test key. Repeat the [link and commit workflow](../README.md#sign-a-git-commit-with-an-existing-openpgp-key-on-mac). Check that you can read the full request in each Mac prompt. Deny each in turn and cancel the installed pinentry. Confirm the staged changes remain and `HEAD` stays put. Then approve a commit and compare `git log -1 --format=%GF` with the selected signing fingerprint using the test keyring.
