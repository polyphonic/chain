# Signed Keychain build and acceptance

Use a logged-in Mac with Xcode, a Polyphonic Apple Development identity and an unexpired CLI provisioning profile for this device. The profile must authorize `io.polyphonic.chain.cli` and its shared Keychain group. If more than one profile matches, set `CHAIN_SIGNING_PROFILE` to the development profile. Keep certificates and profiles outside Git.

```sh
make build
python3 scripts/build-signed.py --dry-run --output .build/Acceptance.app
python3 scripts/build-signed.py --output .build/Acceptance.app
python3 scripts/verify-bundle.py .build/Acceptance.app
bin="$PWD/.build/Acceptance.app/Contents/MacOS"
"$bin/chain" engine self-test --require-rust
```

The signed `chain` command and standalone Codes check the Polyphonic signing team and the identifier `chain.tui` on the bundled `chain-tui` executable. Polyphonic reserved the matching App ID. The executable uses the identifier for code signing and has no separate provisioning profile or shared entitlements.

Use a fresh output path for each run. `Tests/signed-host.test.py` creates a synthetic vault and retains it for the terminal and recovery checks. Approve the native macOS authentication dialogs. A signed Keychain owner uses its provisioned history location even when `CHAIN_HOME` points to a temporary terminal catalog. Use a disposable macOS account for these checks. Only an unentitled development binary can redirect Keychain test receipts to `CHAIN_HOME`.

```sh
python3 Tests/signed-host.test.py --binary "$bin/chain" --output .build/owner-proof
make test-tui
.build/tui-venv/bin/python Tests/signed-rust-tui.test.py --binary "$bin/chain-tui" --helper "$bin/chain" --manifest .build/owner-proof/evidence.json --output .build/terminal-proof
```

For the permitted MCP read, run the owner proof with `--enable-agent-in-app` and explicitly enable only its named disposable vault in the app. Restore that setting afterward. To verify app/CLI parity, open the same synthetic vault in the development-signed Mac app, edit an item, verify its new revision in the CLI, then lock both clients. A provisioned storage test does not establish AutoFill, iCloud delivery or app parity on its own.
