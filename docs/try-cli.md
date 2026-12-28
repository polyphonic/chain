# Test Chain beside Homebrew

Keep `chain` on Homebrew. Check `type -a chain` first. On Apple silicon, the Homebrew launcher should be `/opt/homebrew/bin/chain`. The CLI and Apple build numbers are separate: two candidates can print the same `--version`.

From the checkout, run one comparison at a time:

```sh
python3 scripts/try-cli.py --npm
python3 scripts/try-cli.py --package /path/to/reviewed/chain-VERSION.tgz --demo
python3 scripts/try-cli.py --dev ../working-copy --demo
```

`--npm` installs the public default with `npm install -g` in a temporary prefix. It verifies the Apple signature and Gatekeeper and compares the entire app with Homebrew. Upgrade Homebrew first if you want to check the latest version. `--package` tests an already reviewed and notarized candidate without requiring it to match the current version. Neither changes your npm prefix or links a command into your PATH.

For `--dev`, run `node scripts/build-native.mjs --development` in a separate trusted development checkout first. Use `.` if you’re running the comparison there. Never build over the release checkout. The [build prerequisites](rebuilding.md) apply. An unprovisioned build cannot open the production Keychain group.

Every comparison prints the exact launchers and runs a synthetic Rust engine check. `--demo` opens the second launcher with sample data only. A different executable path does **not** isolate live Keychain access, so avoid bare `chain` and real vaults during testing. For automated keyboard, layout and lock checks, prepare the test environment once, then add `--tests`:

```sh
python3 -m venv .build/tui-venv
.build/tui-venv/bin/python -m pip install -r Tests/requirements-tui.txt
python3 scripts/try-cli.py --npm --tests
```
