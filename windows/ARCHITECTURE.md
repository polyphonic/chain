# Windows

The [terminal](../terminal/chain-tui) opens KeePass files on Windows. [chain-windows](chain-windows) checks file ownership, access control lists and the account behind a sharing request. [chain-vault](../core/crates/chain-vault) handles the files, Windows Hello unlock, clipboard expiry and encrypted history.

Follow the [Windows build and test guide](../docs/windows.md) from the repository root. Run the native tests on Windows. A Mac build skips Windows-only code.
