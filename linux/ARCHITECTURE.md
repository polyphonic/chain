# Chain on Linux

Build one `chain` executable for the KeePass CLI, terminal UI and MCP server. This development build targets x86-64 and ARM64 Linux with glibc. Testing on a Linux installation is still pending. The npm and Homebrew installers currently target Apple silicon Macs.

## Build and install

Install rustup, Rust 1.89.0, a C compiler and linker, Make, Python 3, curl, unzip and `shasum`. From the repository root:

```sh
make linux
dist/linux/chain engine self-test --require-rust
dist/linux/chain tui --demo
```

`make install-linux` installs the binary at `~/.local/bin/chain` and notices under `~/.local/share/doc/chain`. It replaces any existing `chain` there. Set `PREFIX` to choose a different location or `DESTDIR` to stage an install. Add the chosen `bin` directory to `PATH` before generating MCP settings.

The build uses the locked Cargo workspace and [checksum-pinned OpenTUI library](../scripts/opentui-native.sh). For a cross-build, install the Rust target and configure its Cargo linker, then pass `LINUX_TARGET=x86_64-unknown-linux-gnu` or `LINUX_TARGET=aarch64-unknown-linux-gnu` to `make linux`. Each build replaces `dist/linux/chain`.

## Open a file and connect an agent

Run `chain tui` to create a KeePass file or register one you choose. You can type an absolute path over SSH. On a desktop, the optional file picker uses Zenity or KDialog. For a disposable example:

```sh
export CHAIN_HOME="$(mktemp -d)"
chain db create "$CHAIN_HOME/Example.kdbx"
chain vault list
chain agent config --db example --agent build --client opencode
chain tui --db example
```

Use a new test password at the hidden prompt. Keep the same `CHAIN_HOME` for the owner session and any commands that look up the alias. The configuration preview pins the registration UUID. It leaves grants and client settings alone. See [Linux agent setup](../docs/mcp.md#share-a-keepass-field-on-linux) for permissions, approval and expiry.

## Where the code and data live

The [terminal host](../terminal/chain-tui/src/main.rs) runs the CLI, OpenTUI and stdio transport. [chain-engine](../core/crates/chain-engine/src/cli/launcher.rs) parses agent launches and renders client settings. [chain-vault](../core/crates/chain-vault/src/access.rs) owns KeePass operations, grants and receipts. A future desktop app can use those crates directly. Keep GTK and desktop keyring dependencies out of the terminal build.

The catalog defaults to `$XDG_DATA_HOME/chain`, or `$HOME/.local/share/chain` when the XDG setting is empty, missing or relative. `CHAIN_HOME` overrides the whole path and must be absolute. Use a private directory (mode `0700`) outside sync. The `.kdbx` file stays where you put it. Local registration, grant and [receipt metadata](../docs/threat-model.md) live outside the encrypted vault in private files. Linux receipts are unencrypted.

The terminal and planned Linux desktop app use KeePass files exclusively. The terminal has no Secret Service backend, desktop clipboard lease, Apple Keychain helper or native signing integration. Keep Linux session integration in this directory.
