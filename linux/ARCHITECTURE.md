# Linux

The [Rust terminal](../terminal/chain-tui/README.md) already has a portable command host for KeePass files. From the checkout root, run `make preview` for an in-memory demo or `make test-tui` for the [Linux CI checks](../.github/workflows/ci.yml).

Linux uses KeePass files exclusively. The planned desktop app will share the terminal’s [vault code](../core/crates/chain-vault). Keep Linux session integration in this directory.

The published npm and Homebrew packages currently target Apple silicon Macs.
