# Linux

The [Rust terminal](../terminal/chain-tui/README.md) already has a portable command host for KeePass files. From the checkout root, run `make preview` for an in-memory demo or `make test-tui` for the [Linux CI checks](../.github/workflows/ci.yml).

The Linux app and native secret store adapter are planned. Keep desktop session and keyring access in this directory. If a native store is unavailable, report that to the caller. A KeePass file is a separate vault that the user chooses explicitly.

The published npm and Homebrew packages currently target Apple silicon Macs.
