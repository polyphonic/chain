# Contributing

Chain is open source, but we don’t accept outside code contributions. For security reasons, maintainers review and implement changes to the code that handles vaults, signing and distribution. You can inspect, modify and redistribute the core under the [GPL-3.0-only license](LICENSE).

[Report a bug](https://github.com/polyphonic/chain/issues) with a reproducible example, or ask about the project on Discord. For build instructions and terminal examples, see the [terminal guide](docs/terminal-guide.md). [Test a candidate beside Homebrew](docs/try-cli.md) without replacing your installed CLI.

Report security issues privately as described in [SECURITY.md](SECURITY.md). Use synthetic vaults and credentials. Never attach a real vault, password or recovery code.

On an Apple silicon Mac with Xcode, Swift 6.4 and Rust 1.89:

```sh
rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
make test
make test-tui
make test-owner test-mcp
```

`npm ci` installs the maintainer hooks. Use signed, feature-sized Conventional Commits. Include the regression test for a change in credential handling. Record which checks used a signed host and which used synthetic fixtures. [Signing](docs/apple-signing.md) and [distribution](docs/releasing.md) have separate prerequisites.
