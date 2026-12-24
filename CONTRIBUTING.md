# Contributing

Chain is open source. We are not taking outside contributions for this beta. That may change. Until then, only maintainers change vault access, signing and the release build, and each of those changes is reviewed before it lands. Join the Discord for how that review works.

Report security issues privately as described in [SECURITY.md](SECURITY.md). Use synthetic vaults and credentials. Never attach a real vault, password or recovery code.

On an Apple silicon Mac with Xcode, Swift 6.4 and Rust 1.89:

```sh
rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
make test
make test-tui
make test-owner test-mcp
```

`npm ci` installs the maintainer hooks. Use signed, feature-sized Conventional Commits. Include the regression test for a change in credential handling. Record which checks used a signed host and which used synthetic fixtures. [Signing](docs/apple-signing.md) and [distribution](docs/releasing.md) have separate prerequisites.
