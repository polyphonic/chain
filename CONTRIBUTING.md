# Contributing

Use synthetic vaults and credentials. Keep process-based integrations in the CLI and native host adapters. Report security issues privately as described in [SECURITY.md](SECURITY.md).

On macOS with Xcode, Swift 6.4 and Rust 1.89, install the Apple targets and run:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
make test
make test-tui
make test-owner test-mcp
```

`npm ci` installs the contributor hooks. Use signed, feature-sized Conventional Commits. Include the regression test for a change in credential handling. Record which checks used a signed host and which used synthetic fixtures. [Signing](docs/apple-signing.md) and [distribution](docs/releasing.md) have separate prerequisites. To build the public design guide locally, run `make brand-install brand-build brand-check`.
