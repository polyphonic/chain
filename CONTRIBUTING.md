# Contributing

Use synthetic vaults and credentials. Keep process-based integrations in the CLI and native host adapters. Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Dependencies

Keep the core dependency-free. Review transitive and statically linked code too: it runs with the same access to credentials as the rest of the process. For the terminal UI or KeePass, add a package only when a required feature cannot work safely without it. Explain why, pin the version and enable only the features and targets that need it. Keep using established cryptographic implementations.

Optional plugins own their dependencies. For example, installing Chain alone must never install or load packages for a Hermes plugin. Verify that core operations still work with the plugin absent. Installing a plugin grants no vault access.

## Local checks

On an Apple silicon Mac with Xcode, Swift 6.4, Rust 1.89, Python 3.12+ and Zig 0.17.1, install the Apple targets and run:

```sh
rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
cargo +1.89.0 fetch --locked --manifest-path rust/Cargo.toml
python3 Tests/terminal-dependencies.test.py
make test
make test-tui
make test-owner test-mcp
```

`npm ci` installs the contributor hooks. Use signed, feature-sized Conventional Commits. Include the regression test for a change in credential handling. Record which checks used a signed host and which used synthetic fixtures. [Signing](docs/apple-signing.md) and [distribution](docs/releasing.md) have separate prerequisites. To build the public design guide locally, run `make brand-install brand-build brand-check`.
