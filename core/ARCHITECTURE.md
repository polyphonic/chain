# Shared Rust crates

Start in [chain-engine](crates/chain-engine) for command definitions, record validation and access decisions. [chain-vault](crates/chain-vault) owns KeePass file operations and uses the [vendored KeePass library](vendor/keepass). [chain-audit](crates/chain-audit) provides the audit store. [chain-owner-client](crates/chain-owner-client) connects the terminal to a separate vault owner.

When a rule crosses the Swift and Rust boundary, check the [shared parity fixtures](../Tests/Fixtures/parity) and both implementations. The [Apple library](../apple/chain-apple-library) links the Rust exports into one static library. The [workspace manifest](../Cargo.toml) pins the set of crates built together.
