# Windows

[chain-windows](chain-windows) checks Windows access control lists for device-local policy and catalog storage. Its callers select Windows dependencies through Cargo target conditions. Keep platform APIs here and shared KeePass behavior in [chain-vault](../core/crates/chain-vault).

Run platform tests on Windows before claiming support for a credential operation. A Mac build can check the portable code while skipping Windows-only implementations.
