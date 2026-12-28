# Chain architecture

Chain has two command hosts. The Mac `chain` executable runs Swift and links the Rust engine. The portable `chain-tui` executable runs Rust and can open KeePass files directly. Both use the [command catalog](core/crates/chain-engine/src/cli/catalog.rs). Each host advertises the commands it implements.

| Directory                                   | Responsibility                                                        |
| ------------------------------------------- | --------------------------------------------------------------------- |
| [core](core/ARCHITECTURE.md)                | Vault rules, file storage, audit history and the owner protocol       |
| [apple](apple/ARCHITECTURE.md)              | Swift libraries, Mac CLI, Keychain and the Rust bridge                |
| [terminal](terminal/chain-tui/README.md)    | Rust terminal UI and portable file commands                           |
| [windows](windows/ARCHITECTURE.md)          | Windows storage adapter                                               |
| [linux](linux/ARCHITECTURE.md)              | Build and install the Rust host as `chain` on Linux                   |
| [integrations](integrations/ChainTransport) | Swift transport for the [MCP server](docs/mcp.md)                     |
| [packaging](packaging)                      | npm launcher, Homebrew template, public verification keys and artwork |

## Follow a request

For a KeePass file, start with `chain-tui` and follow the call into `chain-vault`. The file owner handles unlocking and saving. On Mac, Keychain operations go through the signed host. The terminal talks to that host through `chain-owner-client`.

For an agent request, start with the [MCP access rules](docs/mcp.md). The transport carries messages. The owner checks the grant before returning an allowed field. Installing a [skill](skills/chain/SKILL.md) grants no vault access. See the [threat model](docs/threat-model.md) for the trust boundaries.

## Build and verify

Run commands from the checkout root. `Cargo.toml` lists the workspace members. `Package.swift` declares the Swift libraries and executables. The native apps consume those libraries from a separate checkout.

- `make preview` opens the terminal with synthetic data.
- `make linux` builds the KeePass CLI, terminal UI and stdio server in `dist/linux/chain`.
- `make test-rust` runs the workspace tests, Clippy and the audit ABI check on Mac and Linux.
- `make test-tui` exercises the terminal and portable commands.
- `make test` builds the Apple framework and runs Swift tests on Mac.

Shared fixtures and integration tests live in [Tests](Tests). Use disposable vaults. Follow the [rebuild guide](docs/rebuilding.md) for dependencies and the [release guide](docs/releasing.md) for distribution.
