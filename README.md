# Chain

Chain opens Chain-owned Apple Keychain vaults on macOS and KeePass `.kdbx` files in the terminal. An owner can grant an agent access to one field without granting access to the rest of the record. A granted read discloses the value to the calling host.

## Try it locally

Install Rust 1.89 with rustup. On macOS, install Xcode and its command-line tools. `make preview` opens an in-memory demo. In the library, `/` searches, Enter opens a result, F2 opens the owner tools, and Ctrl-L locks. See [terminal controls](rust/chain-tui/README.md).

```sh
make preview
rust/target/release/chain --kdbx /absolute/path/to/Personal.kdbx
```

For a real Keychain vault, follow the [signed Mac build](docs/apple-signing.md). An ordinary development executable cannot access the provisioned group. The npm package is not a substitute for a signed source build until a native release has been published.

[Vault files](docs/keepass-vaults.md) · [Agent access](docs/mcp.md) · [Backup and restore](docs/recovery.md) · [Security boundaries](docs/threat-model.md) · [Contributing](CONTRIBUTING.md) · [Design guide](brand/GUIDE.md)

## License

Chain core is available under the [GNU GPL version 3 only](LICENSE). If you distribute a modified version under this license, your recipients get the same GPL rights. For binaries, you must also provide access to the corresponding source under the GPL. You can keep private changes private.

Contact Polyphonic for separate commercial licensing. Third-party components keep their own licenses; see [NOTICE](NOTICE).
