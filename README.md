# Chain

Chain opens Chain-owned Apple Keychain vaults on macOS and KeePass `.kdbx` files in the terminal. An owner can grant an agent access to one field without granting access to the rest of the record. A granted read discloses the value to the calling host.

## Try it locally

[Developer documentation](site/content/docs/index.mdx) · [Release notes](site/content/docs/guide/releases.mdx) · [Website development](site/README.md)

Install Rust 1.89 with rustup. On macOS, install Xcode and its command-line tools. `make preview` opens an in-memory demo. In the library, `/` searches, Enter opens a result, F2 opens the owner tools, and Ctrl-L locks. See [terminal controls](rust/chain-tui/README.md).

```sh
make preview
rust/target/release/chain --kdbx /absolute/path/to/Personal.kdbx
```

For a real Keychain vault, follow the [signed Mac build](docs/apple-signing.md). An ordinary development executable cannot access the provisioned group. The npm package is not a substitute for a signed source build until a native release has been published.

## Find a command

Run `chain` to open the vault library, or `chain menu` to search commands from your shell. Type a few words, move with Up and Down, then press Enter to print the selected command's help. Esc closes the menu. Browsing commands never opens a vault or runs the selection.

```sh
chain --help              # Everyday commands
chain help --all          # Full index for this build
chain tui --demo          # Try the library with sample data
```

On the signed Mac CLI, `chain list`, `chain inspect ID` and `chain status` are shortcuts for `chain item list`, `chain item inspect ID` and `chain vault status`. Use `chain search TEXT` to match titles, tags, usernames and domains. `chain help item` lists the available actions. `chain item create --help` gives the exact syntax.

For scripts, `chain help --json` prints a versioned catalog. Narrow it to a group or action with `chain help item --json` or `chain help item inspect --json`. Use `chain capabilities --json` on Mac to check backend support. The catalog describes command syntax, not permissions.

Commands marked `[--json]` show a readable summary in an interactive terminal and write JSON when piped. Use `--json` to request JSON in a terminal, `--json-errors` for structured errors on stderr, or `NO_COLOR=1` for plain help. Piping `chain menu` prints the index. Agents use the [MCP server](docs/mcp.md) for granted reads.

## Read one field on Mac

Run `chain vault list` to find the UUID of a Chain vault in Apple Keychain. Pass it on each command. If you omit `--vault`, the CLI uses the default vault, even if you opened a different one in the terminal library.

```sh
chain --vault UUID list
chain --vault UUID inspect ID
chain --vault UUID get ID --field password --reveal
```

Replace `UUID` with the vault ID and `ID` with an item ID from the list. `inspect` shows field names without values. Use `password` for a login or the field shown for your API key, usually `value`. `get` is short for `item get`. After authentication, it prints the secret to stdout as `{"value":"synthetic-example"}`.

[Vault files](docs/keepass-vaults.md) · [Agent access](docs/mcp.md) · [Backup and restore](docs/recovery.md) · [Security boundaries](docs/threat-model.md) · [Contributing](CONTRIBUTING.md) · [Design guide](brand/GUIDE.md)

## License

Chain core is available under the [GNU GPL version 3 only](LICENSE). If you distribute a modified version under this license, your recipients get the same GPL rights. For binaries, you must also provide access to the corresponding source under the GPL. You can keep private changes private.

Contact Polyphonic for separate commercial licensing. Third-party components keep their own licenses; see [NOTICE](NOTICE).
