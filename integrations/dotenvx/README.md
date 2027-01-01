# dotenvx files in Chain

This optional owner command saves two file records: an encrypted `.env` document and its `.env.keys` file. It never changes the source files. For an ordinary file with no per-variable encryption, use Chain's [file import](../../docs/terminal-guide.md#store-a-small-file) directly.

## Choose where the key lives

By default both items go in the same vault. Anyone with the ability to read both attachments can decrypt the document. A backup of that vault can contain both. To keep them apart, select a second vault with `--keys-vault UUID` or `--keys-kdbx FILE`. Either backend can hold either item.

Apple Keychain records are eligible for iCloud Keychain sync by default. `--keys-local-only` on save keeps the key record out of sync. A manual encrypted Chain archive still includes local-only records. KeePass custody follows the file and its copies. Chain rejects `--keys-local-only` for a KeePass key destination.

Keep a recoverable copy of the key and its vault's unlock factors independently. Loss of the last key copy makes the encrypted document unreadable. To rotate, save a fresh pair under a new label from the trusted plaintext, verify it, then switch references. Old keys still decrypt old copies.

## Use the adapter

Use Node 22 or later. From `integrations/dotenvx`, run `npm ci --ignore-scripts` and `node chain-dotenvx.mjs --help`. This private package pins `@dotenvx/primitives` independently of Chain. Set `CHAIN` to an absolute path to the trusted CLI. The adapter passes unlock factors and file data to that executable, so choose it yourself. Use a [signed Mac build](../../docs/apple-signing.md) for Keychain.

```sh
node chain-dotenvx.mjs encrypt --chain "$CHAIN" --vault "$VAULT" \
  --keys-vault "$KEY_VAULT" --keys-local-only \
  --file "$PWD/.env.production" --label Example
```

The result contains `fileID` and `keyID`. Save both IDs with their vault selections. For an existing encrypted document and a matching single-key file:

```sh
node chain-dotenvx.mjs import --chain "$CHAIN" --vault "$VAULT" \
  --keys-vault "$KEY_VAULT" --keys-local-only \
  --file "$PWD/.env.production" --keys-file "$PWD/.env.keys" --label Imported
```

To reveal, repeat the same vault selections. `r` and `reveal` both write the **plaintext** to stdout. A terminal or pipe can keep it. The adapter does not execute the result or place it on the clipboard.

```sh
node chain-dotenvx.mjs r "$FILE_ID" "$KEY_ID" --chain "$CHAIN" \
  --vault "$VAULT" --keys-vault "$KEY_VAULT"
```

To retrieve the encrypted file or the key file itself, use the [KeePass attachment command](../../docs/keepass-vaults.md) or `chain --vault UUID attachment read ID --field attachment --reveal`. Each returns the filename and base64 data. Treat the base64 key as a secret. Apple Keychain also supports `attachment export ID --field attachment --output NEW_PATH --reveal`.

For KeePass, replace `--vault UUID` with `--kdbx /absolute/path/Example.kdbx`. Supply factors from a trusted process through a private stdin pipe (64 KiB maximum). Omit `keys` when using one vault. Include only the KeePass side when mixing backends. Each object accepts an optional absolute `keyFile` path. This example opens two existing disposable test files. Use independent passwords for real vaults.

```json
{
  "vault": { "masterPassword": "testdb123" },
  "keys": { "masterPassword": "testdb123" }
}
```

## Limits and interrupted saves

The adapter accepts regular UTF-8 `.env` files and named variants such as `.env.dev-us` and `.env.local.dev`. Use one literal assignment per line. Blank lines, comments, `export`, simple quoted values and empty values work. Duplicate names, reserved `DOTENV_` names, substitutions, multiline values and pre-encrypted input to `encrypt` are refused. Each input and each resulting attachment must fit in 8 KiB. Encryption adds overhead.

Chain stores the original bytes in an encrypted comment and checks them against the individual assignments on reveal. Conventional dotenvx readers use the assignments. An upstream document without that comment yields equivalent single-quoted assignments where representable. An edit that leaves the comment inconsistent fails. Use `import` only for encrypted assignments with one matching public key and one private key. Comments in an imported document are stored as supplied.

The two saves are independent. The adapter validates the pair, saves the key first, then attempts the document. If the key write is unconfirmed, check its vault before retrying. If the document write fails, stderr identifies the saved key item. Inspect both vaults before a retry: a write can succeed even if its receipt failed. The original files remain in place. The adapter never retries in plaintext.

## Compatibility and tests

`document.mjs` exposes a `provider(filename, keys)` callback for `parseSync` in `@dotenvx/primitives` 4.3.0. It resolves only the selected key's public identifier. The [dotenvx keyring](https://dotenvx.com/docs/custody/keyring/) is a separate local custody mechanism documented for dotenvx 3.0. Chain has no official keyring registration. This command does not enable project migration, apply or execution.

Run `npm test` here. Set `CHAIN_DOTENVX_CLI` to the installed dotenvx executable for the two-way compatibility test. For file-vault tests, set `CHAIN_KDBX_BINARY` to the absolute path of the Rust `chain-tui` executable. The standalone Swift debug binary needs a separate terminal build to route file commands.

Set `CHAIN_ENV_FIXTURE` to a separately signed build of [EnvironmentFixture.swift](../../Tests/Signing/EnvironmentFixture.swift) for synthetic Keychain storage. The tests skip missing executables. The fixture uses isolated namespaces and an in-memory audit log. Attended macOS authentication and sync between devices need separate tests.
