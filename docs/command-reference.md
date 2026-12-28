# Chain CLI and MCP reference

Use `chain help --json` to check your installed edition. For help with a single operation, run `chain help db folder assign` or `chain git commit --help`. A command in the catalog may still require a signed host, a supported vault or owner approval.

[Commands and flags](#cli-by-task) · [File vaults](#file-vaults) · [Keychain](#keychain) · [Agents and grants](#agents-and-grants) · [Signing](#signing) · [MCP calls](#mcp-calls) · [Errors](#errors)

## Reading a command

- Replace uppercase names with values. `ID` and `UUID` are UUIDs. Pass each value as a separate argument, for example `--label "Test login"`. Avoid `--flag=value`. Supply each option once.
- Brackets mean optional. Parentheses group alternatives; choose one side of `|`. Omit the punctuation. A flag without a value is a switch. `--yes`, `--apply` and `--reveal` have different effects: confirmation, writing a preview and disclosing protected data. Use only the flags shown for that action, plus the applicable global options below.
- `-h` or `--help` opens help. `-V` or `--version` prints the version. `chain menu` searches commands; Enter shows help, Esc closes. `--all` prints the index. `--json` requests machine output where shown. Many commands always print JSON and reject an extra `--json`. Plaintext export requires both `--json` and `--reveal`.
- On Mac, `--vault UUID|ALIAS` selects a Keychain vault for owner commands, before the command or at the end. The default is the original Keychain vault. `vault create` allocates a new UUID and `vault list` lists vaults. Use the explicit selectors shown for `agent`, `pass`, `key` and `git`. Omit vault selectors for discovery, generation and diagnostics. Mac `--json-errors` requests structured stderr for native commands. Database operations and portable builds do not accept it.
- On both editions, `chain --vault /absolute/file.kdbx ACTION …` selects a file for supported actions. Put the selector first. A registration UUID for MCP goes after `mcp --db`; a file path goes after `db ACTION`. Never pass a password as a command argument.
- Bare `chain` opens the startup vault or picker. `chain tui` opens the picker. `chain /absolute/file.kdbx`, `chain --kdbx FILE` and `chain tui --kdbx FILE` open a file. On Mac, `chain tui --vault UUID|ALIAS` opens a Keychain vault. Use `chain tui --demo` alone for sample data. In the terminal, `/` searches, Enter opens, F2 shows owner tools and Ctrl-L locks. See [terminal controls](../terminal/chain-tui/README.md).

On portable builds, `chain tui --db UUID|ALIAS` opens a registered KeePass vault. Find its alias with `chain vault list`.

## Commands and arguments

<!-- catalog:start -->

The Mac catalog has 141 commands. The portable catalog has 47, including 35 database commands. These counts exclude aliases and startup shortcuts.

### MCP arguments

- `chain_list`: `category` (optional, category below); `cursor` (optional, uuid); `includeFields` (optional, boolean); `limit` (optional, integer 1 to 100); `search` (optional, string, 0 to 256 UTF-8 bytes).
- `chain_read`: `field` (required, string, 1 to 64 UTF-8 bytes); `id` (required, uuid).
- `chain_audit`: empty object `{}`.
- `chain_git_commit`: `message` (required, string, 1 to 120 UTF-8 bytes).
- `chainpass_aws_identity`: empty object `{}`.
- `chainpass_https_basic`: empty object `{}`.
- `chainpass_vercel_project`: empty object `{}`.
- `chainpass_neon_project`: empty object `{}`.
- `chainpass_gcp_project`: empty object `{}`.

### Categories

`password`, `api-key`, `secure-note`, `credit-card`, `wallet-recovery`, `totp`, `environment-key`, `vault-password`, `wifi`, `recovery-code`, `deleted`, `passkey`, `debit-card`, `loyalty-card`, `drivers-license`, `identity-document`, `passport`, `bank-account`, `server-connection`, `database-connection`, `software-license`.

### CLI by task

Entries marked **Both** accept the same syntax on Mac and portable builds. Unmarked entries require the Mac CLI. See [file vaults](#file-vaults) for clipboard requirements.

#### Getting started

- `chain tui [--demo | --kdbx FILE]`: Open the vault manager.
- **Portable** `chain tui [--demo | --kdbx FILE | --db UUID|ALIAS]`: Open the KeePass vault manager.
- **Both** `chain menu [--all] [--json]`: Find a command by typing a few words.
- `chain setup [--name NAME] [--login LABEL [--url URL]]`: Set up a Chain vault in Apple Keychain.
- `chain doctor [--json]`: Check the Mac installation and dependencies.
- `chain demo [--json]`: Test agent access with sample data.
- **Both** `chain help [COMMAND [ACTION] | --all] [--json]`: Read usage and examples.

#### Database files

- **Both** `chain db create FILE [--stdin-json]`: Create an encrypted .kdbx file (128 MiB per vault, 16 MiB per import). Alias: `chain db db-create`.
- **Both** `chain db info FILE [--stdin-json]`: Count folders, items by category, trash and unsupported entries.
- **Both** `chain db change-key FILE --expected-revision TOKEN --yes [--stdin-json]`: Replace the master password and optional key file.
- **Both** `chain db import FILE SOURCE --format FORMAT [--apply --expected-revision TOKEN] [--stdin-json]`: Preview a CSV or import the reviewed rows.
- **Both** `chain db merge FILE OTHER --base ANCESTOR --output NEW_FILE [--apply --expected-revision TOKEN] [--stdin-json]`: Preview or save independent edits from two copies.
- `chain db clip FILE ID (--field FIELD | --totp) [--stdin-json]`: Copy one field or code on Mac.
- **Both** `chain db analyze FILE [--stdin-json]`: Check for weak and reused passwords locally.
- **Both** `chain db status FILE [--stdin-json]`: Check cloud upload and local history capacity.
- **Both** `chain db audit FILE [--stdin-json]`: Show recent access receipts on this device.
- **Both** `chain db list FILE [--trash | [--folder ID | --group ID] [--category CATEGORY | --codes] [--search TEXT]] [--stdin-json] [--json]`: List entries without values. Alias: `chain db ls`.
- **Both** `chain db favorite list FILE [--stdin-json]`: List favorites.
- **Both** `chain db favorite get FILE ID [--stdin-json]`: Check if an entry is a favorite.
- **Both** `chain db favorite add FILE ID --expected-revision TOKEN [--stdin-json]`: Mark a reviewed entry as a favorite.
- **Both** `chain db favorite rm FILE ID --expected-revision TOKEN [--stdin-json]`: Remove an entry from favorites. Alias: `chain db favorite delete`.
- **Both** `chain db folder list FILE [--stdin-json]`: List folder paths, IDs and revisions.
- **Both** `chain db folder create FILE PARENT_ID --name NAME --expected-revision TOKEN [--stdin-json]`: Create a folder under the reviewed parent.
- **Both** `chain db folder rename FILE FOLDER_ID --name NAME --expected-revision TOKEN [--stdin-json]`: Rename a reviewed folder.
- **Both** `chain db folder assign FILE ID [--folder] FOLDER_ID --expected-revision TOKEN --yes [--stdin-json]`: Move an item to a folder.
- **Both** `chain db folder rm FILE FOLDER_ID --expected-revision TOKEN --yes [--stdin-json]`: Remove an empty folder other than the root. Alias: `chain db folder delete`.
- **Both** `chain db search FILE TEXT [--category CATEGORY] [--folder ID | --group ID] [--stdin-json] [--json]`: Search titles, tags, usernames and domains.
- **Both** `chain db inspect FILE ID [--stdin-json]`: Show fields, native attachment names and the current revision.
- **Both** `chain db show FILE ID [(--field FIELD | --totp) --reveal] [--stdin-json]`: Inspect an entry or reveal one value.
- **Both** `chain db get FILE ID --field FIELD --reveal [--stdin-json]`: Write one field to stdout as JSON.
- **Both** `chain db attachment import FILE SOURCE --label NAME [--stdin-json]`: Store a file up to 16 MiB as a new item.
- **Both** `chain db attachment read FILE ID --field FIELD --reveal [--stdin-json]`: Read a file item up to 16 MiB as JSON. Use attachment export for named binaries.
- **Both** `chain db attachment add FILE ID SOURCE --expected-revision TOKEN [--stdin-json]`: Attach a file up to 16 MiB to an existing entry.
- **Both** `chain db attachment rm FILE ID NAME --expected-revision TOKEN --yes [--stdin-json]`: Remove a native attachment from the current entry. Alias: `chain db attachment delete`.
- **Both** `chain db attachment export FILE ID NAME --output PATH --expected-revision TOKEN --reveal [--stdin-json]`: Save a native attachment to a new private file.
- **Both** `chain db add FILE --stdin-json [--allow-duplicate]`: Save an item from JSON.
- **Both** `chain db edit FILE ID [--field FIELD] --expected-revision TOKEN --stdin-json`: Change one field or replace a reviewed item.
- **Both** `chain db rm FILE ID --expected-revision TOKEN --yes [--stdin-json]`: Move an entry to the trash. Alias: `chain db delete`.
- **Both** `chain db trash list FILE [--stdin-json] [--json]`: List trashed items and revisions.
- **Both** `chain db trash restore FILE ID --expected-revision TOKEN [--stdin-json]`: Restore a trashed item.
- **Both** `chain db trash purge FILE ID --expected-revision TOKEN --yes [--stdin-json]`: Permanently delete a trashed item.
- **Both** `chain db backup FILE [--output] NEW_FILE [--stdin-json]`: Verify and copy an encrypted vault.
- **Both** `chain db recover BACKUP NEW_FILE [--stdin-json]`: Restore and register a new vault.

#### Items

- `chain search TEXT [--category CATEGORY] [--json]`: Search titles, tags, usernames and domains.
- `chain item list [--search TEXT] [--category CATEGORY | --codes] [--json]`: List items by title or category. Alias: `chain list`.
- `chain item inspect ID [--json]`: Show field names and tags without values. Alias: `chain inspect`.
- `chain show ID [(--field FIELD | --totp) --reveal]`: Inspect an item or reveal one value.
- `chain item get ID --field FIELD --reveal`: Reveal one field after authentication. Alias: `chain get`.
- `chain item create --stdin-json [--id UUID] [--allow-duplicate]`: Add an entry from JSON. Alias: `chain add`.
- `chain item edit ID --stdin-json [--expected-revision TOKEN] [--allow-category-change] [--allow-storage-policy-change]`: Edit an entry. Alias: `chain edit`.
- `chain item delete ID --yes [--permanent]`: Move an entry to the trash. Alias: `chain rm`.
- `chain login add --label NAME [--url URL] [--stdin-json]`: Save a login.
- `chain login list [--json]`: List saved logins.
- `chain login verify ID`: Check a login without revealing it.
- **Both** `chain generate --reveal [--kind password|pin|passphrase] [--length N] [--no-symbols] [--no-digits] [--words N] [--separator TEXT]`: Generate a password, PIN or passphrase.
- `chain clip ID (--field FIELD | --totp)`: Copy one field or code on Mac.
- `chain security check [--breaches]`: Review password health. Alias: `chain analyze`.

#### Vaults

- **Both** `chain vault list [--json]`: List vault names, local aliases and UUIDs.
- `chain vault alias (--vault UUID|ALIAS | --db UUID|ALIAS) --name NEW`: Change a local alias without renaming the vault.
- **Portable** `chain vault alias --db UUID|ALIAS --name NEW`: Change a local alias without renaming the vault.
- `chain vault status [--json]`: Show the vault, item count and grants. Alias: `chain status`.
- `chain vault init [--name NAME]`: Initialize the selected vault.
- `chain vault create --name NAME`: Create a Keychain vault (files and keys up to 16 KiB each).
- `chain vault rename --name NAME`: Rename the selected vault.
- `chain vault delete --yes`: Delete the selected vault if empty.
- `chain vault drive-folder`: Locate the Chain folder in iCloud Drive.

#### Folders

- `chain folder list`: Show names, IDs and the catalog revision.
- `chain folder create --name NAME`: Create a folder.
- `chain folder rename ID --name NAME --expected-revision TOKEN`: Rename a folder.
- `chain folder assign ITEM_ID (--folder FOLDER_ID | --clear) --expected-revision TOKEN`: Move an item into or out of a folder.
- `chain folder rm ID --expected-revision TOKEN --yes`: Delete a folder and keep its items. Alias: `chain folder delete`.
- `chain folder repair --expected-revision TOKEN --preserve-as UUID --yes`: Repair the folder catalog.

#### Favorites and trash

- `chain favorite list`: List favorites.
- `chain favorite get ITEM_ID`: Check whether an item is a favorite.
- `chain favorite add ITEM_ID --expected-revision TOKEN`: Mark an item as a favorite.
- `chain favorite rm ITEM_ID --expected-revision TOKEN`: Remove a favorite. Alias: `chain favorite delete`.
- `chain trash list [--summaries]`: List recently deleted items.
- `chain trash inspect ID [--expected-revision TOKEN]`: Inspect a deleted item.
- `chain trash restore ID --yes [--expected-revision TOKEN]`: Restore a deleted item.
- `chain trash purge ID --yes [--expected-revision TOKEN]`: Permanently delete a trashed item.

#### Codes and Wi-Fi

- `chain totp import --label NAME (--stdin | --qr-file PATH) [--login ID]`: Add an authenticator from stdin or a QR image.
- `chain totp link ID --login ID`: Link an authenticator to a login.
- `chain totp unlink ID`: Unlink an authenticator.
- `chain secret totp ID`: Generate a current code.
- `chain recovery-code add --label NAME [--service NAME] [--account NAME] --stdin`: Save a recovery code from stdin.
- `chain recovery-code list [--json]`: List recovery codes without values.
- `chain recovery-code use ID --yes --reveal [--expected-revision TOKEN]`: Reveal a code and mark it used.
- `chain wifi add --label NAME --ssid SSID --authentication WPA|WEP|nopass [--hidden] --stdin`: Save a network with its password from stdin.
- `chain wifi list [--json]`: List saved networks.
- `chain wifi qr ID --output PATH --reveal`: Save a Wi-Fi QR code to a new PNG.

#### Agents and audit

- `chain grant list [--agent NAME] [--json]`: Review existing grants.
- `chain grant preview (--agent NAME | --any-agent) --items IDS --fields FIELDS (--ttl SECONDS [--long-lived] | --until-revoked) [--approve-on-use]`: Check access before granting it.
- `chain grant add (--agent NAME | --any-agent) --items IDS --fields FIELDS (--ttl SECONDS [--long-lived] | --until-revoked) [--approve-on-use]`: Grant access to specific fields.
- `chain grant revoke ID`: Revoke one grant.
- `chain grant revoke-agent --agent NAME [--expected-revision TOKEN --yes [--include-any-agent]]`: Preview or revoke an agent's grants.
- `chain agent instructions`: Print safe instructions for a Chain MCP client.
- `chain agent access ((status|enable|disable) (--vault UUID|ALIAS | --db UUID|ALIAS) | (status|pause|resume) --device)`: Manage agent access for a vault or this Mac.
- `chain agent config (--vault UUID|ALIAS | --db UUID|ALIAS) --agent NAME --client CLIENT [--no-prompt]`: Print a scoped MCP configuration.
- **Portable** `chain agent config --db UUID|ALIAS --agent NAME --client CLIENT [--no-prompt]`: Print a scoped KeePass MCP configuration.
- `chain agent reference ID --field FIELD (--vault UUID|ALIAS | --db UUID|ALIAS)`: Make a vault-scoped reference without reading a value.
- `chain agent resolve URI (--vault UUID|ALIAS | --db UUID|ALIAS)`: Validate a reference and print chain_read arguments.
- `chain agent monitor --vault UUID|ALIAS --agent NAME [--limit N] [--details]`: Show recent Keychain receipts for one agent.
- `chain mcp [--vault UUID|ALIAS | --db UUID|ALIAS | --kdbx-vault UUID|ALIAS] --agent NAME [--no-prompt]`: Start an MCP server over stdio.
- **Portable** `chain mcp (--db UUID|ALIAS | --kdbx-vault UUID|ALIAS) --agent NAME [--no-prompt]`: Start an MCP server for a file vault over stdio.
- `chain audit [--actor human|agent:NAME] [--item ID] [--outcome OUTCOME] [--since ISO_DATE] [--until ISO_DATE] [--limit N]`: Show recent activity.
- `chain audit verify`: Scan the history for requests missing a final receipt.
- `chain audit capacity [--increase-mib 1024|2048|4096|8192]`: Check or raise the local Keychain vault history limit.
- `chain audit rotate`: Checkpoint the encrypted history and keep all receipts.

#### Developer keys

- `chain key discover [--home DIR] [--provider homebrew|macgpg|macports] [--json]`: Show OpenPGP fingerprints and signing availability.
- `chain key link NAME --fingerprint FINGERPRINT --vault UUID|ALIAS [--home DIR] [--provider homebrew|macgpg|macports]`: Link an existing GnuPG signer on this Mac.
- `chain key import SOURCE --label NAME (--vault UUID|ALIAS | --file PATH [--stdin-json])`: Store an OpenPGP or OpenSSH backup in Keys.
- **Portable** `chain key import SOURCE --label NAME --file PATH [--stdin-json]`: Store an OpenPGP or OpenSSH backup in Keys.
- `chain key list (--vault UUID|ALIAS | --file PATH [--stdin-json]) [--files] [--json]`: List linked OpenPGP signers or stored key files.
- **Portable** `chain key list --file PATH [--files] [--stdin-json] [--json]`: List stored key files.
- `chain key export ID --output PATH --expected-revision TOKEN --reveal (--vault UUID|ALIAS | --file PATH [--stdin-json])`: Save one reviewed key backup to a new private file.
- **Portable** `chain key export ID --output PATH --expected-revision TOKEN --reveal --file PATH [--stdin-json]`: Save one reviewed key backup to a new private file.
- `chain key refresh-label ID --expected-revision TOKEN --vault UUID|ALIAS`: Refresh one key file or signer label in Keychain Access.
- `chain git commit --key NAME -m MESSAGE --vault UUID|ALIAS`: Sign the staged changes with a linked OpenPGP key.
- `chain pass config --client opencode|hermes --agent NAME --vault UUID|ALIAS --item ID --operation OP --target NAME`: Preview a Chainpass connection without saving settings or granting access.
- `chain pass adopt --vault UUID|ALIAS --operation OP --target ID --stdin`: Save one project access token in iCloud Keychain with owner approval.
- `chain pass mcp --agent NAME --vault UUID|ALIAS --item ID --operation OP --target NAME`: Request one fixed Chainpass operation with Mac approval on every use.
- `chain git mcp --agent NAME --vault UUID|ALIAS --key ID --repo DIR`: Start a Git-only MCP connection for one trusted repository.
- `chain key ssh-add ID (--vault UUID|ALIAS | --file PATH)`: Load a selected SSH key into your current SSH agent for 15 minutes.
- `chain key aws-process ID --profile NAME (--vault UUID|ALIAS | --file PATH)`: Supply one static profile to an AWS credential_process pipe.

#### Backup and transfer

- `chain backup --output PATH [--password-stdin]`: Create an encrypted backup.
- `chain restore --file PATH [--apply] [--password-stdin]`: Preview restoring an encrypted backup.
- `chain import FORMAT (--file PATH | --stdin) [--apply]`: Preview an import from CSV or JSON.
- `chain export --json --reveal --output PATH [--format snapshot-json|chain-json]`: Export plaintext records to a new file.
- `chain attachment export ID --field FIELD --output PATH --reveal`: Save an attachment to a new file.
- `chain attachment import SOURCE --label NAME`: Store a file up to 16 KiB in iCloud Keychain.
- `chain attachment read ID --field FIELD --reveal`: Read a small attachment as JSON with a name and base64 data.

#### Fields and records

- `chain secret add --label NAME --category CATEGORY --stdin [--field FIELD]`: Add a field value from stdin.
- `chain secret update ID --field FIELD --stdin [--label NAME] [--expected-revision TOKEN]`: Update a field from stdin.
- `chain secret list [--search TEXT] [--category CATEGORY | --codes] [--json]`: List item metadata. Alias: `chain ls`.
- `chain secret get ID --field FIELD --reveal`: Reveal a single field.
- `chain secret delete ID --yes [--permanent]`: Trash an item or delete it permanently.
- `chain record add --stdin-json [--id UUID] [--allow-duplicate]`: Add a complete record.
- `chain record replace ID --stdin-json [--expected-revision TOKEN] [--allow-category-change] [--allow-storage-policy-change]`: Replace a complete record.
- `chain record inspect ID [--json]`: Inspect record metadata.
- `chain record get ID --reveal`: Reveal a whole record and its revision.

#### Files

- `chain files inspect PATH`: Check the file vault format.
- `chain files add PATH --label NAME --stdin`: Register a file vault using stdin.
- `chain files list [--json]`: List registered file vaults.
- `chain files mounters --engine PATH`: List providers from the selected file vault engine.
- `chain files unlock ID --engine PATH --mounter PROVIDER [--mount PATH]`: Unlock a registered file vault.

#### Diagnostics and integration

- `chain capabilities [--json]`: Report backend features and limits as JSON.
- **Both** `chain engine self-test [--require-rust]`: Test the engine with sample data.
- `chain serve --stdio [--exit-on-lock] [--mac-password]`: Start a locked owner session over JSON-RPC.

<!-- catalog:end -->

## File vaults

`kdbx` works wherever `db` starts a database command. With the leading `--vault PATH` form, omit `db` and the `FILE` argument. It supports `ls`, `list`, `search`, `show`, `inspect`, `get`, `clip`, `add`, `edit`, `rm`, `delete`, `analyze`, `status`, `audit`, `backup`, `import`, `mkdir`, `mv`, `rmdir` and all the two-word `favorite`, `folder`, `attachment` and `trash` actions above. Use `db` explicitly for `create`, `info`, `change-key`, `merge` and `recover`. Database clipboard access requires the signed Mac host.

Other accepted file spellings (after `db` or `kdbx`, with the same remaining arguments):

| Action                                                         | Other spellings                                                                |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `info`, `change-key`                                           | `db-info`, `db-edit` respectively                                              |
| `favorite list`, `favorite get`, `favorite add`, `favorite rm` | `favorites`, `favorite-get`, `favorite-add`, `favorite-remove` respectively    |
| `folder list`, `folder create`, `folder rename`                | `folders` or `groups`, `mkdir`, `folder-rename` or `group-rename` respectively |
| `folder assign`, `folder rm`                                   | `mv`, `rmdir` respectively                                                     |
| `attachment import`, `attachment read`                         | `import-file`, `attachment` respectively                                       |
| `attachment add`, `attachment rm`, `attachment export`         | `attachment-import`, `attachment-rm`, `attachment-export` respectively         |
| `trash list`, `trash restore`, `trash purge`                   | `trash-list`, `restore`, `purge` respectively                                  |

`favorite rm`, `folder rm` and `attachment rm` also accept `remove` or `delete` in place of `rm`. `folder assign` accepts the destination either positionally or after `--folder`. `backup` accepts its new filename either positionally or after `--output`. `list --trash` excludes all active-item filters. `--group` and `--folder` select direct children of one folder.

Each operation asks for the file factors or accepts a single UTF-8 object up to 1 MiB with `--stdin-json`. Supply `masterPassword` and, when required, `keyFile` with the key file path. Use a private pipe. See the [KeePass examples](keepass-vaults.md).

- `add` and `edit` require `--stdin-json`. Include `record` for creation or full replacement. For `edit --field`, include `value` instead. `--allow-duplicate` permits a repeated title in the same category on `add`.
- Copy the entire `revision` from a fresh read. Item tokens combine the revision and file digest with `@`; folder tokens combine the folder UUID and digest. Use the parent token for folder creation and the item token for assignment. Refresh after each save.
- `change-key` uses the 64-hex revision from `db info` and a `newFactors` object. Omitting `keyFile` inside `newFactors` removes that requirement. Keep the old factors for backups.
- `import` accepts `apple-csv`, `chrome-csv`, `firefox-csv` or `generic-csv`. `merge` takes the second file, common ancestor and a new output location. Supply `otherFactors` and `baseFactors` for the extra files. Preview first, then use the same inputs with `--apply --expected-revision TOKEN` from that preview. Both flags are required together.
- `attachment import` creates a file item. `attachment add` puts a named binary on an existing entry. KeePass accepts up to 16 MiB per import. Use an absolute source path and a new name. `attachment export` writes unencrypted bytes to a new file. Removing the attachment can leave copies in entry history and backups.

## Keychain

Use `chain vault list --json` for names, aliases and IDs. An empty vault can be deleted with `vault delete --yes`. `vault init` defaults to `Personal`. `setup --url` requires `--login`. The startup preference for bare `chain` has no effect on command scope.

On Mac, `macDefault: true` marks the explicit opening choice in the app. Bare `chain` honors a terminal default first. The Mac default can be used only for a visible Keychain vault or a KeePass file already registered at the same path. `chain tui` always opens the manager. Setting `CHAIN_HOME` isolates the terminal catalog from the app’s file list and opening choice. The AutoFill save destination never selects a command target.

### Vault aliases

Wherever a command takes a vault UUID, you can use its local alias instead. Choose `--vault` for Keychain and `--db` for a KeePass registration. Legacy `--kdbx-vault` takes the same alias as `--db`. Item, link, folder and grant IDs still require UUIDs. A file path remains a path.

`My Company` becomes `my-company`. Chain uses `my-company-2`, then `my-company-3` if the alias is taken, including by the other storage type. Names with no ASCII letters or digits start at `vault`. Choose 1 to 64 lowercase ASCII letters, digits and single hyphens. Keep hyphens between words. UUIDs are reserved.

```sh
chain vault list --json
chain --vault my-company status
chain vault alias --vault my-company --name work
chain vault alias --db my-company-2 --name work-file
chain agent config --client opencode --agent build --db work-file
```

Changing the alias leaves the name, file and UUID alone. Renaming the vault keeps the alias. Old aliases stop resolving and stay reserved for that registration. Use the same device and catalog (`CHAIN_HOME`) as the sharing window. An app-only file needs its registered sharing catalog before terminal access. The signed Mac app and CLI share the default alias registry. Separate catalogs can have different aliases. Generated agent configurations and `chain://` references always use UUIDs.

If an alias is missing, run `chain vault list` and check the storage type and registration UUID. If alias storage is unavailable, use the UUID directly. Preserve the local alias file so old names stay reserved. A duplicate or retired alias belongs to its original registration. Choose a new name, such as `work-2`.

### Items and folders

- `add` means `item create` and requires `--stdin-json`. Use `secret add` for one value. `edit ID --field FIELD --stdin [--label NAME] [--expected-revision TOKEN]` runs `secret update`. Without `--field`, `edit` is `item edit`. `delete` also means `item delete`. `list` and `ls` use the item and secret list routes respectively. `show ID` inspects; add a field or `--totp` with `--reveal` to read it.
- For `item create`, `item edit`, `record add` and `record replace`, pipe the record itself. Example: `{"version":1,"label":"Fixture","category":"secure-note","fields":{"value":"synthetic"}}`. Use version 2 with `fieldTypes` and version 3 with `metadata`. Check `chain capabilities --json` for supported record types and limits. Some categories have dedicated workflows. A category in a filter does not imply it can be created or granted.
- `login add --stdin-json` accepts `username` and `password`; put the site in `--url`. Otherwise use the hidden prompt. `secret add` uses `password` for a password record and `value` otherwise unless `--field` selects another field. `--stdin` sends the value directly. Avoid a trailing newline. Fields and metadata each have a 16 KiB limit as reported by `capabilities`.
- Use a current revision from `show`, `record inspect` or the relevant list. Record revisions are UUIDs or `legacy-` followed by 64 hex digits. Pass optional `--expected-revision` to reject stale edits. Full replacement needs separate consent for category or storage-policy changes. A normal delete moves the record to Trash; `--permanent` and `trash purge` permanently remove it.
- `project` mirrors `folder` with `--project` in place of `--folder` on assignment. `folder rm`, `project rm` and `favorite rm` also take `delete` or `remove` as the action. Use the folder catalog revision for catalog changes and the item revision for assignments and favorites. `--clear` removes an assignment. Review the damaged catalog before `repair` and supply a fresh preservation UUID.
- `generate` prints a value and requires `--reveal`. Default password: 24 characters, range 4 to 128. Only passwords take `--no-symbols` or `--no-digits`. PINs default to 6 digits, range 4 to 12. Passphrases take 6 to 12 words (default 6); separators are `-` (default), `.`, `_` or a single space. Use `--words` and `--separator` only for passphrases.
- `totp import` reads an `otpauth` URI or a private PNG. `secret totp` prints the current code and timing information. `clip` clears the clipboard after at most 30 seconds or at code expiry. `recovery-code add` takes one code; `use` marks it used and reveals it. Wi-Fi `nopass` still takes `--stdin` with empty input. The QR image contains the network credentials.
- `security check --breaches` sends five-character hash prefixes to `api.pwnedpasswords.com`. Omit the flag to check locally.

### Transfers and local files

`backup` and `restore` use a separate recovery password of 16 to 512 UTF-8 bytes. Use the hidden prompt or `--password-stdin`. Preview `restore` before adding `--apply`. Restoring records does not restore grants. Keychain `import` takes the four CSV formats listed above or `chain-json`, from one file or stdin. `--apply` writes the previewed records. `export` writes plaintext; choose `chain-json` for reimport. New credentials and attachments use iCloud Keychain. The `--local-only` option has been removed.

`files` operates on Cryptomator vaults. Use absolute engine and mount paths. Pick a provider from `files mounters`. Use an empty mount directory for a filesystem provider; omit `--mount` for `org.cryptomator.frontend.webdav.mount.FallbackMounter`.

`serve --stdio` starts the locked owner JSON-RPC interface. `--exit-on-lock` ends that process on lock; `--mac-password` selects Mac password authentication. Keep this interface private. Agent clients use MCP.

## Agents and grants

Agent names contain 1 to 64 ASCII characters. Start with a letter or digit, then use letters, digits, `.`, `_` or `-`. Choose a specific agent when possible. `--any-agent` shares a grant across agents. `--items` takes up to 100 comma-separated UUIDs; `--fields` takes up to 32 comma-separated names, each up to 64 UTF-8 bytes. `*` is invalid. Active device and vault access are prerequisites. Enabling access or printing a client configuration never creates a grant.

- Preview the same scope before `grant add`. Use a positive `--ttl` in seconds, up to 86,400 normally or 31,536,000 with `--long-lived`. `--until-revoked` excludes both TTL flags. `--approve-on-use` requires a fresh decision for each use.
- `grant revoke` takes a single grant ID. `grant revoke-agent --agent NAME` previews the change. Apply with `--expected-revision TOKEN --yes`. `--include-any-agent` also removes shared grants, affecting other agents. Disabling vault access or pausing the device preserves grants.
- `agent config` supports `opencode`, `hermes`, `claude`, `cursor` and `vscode`. Review its output before installation. `agent reference` and `agent resolve` use `chain://keychain/VAULT_UUID/ITEM_UUID/FIELD` or `chain://db/VAULT_UUID/ITEM_UUID/FIELD`. Use the matching lowercase vault UUID. Reference fields take 1 to 64 ASCII letters, numbers, dots, underscores or hyphens except `.` and `..`. Resolving returns call arguments without reading the field.
- `agent monitor` is a single Keychain snapshot, limit 1 to 100 (default 100). `--details` requires Mac authentication and wraps each `event` with receipt metadata. For a Chainpass check the `fields` array contains the tool name. `audit` accepts `human` or `agent:NAME`, item UUID, outcomes `started`, `succeeded`, `denied`, `failed`, ISO 8601 dates and limit 1 to 10,000 (default 100). Keep `--since` before `--until`. `audit verify` and `audit rotate` have no filter flags.

## Key files

Check `chain help key import` first. The new backup commands require a build newer than Mac CLI `0.5.0-beta.1` (build 14). Select exactly one vault: `--file` takes an absolute KeePass path and `--vault` takes a Chain Keychain UUID or alias on Mac.

```sh
chain key import "$SOURCE" --label "Work signing backup" --file "$DATABASE"
chain key list --file "$DATABASE" --json
chain key export "$ID" --file "$DATABASE" --expected-revision "$REVISION" --output "$NEW_FILE" --reveal
```

Use an absolute path to a private, owner-readable regular file. Keychain accepts up to 16 KiB per key and KeePass up to 16 MiB. On Mac use mode `0600` with no extended ACL. Chain recognizes binary or armored OpenPGP key exports and OpenSSH private key blocks. Verify the fingerprint and passphrase protection with the original tool before importing. Chain keeps the original file and stores a copy with its source path in the encrypted record. The import returns the new item ID. A duplicate title in the same category stops the import.

```sh
chain key import "$SOURCE" --label "Work signing backup" --vault "$VAULT_ID"
chain key list --files --vault "$VAULT_ID" --json
chain key export "$ID" --vault "$VAULT_ID" --expected-revision "$REVISION" --output "$NEW_FILE" --reveal
```

Keychain backups use iCloud Keychain. Omit `--files` there to list device-only signer links. KeePass always lists backups. The backup list returns `id`, `label` and `revision`, plus `storagePolicy` on Keychain. Existing files can also appear in Keys based on their name or header. A backup grants no signing permission or agent access.

Review the ID and revision from the same row before exporting. KeePass includes the database digest in that token, so a change anywhere in the file requires a fresh review. Choose a new absolute destination outside sync. The exported bytes retain only the original file's protection. Chain refuses to overwrite an existing file or export one piece of a multipart backup. Use the app for multipart exports. On success the CLI prints `{"exported":true}`.

For older records that still say **Secure Note** in Keychain Access, run `chain key refresh-label ID --expected-revision TOKEN --vault UUID`. Use the `revision` from the file list or, for a signer, from `chain key list --vault UUID --json`. After Mac authentication, Chain updates only the label and description of that item.

## Signing

Use an existing private GnuPG home you own. Discovery checks `--home`, then `GNUPGHOME`, then `~/.gnupg`. Select a provider explicitly if needed. Verify the full 40- or 64-hex signing fingerprint, including the subkey where applicable. Only `signer` and `token` rows can be linked. Homebrew and MacGPG have been tested with disposable local keys. MacPorts and physical tokens still need testing.

```sh
chain key discover --json
chain key link work --fingerprint "$SIGNING_FINGERPRINT" --vault "$VAULT_ID"
chain key list --vault "$VAULT_ID" --json
chain git commit --key work -m "Update release notes" --vault "$VAULT_ID"
```

Link names follow the agent character rules with a 48-character limit. Use the exact name for `git commit`. The device-only record contains a public fingerprint and provider and keyring locations. GnuPG or the token retains the private key. Duplicate names and fingerprints are rejected. Moving the link to Trash with `chain rm "$LINK_ID" --yes --vault "$VAULT_ID"` disables it. A replaced home or upgraded executable can require a new review and link.

Run Git from a trusted worktree root with changes already staged. Only initial and ordinary single-parent commits with matching author and committer are supported. Git runs local hooks. The owner reviews the Git operation and the submitted commit separately. GnuPG may prompt for its passphrase. Chain leaves Git signing settings alone.

The SSH and AWS commands use adopted files. Choose one Keychain UUID or KeePass path. `ssh-add` needs a running SSH agent and `SSH_AUTH_SOCK`. `aws-process` supplies a selected static profile to an AWS credential process through a pipe. AWS receives usable credentials. Both commands require owner authorization and are unavailable to MCP.

## MCP calls

Start one server per scope. Ordinary Keychain MCP defaults to the original vault if `--vault` is omitted. For KeePass, open a sharing window and use its registration UUID or alias. On portable builds, run `chain agent config --db ALIAS --agent NAME --client CLIENT` to print the launcher with a fixed UUID. `--kdbx-vault` is the legacy spelling for `mcp --db`. `--no-prompt` denies reads that require approval.

```sh
chain mcp --vault "$VAULT_ID" --agent build
chain mcp --db "$REGISTRATION_ID" --agent build --no-prompt
chain git mcp --agent build --vault "$VAULT_ID" --key "$LINK_ID" --repo "$WORKTREE"
chain pass mcp --agent build --vault "$VAULT_ID" --item "$ITEM_ID" --operation aws-identity --target work
```

Send one JSON-RPC 2.0 object per line on stdio. `initialize` takes `protocolVersion`, `clientInfo` with `name` and `version`, and `capabilities`. Supported versions are `2025-06-18` and `2025-11-25`. Check the negotiated version. Send `notifications/initialized`, then `tools/list` and `tools/call`. `ping` checks liveness. `notifications/cancelled` takes `requestId`. Supply only `name`, `arguments` and optional `_meta` to `tools/call`. Tool arguments reject extra properties.

| Connection              | Tool                     | Result in `result.content[0].text` (parse as JSON)                       |
| ----------------------- | ------------------------ | ------------------------------------------------------------------------ |
| Ordinary                | `chain_list`             | Granted item summaries. With `limit`, returns `items` and `nextCursor`.  |
| Ordinary or scoped read | `chain_read`             | `{"value":"…"}` for one permitted field. The client receives the secret. |
| Ordinary                | `chain_audit`            | Recent receipts for this agent.                                          |
| Git only                | `chain_git_commit`       | `{"commit":"…"}` containing the new Git object ID.                       |
| Chainpass AWS           | `chainpass_aws_identity` | `{"account":"123456789012"}` with the account number.                    |
| Other Chainpass checks  | One `chainpass_*` tool   | `{"verified":true}` on a successful check.                               |

`pass mcp` fixes one Keychain item, operation and target. See [Chainpass setup](mcp.md#check-a-credential-with-chainpass-on-mac) for the accepted targets. Send `{}` with a fresh call ID. The Mac owner must approve each request. Never retry automatically.

See [all arguments](#mcp-arguments). For example, call `chain_list` with `{"search":"Fixture","limit":10,"includeFields":true}`. Search matches titles. Both `cursor` and `includeFields` require `limit`, even if `includeFields` is false. Keep the same filters and page size when passing `nextCursor` as `cursor`. `fieldScopes` describes allowed names, types, approval and expiry. Call `chain_read` with `{"id":"00000000-0000-0000-0000-000000000042","field":"value"}`. Call `chain_audit` with `{}`.

Negotiating `capabilities.experimental` as `{"chain/scoped-read":{"version":"1"}}` exposes only `chain_read`. The client must already know the UUID and field. Ordinary and scoped connections cannot add signing tools. No MCP connection can change grants or run arbitrary commands.

`git mcp` fixes an absolute repository root and the link **UUID** and revision at launch. Both access switches must be active. Send only `{"message":"Update release notes"}`. Use one line of 1 to 120 UTF-8 bytes, without control characters or surrounding whitespace. The client cannot stage files, choose a signer, change repositories or submit arbitrary bytes for signing. Every request needs owner approval. The limit is five signing requests per rolling minute per connection.

Requests and responses are limited to 1 MiB each. The tool budget starts at 20 calls and refills at one per second. The frame budget starts at 128 and refills at 64 per second. The Mac stdio deadline is 60 seconds per active request, including approval. See [MCP setup and examples](mcp.md).

## Errors

Read the exit status and stderr. Mac `--json-errors` returns `error.code`, `message` and `mayHaveCommitted`. Check `field`, `invalidRows`, `importProgress` and `restoreProgress` when present. On a conflict, reread the item and review its current revision. After a possible write, check the destination or audit history before resubmitting. Avoid logging stdin, revealed values and raw MCP responses.

For MCP tool failures, check `result.isError` and `result.structuredContent.error`. A JSON-RPC `error` instead indicates a request or protocol problem. Follow the tool's `retry` field:

| Value                 | Action                                                                         |
| --------------------- | ------------------------------------------------------------------------------ |
| `correctInput`        | Fix the arguments or bounds. Keep the original permission scope.               |
| `refresh`             | Refresh granted metadata and confirm the item and field.                       |
| `backoff`             | Wait at least `retryAfterSeconds` (60 seconds).                                |
| `ownerAuthentication` | Wait for the owner to authenticate.                                            |
| `ownerReview`         | Stop and ask the owner to check access, audit history or the reported failure. |
| `explicitRequest`     | Wait for a new request after cancellation.                                     |

After a Git timeout, cancellation, lost response or uncertain result, inspect `git log -1` and `git status`. Never retry a signing request automatically.
