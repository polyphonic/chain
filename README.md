# Chain

<p align="center">
  <img src="chain.png" alt="A gold chain" width="720">
</p>

<p align="center">
  <strong
    >We're not asking you to trust us. We're asking you to trust
    yourself.</strong
  >
</p>

Chain is a password manager for the Mac terminal. Open a KeePass `.kdbx` file you already have, or keep credentials in a Chain vault in iCloud Keychain. The file still opens in other KeePass apps. The vault stays on your devices.

Search a login, copy a verification code, or let an agent read one field through MCP. You pick the field. The host that asked receives only that value.

## Install the CLI beta

Apple silicon and macOS 15 or later. `0.5.0-beta.1` is the first native release. Versions `0.4.2` and `1.0.0` on npm are an unrelated package that used this name. Check [the current default](https://registry.npmjs.org/chain/latest) against the [signed releases](https://github.com/polyphonic/chain/releases) before you install.

Choose one installer. Both provide the `chain` command.

```sh
brew install polyphonic/chain/tap
```

With arm64 Node.js 22 or later, you can use npm instead:

```sh
npm install -g chain
```

```sh
chain --version
chain tui --demo
```

Try the demo with sample logins. Press `/` to search, Enter to open a result and Ctrl-L to lock. When you’re ready to use your own vault, run `chain tui`.

## The same login in Safari

If you already keep your logins in a KeePass file, you can open that file in [Chain for Mac](https://chainpasswords.com/) and select Chain in AutoFill settings. The Mac app also puts verification codes in the menu bar. The CLI works on its own, even when the app is closed.

The [app beta waitlist](https://chainpasswords.com/beta) covers Mac, iPhone and iPad. Invitations are separate from the CLI beta.

## Build from source

Each native release includes [checksums and signatures](https://github.com/polyphonic/chain/blob/production/docs/release-keys.md) and [source for rebuilding the CLI](https://github.com/polyphonic/chain/blob/production/docs/rebuilding.md). Install Rust 1.89 with rustup. On macOS, install Xcode and its command-line tools, Python 3.12+ and Zig 0.17.1. The Mac build compiles OpenTUI without video support. `make preview` opens an in-memory demo. See [terminal controls](https://github.com/polyphonic/chain/blob/production/rust/chain-tui/README.md).

```sh
make preview
rust/target/release/chain-tui /absolute/path/to/Personal.kdbx
```

For a real Keychain vault, follow the [signed Mac build](https://github.com/polyphonic/chain/blob/production/docs/apple-signing.md). An ordinary development executable cannot access the provisioned group.

## Find a command

The [CLI and MCP reference](https://github.com/polyphonic/chain/blob/production/docs/command-reference.md) lists flags, aliases, supported vaults and every tool argument.

Run `chain vault list` for names, local aliases and UUIDs. **My Company** gets `my-company`. If that alias is taken, Chain tries `my-company-2`, then `my-company-3`. Rename the vault and its alias stays the same. Change just the alias with `chain vault alias --vault my-company --name work` for Keychain or `chain vault alias --db my-company-2 --name work-file` for a KeePass registration.

For a [Chainpass check](https://github.com/polyphonic/chain/blob/production/docs/mcp.md#check-a-credential-with-chainpass-on-mac), the owner chooses one item and destination. For example, the agent can ask which AWS account a profile belongs to. After Mac approval, the agent receives the account number. The AWS CLI receives the credential. In the Mac app, [Settings → Agents](https://github.com/polyphonic/chain/blob/production/docs/mcp.md#control-access-on-mac) lets you pause agent access across all vaults.

The [Chain skill](https://github.com/polyphonic/chain/blob/production/skills/chain/SKILL.md) covers Chainpass, scoped reads and owner-approved Git commits. See [skill installation](https://github.com/polyphonic/chain/blob/production/docs/mcp.md#install-the-chain-skill) for local testing, the Skills CLI and Claude Code.

Run `chain tui` to open the vault manager. Select a vault and press `d` to set or clear the terminal default. Bare `chain` opens that vault first. Without a terminal preference, the signed Mac terminal follows the app’s explicit **Default vault** if it recognizes the registration. Otherwise it opens the manager. Press `r` to remove a registration and keep its contents.

Use `chain menu` to search commands from your shell. Type a few words, move with Up and Down, then press Enter to print the selected command's help. Esc closes the menu. Browsing commands never opens a vault or runs the selection.

```sh
chain --help              # Everyday commands
chain help --all          # Full index for this build
chain help db attachment  # File attachment commands
chain tui --demo          # Try the library with sample data
```

Use `chain --vault UUID` for Apple Keychain or `chain --vault /absolute/path/to/file.kdbx` for a file. Both accept `ls`, `search`, `show`, `clip`, `add`, `edit`, `rm` and `analyze`. A file command asks for the master password and any required key file.

The [command index](https://github.com/polyphonic/chain/blob/production/docs/commands.md) groups related actions. For example, `favorite add` marks an item, `favorite rm` unmarks it and `trash restore` brings a deleted item back. Run `chain help favorite add` for Keychain syntax or `chain help db favorite add` for file syntax.

Folders organize entries. Categories show matching entries across folders. For example, an API key in the Work folder also appears in Secrets. Environment files appear in Files. A file vault stores folders as native groups. Keychain uses a flat folder index.

For scripts, `chain help --json` prints a versioned catalog. Narrow it to a group or action with `chain help item --json` or `chain help item inspect --json`. Use `chain capabilities --json` on Mac to check backend support. The catalog describes command syntax, not permissions.

Commands marked `[--json]` show a readable summary in an interactive terminal and write JSON when piped. Use `--json` to request JSON in a terminal, `--json-errors` for structured errors on stderr, or `NO_COLOR=1` for plain help. Piping `chain menu` prints the index. Agents use the [MCP server](https://github.com/polyphonic/chain/blob/production/docs/mcp.md) for granted reads.

## Read one field on Mac

Pass the UUID from the Apple Keychain section on each command. The startup preference affects only bare `chain`. Apple commands without `--vault` still use the original default Keychain vault.

```sh
chain --vault UUID list
chain --vault UUID inspect ID
chain --vault UUID clip ID --field password
chain --vault UUID get ID --field password --reveal
```

Replace `UUID` with the vault ID and `ID` with an item ID from the list. `inspect` shows field names without values. Use `password` for a login or the field shown for your API key, usually `value`. `get` is short for `item get`. After authentication, it prints the secret to stdout as `{"value":"synthetic-example"}`.

`clip` returns only `{"copied":true}`. The Mac clipboard clears after 30 seconds or when the code expires, whichever comes first. A later copy stays intact. Use `ls --codes` to find authenticators and logins with a code, then `clip ID --totp` to copy the current code. Other apps can read the clipboard before it clears.

`chain generate --reveal` prints a generated password as JSON. Use `--kind pin` or `--kind passphrase` for other formats. The standalone Rust executable supports the same three choices.

Chain saves new Keychain credentials with synchronization enabled. Turn on iCloud Keychain on each approved device using the same Apple Account. Apple controls delivery. Existing device-only items, signing links and permissions stay on the Mac. You can opt into encrypted access history sync in the app’s **Settings → Vaults**. Chain vaults are separate from the Apple Passwords library.

Both vault types support `ls`, `show` and `analyze`. For example, `chain --vault UUID show ID` inspects an item. Add `--field username --reveal` to read one field or use `--totp --reveal` with an authenticator ID. `analyze` checks for weak and reused passwords locally.

To update a Keychain field, pipe the new value to `chain --vault UUID edit ID --field password --stdin --expected-revision TOKEN`. Copy `TOKEN` from the top-level `revision` in `show`. If the item changed since you inspected it, Chain refuses the update. For a file, use [edit with --field](https://github.com/polyphonic/chain/blob/production/docs/keepass-vaults.md#edit-one-field).

`get` and `show` return the current code for an authenticator field. For attachments, use the attachment commands. For a recovery code, use `recovery-code use` on Mac or **Consume recovery code** in the KeePass library.

## Use a KeePass file

In the signed Mac library, choose **Create in iCloud Drive**. Confirm the filename in the Chain folder or choose another location. Each command unlocks the file separately.

```sh
chain db create "$HOME/Example.kdbx"
chain db info "$HOME/Example.kdbx"
chain --vault "$HOME/Example.kdbx" ls
chain --vault "$HOME/Example.kdbx" show ID
chain --vault "$HOME/Example.kdbx" clip ID --field password
```

Use F2 to add a login interactively. `chain help db` lists file operations. Existing `kdbx` commands still work. The [file vault guide](https://github.com/polyphonic/chain/blob/production/docs/keepass-vaults.md) covers private input, editing, backups and conflicts.

## Store a small file

In an Apple Keychain vault, open **Import and recovery** (`I`) and choose **Import a small file**. Enter the absolute path and a title. Check the size and destination before typing `IMPORT`. In a KeePass vault, press F2 and choose **Import a small file**.

```sh
chain --vault UUID attachment import /absolute/path/.env --label Example
chain --vault /absolute/path/Example.kdbx attachment import /absolute/path/.env --label Example
```

Keychain attachments use iCloud Keychain. KeePass attachments travel with the database. Both commands preserve the filename and up to 8 KiB of data. The original file stays on disk. Chain treats `.env` as a file without interpreting individual variables.

### Find a key backup

Open **Keys** in the terminal or run `chain key list --files --vault UUID` for a Keychain vault. This lists file titles, IDs and storage policies. `iCloud` means the item can sync. Check a second approved device to confirm it arrived.

Chain recognizes common key filenames and checks for a key header in `.key` and `.pem` files. These hints help you find a backup under **Keys** and **Files**. They do not validate a key or enable signing. The portable record category for these files and signer links is `secure-note`.

If Keychain Access still shows **Secure Note** for an older entry, use the `id` and `revision` from `chain key list --files --vault UUID --json` for a file, or omit `--files` for a signer. Run `chain key refresh-label ID --expected-revision TOKEN --vault UUID` to update that item's label and description.

## Sign a Git commit with an existing OpenPGP key on Mac

In `chain tui`, open **Settings → OpenPGP signing**. Choose a Keychain vault, then **Find a signer** or **Choose a GnuPG home**. To commit, start the terminal in the worktree root and choose **Linked signers → your signer → Commit staged changes**.

Run `chain key discover` to inspect your existing GnuPG home. Choose a row marked `signer` or `token` and copy its full fingerprint. A certificate can have several subkeys with different uses. A token may need to be connected when you sign.

```sh
chain key discover
chain key link work --fingerprint FINGERPRINT --vault UUID
chain key list --vault UUID
```

Chain checks `GNUPGHOME`, then `~/.gnupg` if the variable is unset. For another trusted keyring, pass `--home /absolute/path` to both `discover` and `link`. To select an installation, add `--provider homebrew`, `--provider macgpg` or `--provider macports`. The directory must be private to your account. GnuPG may start its agent and maintain locks or trust data during discovery.

The signed CLI saves `OpenPGP: work` as a local link in the selected Chain Keychain vault. It contains public fingerprints and a reference to the installation and keyring. **Keep the complete keyring and its backups.** GnuPG handles your private key and any passphrase prompt.

To unlink a signer, find its item ID with `chain key list --vault UUID`. Run `chain rm ID --yes --vault UUID` to move the link to Trash. This leaves the keyring in place. After a provider upgrade or a change of keyring, you may need to unlink the old reference, check the fingerprint and link it again.

From the root of a trusted Git worktree, stage the changes yourself, then run:

```sh
git diff --cached
chain git commit --key work -m "Update the examples" --vault UUID
```

The first Mac prompt allows Git and local hooks to run. The second asks you to sign the commit Git submitted. Check the signer, repository, branch, author, parent, tree and subject. Deny the request if you can’t see the full details. Use a single line of up to 120 UTF-8 bytes. Chain supports initial and single-parent commits with matching author and committer. It leaves Git’s signing settings alone.

If the command stops, check `git log -1` and `git status` before retrying. Git may already have created the commit when Chain reports a failed final check. With `--json-errors`, look for `mayHaveCommitted: true`.

Agents need a [separate Git connection](https://github.com/polyphonic/chain/blob/production/docs/mcp.md#request-a-signed-git-commit-on-mac) and owner approval for each commit. Signing links require macOS and a Chain Keychain vault. These commands do not generate keys or import private files.

## Use a stored SSH key or AWS profile on Mac

Use the ID of a file item with an `attachment` field. Select a Keychain vault with `--vault UUID` or a KeePass file with `--file /absolute/path/to/vault.kdbx`. KeePass asks for the master password and optional key file in a terminal. Both commands require the owner. MCP has no access to these commands.

```sh
chain key ssh-add ID --vault UUID
```

This passes the selected key to `/usr/bin/ssh-add` over a pipe. Check that `SSH_AUTH_SOCK` points to an agent you trust. The agent can use the key for 15 minutes, even if you lock Chain. Keep your original key until you’ve tested access and recovery.

For a file of static AWS credentials, create a separate profile in `~/.aws/config`. Replace the executable path, item ID, stored profile name and vault UUID:

```ini
[profile chain-example]
credential_process = /absolute/path/to/chain key aws-process ID --profile work --vault UUID
```

AWS receives usable credentials for the selected profile. Only use this with a trusted consumer: any process reading the pipe can see the JSON. Existing static credentials can take precedence. The file may contain access key IDs, secret access keys and optional session tokens. Chain won’t run another provider or refresh expired tokens. Remove the new profile to undo this change.

[Vault files](https://github.com/polyphonic/chain/blob/production/docs/keepass-vaults.md) · [Agent access](https://github.com/polyphonic/chain/blob/production/docs/mcp.md) · [Backup and restore](https://github.com/polyphonic/chain/blob/production/docs/recovery.md) · [Security boundaries](https://github.com/polyphonic/chain/blob/production/docs/threat-model.md) · [Design guide](https://github.com/polyphonic/chain/blob/production/brand/GUIDE.md)

## Project policy

Chain core is open source. We are not accepting contributions for this beta. That can change later. Until it does, maintainers review every change to vault access, signing and the release build before it lands. Join the Discord for how that review works.

[Report bugs](https://github.com/polyphonic/chain/issues) with sample data. If you find a security issue, [report it privately](https://github.com/polyphonic/chain/blob/production/SECURITY.md). Never attach a real vault or credentials.

## License

Chain core is available under the [GNU GPL version 3 only](https://github.com/polyphonic/chain/blob/production/LICENSE). If you distribute a modified version under this license, your recipients get the same GPL rights. For binaries, you must also provide access to the corresponding source under the GPL. You can keep private changes private.

Contact Polyphonic for separate commercial licensing. See [NOTICE](https://github.com/polyphonic/chain/blob/production/NOTICE) for the licenses included with binaries.
