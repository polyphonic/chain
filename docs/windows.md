# Windows development build

Use a disposable Windows account and synthetic records. `chain-tui.exe` runs the CLI, terminal interface and MCP server. You can also name the executable `chain.exe`. Keep the matching `opentui.dll` beside it. The public macOS package has a different command catalog.

## Build and check

Windows uses the shared SQLCipher history store. For GNU builds, link OpenSSL statically. Check the `openssl-src` crate against the checksum in the repository’s [Cargo.lock](../Cargo.lock) before extracting it. Run these commands from its `openssl/` directory with an MSYS2 shell, GNU Make, Perl with `IPC::Cmd`, and the target compiler on `PATH`:

```sh
perl ./Configure mingw64 --prefix=C:/ChainOpenSSL --libdir=lib no-shared no-module no-tests no-comp no-zlib no-zlib-dynamic no-legacy no-ssl3 no-apps no-autoload-config
make -s -j4 build_libs PERL=perl
mkdir -p lib
cp libcrypto.a libssl.a lib/
```

Use a separate source directory for ARM64. Replace `mingw64` with `mingwarm64 --cross-compile-prefix=aarch64-w64-mingw32-`. In the PowerShell build session, set `X86_64_PC_WINDOWS_GNU_OPENSSL_DIR` or `AARCH64_PC_WINDOWS_GNULLVM_OPENSSL_DIR` to the corresponding source directory containing `include` and `lib`. With the same target prefix, set `OPENSSL_STATIC` and `OPENSSL_NO_VENDOR` to `1`. For example:

```powershell
$env:X86_64_PC_WINDOWS_GNU_OPENSSL_DIR = (Resolve-Path .).Path
$env:X86_64_PC_WINDOWS_GNU_OPENSSL_STATIC = '1'
$env:X86_64_PC_WINDOWS_GNU_OPENSSL_NO_VENDOR = '1'
```

For an ARM64 cross-build from x64, install `rustup target add aarch64-pc-windows-gnullvm` and append LLVM-MinGW's `bin` directory to `PATH` after the x64 linker. Use the `opentui-native-v0.9.17-windows-arm64.zip` release archive (SHA-256 `b98d7119867b7ff1c757a09ff247064f19dd2530c9b1ef9beee1cb95d24980b8`). In a separate build shell, point `OPENTUI_LIB_DIR` at the extracted ARM64 library and run:

```powershell
$env:CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER = 'aarch64-w64-mingw32-clang'
$env:CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --release --locked -p chain-tui --target aarch64-pc-windows-gnullvm
```

Keep the matching ARM64 `opentui.dll` beside the executable on the test machine. Run the checks below on each architecture before distribution.

Install Rust 1.89.0 and an x64 linker for your toolchain. For the GNU build, put the matching `opentui.lib` and `opentui.dll` from the [OpenTUI 0.9.17 Windows x64 release](https://github.com/anomalyco/opentui/releases/tag/v0.9.17) in a trusted directory. Check the archive's SHA-256 against `b8a641e9bcaba07156b724cb4ab78e4e5554a3bb1b020ec9fa0fd382b42c1426`. Set `OPENTUI_LIB_DIR` to that directory before running these commands from the repository root.

```powershell
$env:PATH = "$env:OPENTUI_LIB_DIR;$env:PATH"
$env:CHAIN_HOME = Join-Path $env:LOCALAPPDATA ("Chain-Test-" + [guid]::NewGuid())
$env:PYTHONUTF8 = '1'
cargo build --release --locked -p chain-tui
$env:CHAIN_KDBX_BINARY = (Resolve-Path target/release/chain-tui.exe).Path
& $env:CHAIN_KDBX_BINARY engine self-test --require-rust
& $env:CHAIN_KDBX_BINARY help db
python Tests/mcp-scoped-read.test.py --portable
python Tests/kdbx-command.test.py
python Tests/windows-owner.test.py -v
python Tests/windows-discovery.test.py -v
python Tests/windows-signers.test.py -v
python Tests/windows-terminal.test.py -v
cargo test --locked --release -p chain-tui keepass_windows_sharing_over_stdio -- --ignored
```

The KeePass tests use `CHAIN_KEEPASSXC_CLI` for external editor checks. Set it and `KEEPASSXC_CLI` to the verified absolute path of `keepassxc-cli.exe`. Symlink tests require Developer Mode or permission to create symbolic links. The signing test needs Git and Gpg4win.

For the ConPTY tests, install pywinpty 3.1.2 and run `python -m pip install -r Tests/requirements-tui.txt` in the test environment. Set `$env:CHAIN_TEST_IDLE = '1'` to include the one-minute lock test.

## Find and organize KeePass items

Open `chain-tui.exe FILE.kdbx` and unlock the file. Press F3 to filter the library by group or tag. Groups show their direct entries. Check the group ID if two paths look alike. Press `/` to search within the results. Esc clears the search; press Esc again from the item list to clear the group or tag.

Press `,` to lock the vault and open Settings. Under **General**, choose how long the library can sit idle before it locks. The default is five minutes. Menus and prompts close after at most five minutes, even with a longer library timeout. **Appearance** saves the accent and display mode on this PC.

Press Enter on an item, then Enter again for actions. Choose **Edit tags** to replace the tags or **Move to group** to review the destination and confirm with `MOVE`. **Files** includes logins with attachments and KeePassXC documents without passwords. Item details show filenames and sizes. Search skips file contents.

Press `N` and choose **Import a file** or **Import a private key backup**. Enter the path and a title, then unlock again to save. Chain copies up to 16 MiB into KeePass and leaves the original in place. Use the key option for OpenPGP or OpenSSH backups. It checks the source file’s permissions and adds the backup to **Keys**.

Choose **Use recovery code** and type `USE`. Chain marks the code used in this vault and saves the receipt before showing it for up to 20 seconds. Press any key to hide it. Restoring the item from the Recycle Bin keeps its used status. Older copies of the vault can still contain an unused copy.

`db recovery-code list FILE` shows each code’s ID, revision and used status. `db recovery-code use FILE ID --expected-revision TOKEN --yes --reveal` writes the code to standard output in the JSON field `value`. Keep that output out of logs. If output stops unexpectedly, check the status before trying again.

From the CLI, `db list FILE --tag Team` matches the exact tag, including case. You can combine `--tag` with `--group ID` and use both with `db search`. Run `db inspect FILE ID --tags` to review the current tags and revision. To replace them, run `db edit FILE ID --tags --expected-revision TOKEN --stdin-json`. Pipe the unlock factors and a `tags` array in one JSON object. An empty array clears all tags.

## Storage and disclosure

The app and terminal share a local KeePass catalog under `%LOCALAPPDATA%\Chain`. Keep your master password and any key file safe.

If an existing vault uses only a key file, leave the password blank and select the original key file. In the terminal’s startup prompt, press F3 to include it. For `db` commands with `--stdin-json`, supply an empty `masterPassword` and the `keyFile` path. Creating a vault, changing its unlock settings or enrolling in quick unlock still requires a master password.

Each vault has its own Recycle Bin. In the KeePass library, press `3`, open an item’s actions and choose **Restore item** or **Delete permanently**. To delete it, type `PURGE` followed by a space and the item UUID. This removes the entry and its history from the current file. Encrypted backups can still contain it.

Use `db recycle-bin list FILE` or `db list FILE --recycle-bin`. Restore and permanent deletion require the item ID and the revision you reviewed. Permanent deletion also requires `--yes`. Existing scripts can keep using `trash` and `--trash`.

### Control agent access

Vaults start with agent access off. Run `chain vault list` and use the registration ID or alias in place of `work`:

```powershell
chain agent access status --device
chain agent access enable --db work
chain agent access status --db work
chain agent access disable --db work
```

Unlock the vault and type `ALLOW` to change its setting. Disabling a vault stops reads and keeps its grants. After enabling it again, open a new sharing window.

Use `chain agent access pause --device` to stop requests across this Windows account’s catalog, even while locked. If you set `CHAIN_HOME`, the pause covers only that catalog. To resume, run `chain agent access resume --device --db work` and type `ALLOW` after unlocking a vault that was registered when you paused. If none remain, use a current registration. This restores access for all enabled vaults. Open field sharing windows can use their remaining time.

Use the current app and CLI together. Older versions can’t open the catalog during a pause. Once you change a vault’s switch or save updated permissions, older versions can’t read that vault’s permissions or carry them forward during edits. The KeePass format stays the same.

To share a field, open an item’s actions and choose **Grant one field to an agent**. The grant lasts 1 to 1,440 minutes. Each sharing window lasts at most five minutes. For **Ask on each read**, enable Windows Hello quick unlock in the same terminal session first. Press F2, choose **Open agent sharing window** and enter the same launcher name. Use `chain-tui.exe mcp --db UUID --agent NAME` in the launcher. Adding `--no-prompt` denies reads that need approval. Review or revoke grants under **Agent access**.

For `db clip`, leave the CLI running until the copy expires. Chain asks Windows to exclude the copy from clipboard history. Before clearing the clipboard, Chain checks the owner and a marker unique to that copy. Copying something else replaces the marker. Crashes, forced termination or a busy clipboard can prevent cleanup.

## Review access activity

Press Shift+Y in the KeePass library. Search the loaded page by actor, action, field or ID. Select an event to see the other events for that request on the page. Use **Load older activity** for the next 100 events. **Refresh** returns to the latest page.

`db audit FILE` returns the latest 100 matching events on this PC. It accepts `--actor human` or `--actor agent:NAME`, `--item ID`, `--outcome`, `--since`, `--until` and `--limit` (1 to 10,000). Use UTC timestamps such as `2026-01-01T00:00:00Z`. Add `--details` for the action, field name, grant ID and approval policy when available. For example, `db audit FILE --outcome denied --limit 10 --details`.

Chain keeps a separate [encrypted history](threat-model.md#local-history) for each vault on this PC. Changes made in other editors won’t appear here. If a request has several events, check its latest outcome. A denial can follow a successful read if sharing stopped before delivery.

## Use the same vault on a Mac

Open the same KeePass 4.0 or 4.1 `.kdbx` with its master password on both computers. With iCloud Drive for Windows or another sync service, download the file locally and wait for each save to reach the other computer before editing there. Bring any required key file separately. Hardware challenge-response needs the Mac app. A one-time copy of the encrypted file gives you an independent vault.

To bring a supported Chain login from Keychain, use **Copy between vaults** in the signed Mac terminal and choose a KeePass file as the destination. Subsequent changes to the original login stay in Keychain. Keep the Chain catalog on each computer’s local disk. Aliases, grants and history stay on that computer.

## Preview an MCP connection

Run `chain-tui.exe agent config --db UUID --agent build --client opencode --no-prompt` to print one OpenCode V2 server entry. You can also use a local vault alias. The command uses the absolute executable path and registered UUID. It leaves client settings and permissions alone.

Use `chain-tui.exe agent reference ID --field username --db UUID` to generate `chain://db/VAULT_UUID/ITEM_UUID/username`. `chain-tui.exe agent resolve URI --db UUID` validates the reference and prints `chain_read` arguments. A reference contains no value and grants no access. The owner still has to grant that field and open the sharing window.

Never put unlock factors in an MCP configuration. The receiving host can keep any field it reads.

## Use a saved AWS profile

Open a saved AWS credentials backup in Chain, choose **AWS profiles** and select the profile you want. Copy the configuration into your AWS config file. Check both paths and give the section a unique name. The command uses the matching `chain.exe`, the item ID, `--profile NAME` and `--file PATH`. Anyone who can read the configuration can see those details.

Run the requesting program in a trusted terminal. Chain asks for the master password and, if you use one, the full path to your KeePass key file. Check the vault, item and profile. Type `ALLOW` only for a request you started. Press Esc to cancel. You have one minute.

`key aws-process` sends the selected access key ID, secret access key and optional session token to the requesting program through a pipe. That program can keep them. Chain cannot verify who started the request. It reads the saved backup each time, leaves the original file alone and creates no agent grant. The command rejects configuration directives, duplicate profiles, incomplete credentials and `--stdin-json`.

## Load a saved SSH key for 15 minutes

Use Git for Windows installed under `C:\Program Files\Git`. Start a trusted Git for Windows `ssh-agent` and set `SSH_AUTH_SOCK` to its private local socket in the same terminal. The Windows OpenSSH service can’t enforce the time limit.

Run `chain key ssh-add ID --file PATH` with the backup’s item ID and the full KeePass path. Unlock the file, then check the backup name and socket before you type `ALLOW`. Press Esc to cancel. Chain gives you one minute and accepts no redirected input.

Chain checks both files if the backup includes a public key. It sends the private key to Git’s `ssh-add` through stdin. If OpenSSH asks for a passphrase, Chain accepts one hidden answer in the same terminal. Keep the matching `opentui.dll` beside `chain.exe` for this prompt.

The agent receives the key and enforces the 15-minute limit. Anyone who can use that agent can use the key during that time. Locking Chain won’t unload it. History records the handoff to `ssh-add` even if you cancel the key passphrase. If the command times out, check the agent before retrying.

## Find an OpenPGP signer

Run `chain key discover` in a trusted terminal. To choose a different keyring, use `chain key discover --home "C:\Keys\Test home"`. The folder must already contain a public keyring. Without `--home`, Chain uses `GNUPGHOME` or asks Gpg4win for its default home.

Look for **signer** or **token** beside the full fingerprint. A certificate can have a separate signing subkey. Check the fingerprint with the key owner. A token entry can still require the hardware. `--json` includes the local profile path and public identities, so keep the output private.

Chain checks the installed programs under `C:\Program Files\GnuPG` and `C:\Program Files\Gpg4win` against the local Windows trust cache and the publisher `g10 Code GmbH`. It requires a private home on a fixed drive. Discovery asks GnuPG for a public listing and local key availability. GnuPG can start its agent and update its own locks and trust database. Chain opens no vault, exports no key and creates no agent grant.

### Keep a signing link on this PC

Use `chain key link NAME --fingerprint HEX --file PATH` with the full signing fingerprint and an absolute KeePass path. If you used `--home DIR` for discovery, pass the same folder here. Choose a name of up to 48 ASCII letters, digits, dots, hyphens or underscores. Start with a letter or digit.

Unlock in the terminal and check the vault, home, primary fingerprint and signer. Type `ALLOW` to save the public reference. Press Esc to cancel. Windows protects the link for your account and PC. The private key stays with GnuPG. A link grants no signing permission and makes no change to the KeePass file.

`chain key list --links --file PATH --json` shows the saved links after you unlock. To remove one, use `chain key unlink ID --expected-revision TOKEN --file PATH` with its `id` and `revision`. Check the name and fingerprint before typing `ALLOW`. Removal works even when the keyring is offline. To list backups, leave out `--links`.

### Sign a file with a link

Use the link’s `id` and `revision` from `key list --links`. Choose a file of 1 byte to 1 MiB and a new path for the detached signature. Both folders must be private and on fixed local drives.

```powershell
chain key sign --link ID --file "C:\Work\Test.kdbx" --expected-revision TOKEN --input "C:\Work\Release.txt" --output "C:\Work\Release.txt.asc"
```

Unlock the vault in the terminal. Check the signing fingerprint, input path, byte count, SHA-256 and output path. Type `ALLOW` to sign or press Esc to cancel. Chain checks the file again before it sends the reviewed bytes to GnuPG. A changed installation or keyring folder can require a new link.

Use a GnuPG home and agent configuration you trust. GnuPG handles passphrases, pinentry and hardware tokens. It can use a cached passphrase. Chain allows one minute for the request and up to 30 seconds for each GnuPG process. A failed delivery can still leave a signing operation in the local history.

### Sign a staged Git commit

Open a trusted worktree in a terminal. Review `git diff --cached`, check the branch and make sure you trust the repository’s configuration and hooks. Use the name of a link saved on this PC:

```powershell
chain git commit --key Example -m "Update the examples" --file "C:\Work\Test.kdbx"
```

Unlock the vault. The first `ALLOW` lets Git run local hooks. They can change files even if you cancel later. At the second prompt, check the subject, branch, tree, parent, author, committer and signing fingerprint. Type `ALLOW` to sign or press Esc to cancel. GnuPG may ask for a passphrase or token.

Use a private local worktree and Git for Windows installed under `C:\Program Files\Git`. Start in the worktree root. Chain accepts an initial commit or one parent, matching author and committer, and a single subject up to 120 UTF-8 bytes. It uses the signing helper for this command only. A successful command returns the commit ID. If the command times out or reports a failure, check `git log -1 --show-signature` before retrying.

### Review an agent’s Git request

Enable agent access for the vault. Use `chain key list --links --file "C:\Work\Test.kdbx"` to find the signing link’s ID. In a separate terminal, replace `ID` with that UUID and `work` with the vault’s alias or registration ID:

```powershell
chain git share --agent builder --db work --key ID --repo "C:\Work\Example"
```

Unlock the vault and leave that terminal open. In the agent’s stdio configuration, use the same executable and arguments with `git mcp` in place of `git share`:

```powershell
chain git mcp --agent builder --db work --key ID --repo "C:\Work\Example"
```

This connection offers only `chain_git_commit`. Its argument is `{"message":"Update the examples"}`. The client can’t choose files, change the repository or read vault fields. Field permissions grant no signing rights. The agent label identifies the launcher. Another local program can use the same label.

Review `git diff --cached` yourself. Approve Git and local hooks first, then check the exact commit before signing. On success the client gets only the commit ID. Chain records the approvals under the agent label in Activity. Check Git history if the connection closes or the request times out.

The owner window lasts up to five minutes. Press Esc to close it. Each connection permits five signing requests per minute. The 60-second request limit includes both approvals and GnuPG.

## Imported OpenPGP keys

`key sign` signs a file of up to 1 MiB with one reviewed KeePass backup. Use the full signing fingerprint and an unused output path. Chain imports the attachment into a private temporary GnuPG home, checks the signing fingerprint, stops the agent and removes the home. The protected key can exist on disk during the operation. A crash can leave temporary files. Use encrypted local storage. GnuPG must be installed under `C:\Program Files\GnuPG\bin`. Interactive use can open pinentry. `--stdin-json` disables pinentry.

The result is a detached ASCII-armored signature. This command cannot be used as Git's `gpg.program`. The test assembles an unreferenced Git object in a temporary repository and verifies it with `git verify-commit`. It leaves the developer's Git configuration and keyring alone.
