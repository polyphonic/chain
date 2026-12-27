# Windows development build

Use a disposable Windows account and synthetic records. `chain-tui.exe` runs the CLI, terminal interface and MCP server. You can also name the executable `chain.exe`. Keep the matching `opentui.dll` beside it. The public macOS package has a different command catalog.

## Build and check

Windows uses the shared SQLCipher history store. For GNU builds, link OpenSSL statically. Use the `openssl/` directory from the `openssl-src` crate pinned in `rust/Cargo.lock` and check the crate checksum before extracting it. Run these commands from that directory with an MSYS2 shell, GNU Make, Perl with `IPC::Cmd`, and the target compiler on `PATH`:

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
cargo build --release --locked --manifest-path rust/Cargo.toml -p chain-tui --target aarch64-pc-windows-gnullvm
```

Keep the matching ARM64 `opentui.dll` beside the executable on the test machine. Run the checks below on each architecture before distribution.

Install Rust 1.89.0 and an x64 linker for your toolchain. For the GNU build, put the matching `opentui.lib` and `opentui.dll` from the [OpenTUI 0.9.17 Windows x64 release](https://github.com/anomalyco/opentui/releases/tag/v0.9.17) in a trusted directory. Check the archive's SHA-256 against `b8a641e9bcaba07156b724cb4ab78e4e5554a3bb1b020ec9fa0fd382b42c1426`. Set `OPENTUI_LIB_DIR` to that directory before running these commands from the repository root.

```powershell
$env:PATH = "$env:OPENTUI_LIB_DIR;$env:PATH"
$env:CHAIN_HOME = Join-Path $env:LOCALAPPDATA ("Chain-Test-" + [guid]::NewGuid())
$env:PYTHONUTF8 = '1'
cargo build --release --locked --manifest-path rust/Cargo.toml -p chain-tui
$env:CHAIN_KDBX_BINARY = (Resolve-Path rust/target/release/chain-tui.exe).Path
& $env:CHAIN_KDBX_BINARY engine self-test --require-rust
& $env:CHAIN_KDBX_BINARY help windows
python Tests/mcp-scoped-read.test.py --portable
python Tests/kdbx-command.test.py
python Tests/windows-owner.test.py -v
python Tests/windows-terminal.test.py -v
cargo test --locked --release --manifest-path rust/Cargo.toml -p chain-tui windows_sharing_over_stdio -- --ignored
cargo test --locked --release --manifest-path rust/Cargo.toml -p chain-vault rename_legacy_and_resume -- --ignored
```

The KeePass tests use `CHAIN_KEEPASSXC_CLI` for external editor checks. Set it and `KEEPASSXC_CLI` to the verified absolute path of `keepassxc-cli.exe`. Symlink tests require Developer Mode or permission to create symbolic links. The signing test needs Git and Gpg4win.

For the ConPTY tests, install pywinpty 3.1.2 and run `python -m pip install -r Tests/requirements-tui.txt` in the test environment. Set `$env:CHAIN_TEST_IDLE = '1'` to include the one-minute lock test. The Windows owner and sharing tests create and remove real generic credentials with fresh UUIDs. An interrupted test can leave a fixture behind.

## Find and organize KeePass items

Open `chain-tui.exe FILE.kdbx` and unlock the file. Press F3 to filter the library by folder or tag. Folders show their direct entries. Check the folder ID if two paths look alike. Press `/` to search within the results. Esc clears the search; press Esc again from the item list to clear the folder or tag.

Press `,` to lock the vault and open Settings. Under **General**, choose how long the library can sit idle before it locks. The default is five minutes. Menus and prompts close after at most five minutes, even with a longer library timeout. **Appearance** saves the accent and display mode on this PC.

Press Enter on an item, then Enter again for actions. Choose **Edit tags** to replace the tags or **Move to folder** to review the destination and confirm with `MOVE`. **Files** includes logins with attachments and KeePassXC documents without passwords. Item details show filenames and sizes. Search skips file contents.

Press `N` and choose **Import a file** or **Import a private key backup**. Enter the path and a title, then unlock again to save. Chain copies up to 16 MiB into KeePass and leaves the original in place. Use the key option for OpenPGP or OpenSSH backups. It checks the source file’s permissions and adds the backup to **Keys**.

Choose **Use recovery code** and type `USE`. Chain marks the code used in this vault and saves the receipt before showing it for up to 20 seconds. Press any key to hide it. Restoring the item from the Recycle Bin keeps its used status. Older copies of the vault can still contain an unused copy.

`db recovery-code list FILE` shows each code’s ID, revision and used status. `db recovery-code use FILE ID --expected-revision TOKEN --yes --reveal` writes the code to standard output in the JSON field `value`. Keep that output out of logs. If output stops unexpectedly, check the status before trying again.

From the CLI, `db list FILE --tag Team` matches the exact tag, including case. You can combine `--tag` with `--folder ID` and use both with `db search`. Run `db inspect FILE ID --tags` to review the current tags and revision. To replace them, run `db edit FILE ID --tags --expected-revision TOKEN --stdin-json`. Pipe the unlock factors and a `tags` array in one JSON object. An empty array clears all tags.

## Storage and disclosure

`windows create` creates a local login vault. Use its UUID with `windows open` or `windows list`. `windows vaults` reads Chain's local catalog. Keep that catalog with the account: it maps item IDs to Credential Manager targets. Deleting the catalog does not remove the credentials. The default catalog lives under `%LOCALAPPDATA%\Chain`.

Credential Manager groups new logins by vault, then title. For example, `Chain • Windows 12ab34cd • Login • Studio mail • 1a2b3c4d5e6f7890`. The first eight characters of the vault UUID help you find its logins. The suffix distinguishes duplicate titles. **Titles are visible in Windows**, so keep secrets out of them. Chain uses up to 80 characters of the title and never adds the username or password to the target. An older UUID-only login keeps its name until you save a change. Use the updated app and CLI together: earlier builds cannot open the new names.

In `windows open`, choose **Search** to find a title or username. **Favorites** shows starred logins. Select a login to rename it, change its username or password, or copy either field. To edit from the CLI, run `chain-tui.exe windows edit VAULT ID --expected-revision TOKEN --field username` with the IDs and revision from `windows list`. Choose `label` for the title or omit `--field` to change the password. With `--stdin-json`, pipe a JSON object containing only the selected field.

Each vault has its own Recycle Bin. In the KeePass library, press `3`, open an item’s actions and choose **Restore item** or **Delete permanently**. To delete it, type `PURGE` followed by a space and the item UUID. This removes the entry and its history from the current file. Encrypted backups can still contain it.

For KeePass, use `db recycle-bin list FILE` or `db list FILE --recycle-bin`. For Credential Manager, use `windows recycle-bin VAULT`. Restore and permanent deletion require the item ID and the revision you reviewed. Permanent deletion also requires `--yes`. Existing scripts can keep using `trash` and `--trash`.

The 2,560-byte Windows limit includes the encoded record and metadata. Use KeePass for larger records or to move a vault between devices. Windows logins stay on the PC. Other processes running under the same Windows account can read generic credentials. Chain asks for Windows Hello to open the interactive library, reveal or copy a field, and approve sharing. Listing titles, searching, reading local receipts and reviewed command-line edits rely on the Windows account.

Choose **Share one field with an agent** on a login, or run `windows share` with the item ID, current revision, field (`username` or `password`) and agent name. Review the login, field and unverified launcher name, type `SHARE` and confirm with Windows Hello. The launcher runs `chain-tui.exe mcp --windows UUID --agent NAME --no-prompt` and can call only `chain_read`. Keep the sharing window open for up to five minutes. Closing it or changing the login ends access. A recipient can keep any value it has already received. Never put unlock factors in an MCP configuration.

For KeePass, open an item’s actions and choose **Grant one field to an agent**. The grant lasts 1 to 1,440 minutes. Each sharing window lasts at most five minutes. For **Ask on each read**, enable Windows Hello quick unlock in the same terminal session first. Press F2, choose **Open agent sharing window** and enter the same launcher name. Use `chain-tui.exe mcp --db UUID --agent NAME` in the launcher. Adding `--no-prompt` denies reads that need approval. Review or revoke grants under **Agent access**.

For `db clip` and `windows clip`, leave the CLI running until the copy expires. Chain asks Windows to exclude the copy from clipboard history. Before clearing the clipboard, Chain checks the owner and a marker unique to that copy. Copying something else replaces the marker. Crashes, forced termination or a busy clipboard can prevent cleanup.

## Review access activity

Press Shift+Y in the KeePass library or choose **Access activity** in Windows logins. Search the loaded page by actor, action, field or ID. Select an event to see the other events for that request on the page. Use **Load older activity** for the next 100 events. **Refresh** returns to the latest page.

`db audit FILE` and `windows audit VAULT` return the latest 100 matching events on this PC. Both accept `--actor human` or `--actor agent:NAME`, `--item ID`, `--outcome`, `--since`, `--until` and `--limit` (1 to 10,000). Use UTC timestamps such as `2026-01-01T00:00:00Z`. Add `--details` for the action, field name, grant ID and approval policy when available. For example, `windows audit VAULT --outcome denied --limit 10 --details`.

Chain keeps a separate [encrypted history](threat-model.md#local-history) for each vault on this PC. Changes made in other editors won’t appear here. If a request has several events, check its latest outcome. A denial can follow a successful read if sharing stopped before delivery.

## Use the same vault on a Mac

Open the same KeePass 4.0 or 4.1 `.kdbx` with its master password on both computers. With iCloud Drive for Windows or another sync service, download the file locally and wait for each save to reach the other computer before editing there. Bring any required key file separately. Hardware challenge-response needs the Mac app. A one-time copy of the encrypted file gives you an independent vault.

Windows Credential Manager and Apple Keychain keep separate stores. To bring a supported Chain login from Keychain, use **Copy between vaults** in the signed Mac terminal and choose a KeePass file as the destination. Subsequent changes to the original login stay in Keychain. Keep the Chain catalog on each computer’s local disk. Aliases, grants and Windows history stay on that computer.

## Preview an MCP connection

Run `chain-tui.exe agent config --windows UUID --agent build --client opencode --no-prompt` to print one OpenCode V2 server entry. For KeePass, replace `--windows UUID` with `--db UUID` or `--db ALIAS`. Other client names are `hermes`, `claude`, `cursor` and `vscode`. Review the JSON before adding it to your private settings. The command uses the absolute executable path and the registered vault UUID. It leaves client settings and permissions alone.

Use `agent reference ID --field username --windows UUID` to make a reference for a login. `agent resolve URI --windows UUID` checks the reference against that store and vault and prints the `chain_read` arguments. Both commands also accept `--db` for KeePass. They check the reference without opening the item. The owner still has to share that field with the named agent.

## Imported OpenPGP keys

`key sign` signs a file of up to 1 MiB with one reviewed KeePass backup. Use the full signing fingerprint and an unused output path. Chain imports the attachment into a private temporary GnuPG home, checks the signing fingerprint, stops the agent and removes the home. The protected key can exist on disk during the operation. A crash can leave temporary files. Use encrypted local storage. GnuPG must be installed under `C:\Program Files\GnuPG\bin`. Interactive use can open pinentry. `--stdin-json` disables pinentry.

The result is a detached ASCII-armored signature. This command cannot be used as Git's `gpg.program`. The test assembles an unreferenced Git object in a temporary repository and verifies it with `git verify-commit`. It leaves the developer's Git configuration and keyring alone.
