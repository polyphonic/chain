# Vault terminal

Use Rust 1.89 on an Apple silicon Mac or Linux. Mac builds also need Python 3.12+ and Zig 0.17.1 to [build OpenTUI without video](../../docs/rebuilding.md). From the repository root:

```sh
export OPENTUI_LIB_DIR="$(sh scripts/opentui-native.sh)"
cargo run --locked --manifest-path rust/Cargo.toml -p chain-tui -- --demo
```

The demo uses in-memory records. Cargo builds `rust/target/debug/chain-tui`. With the Mac CLI installed, run `chain tui` to open the manager or `chain /path/to/vault.kdbx` to open a KeePass vault. The provisioned Mac bundle also supports Chain-owned Apple Keychain records.

**My vaults** shows the local alias beside the storage type. Run `chain vault list` to check UUIDs. To change only the alias, run `chain vault alias --db my-company --name work` for KeePass or use `--vault` for Keychain. Saved agent configurations keep the UUID.

Tab moves between **My vaults**, **Add vault** and **Settings**. Press `/` to search across tabs. On a registered vault, `d` sets or clears the default for bare `chain`. Press `r` to remove the registration. The vault and its backups stay in place. **Refresh Apple vaults** brings hidden Keychain registrations back. To register a KeePass file again, choose **Open a KeePass file**.

When you clear the terminal default, the signed Mac terminal follows the app’s **Default vault** if it recognizes the same registration or file path. An app-only file needs to be opened in the terminal first. Use `chain tui` to go straight to the manager.

On Mac, **Create in iCloud Drive** proposes a filename in the Chain folder. Choose another location to open the system save dialog. When entering a path by hand, use Tab to complete it. At a default KeePass vault's password prompt, press F3 to include a key file.

On Mac, **Settings → OpenPGP signing** lets you link a signing key or subkey from an existing GnuPG home. Choose a Chain Keychain vault and review the full fingerprint. The private key stays with GnuPG or its token. To sign a commit, start `chain tui` in the trusted worktree root, review your staged changes and choose **Linked signers → your signer → Commit staged changes**. The Mac asks separately before running Git hooks and signing.

At the Apple Keychain lock screen, press `p` to use your Mac login password instead of Touch ID. Enter the password in the macOS dialog. The first unlock and the first one after seven days require the password. KeePass uses the file's own master password and any required key file.

On Windows, extract the matching `windows-x64` or `windows-arm64` native archive from [OpenTUI v0.9.17](https://github.com/anomalyco/opentui/releases/tag/v0.9.17). Set `OPENTUI_LIB_DIR` to the extracted directory before building with Cargo. Keep the archive’s license and FFmpeg source notices with redistributed builds.

Use Left and Right to move between the library, results and item details. Up and Down select a row or scroll the details. Press Enter on an item to focus its details, then Enter again for its actions. Left or Esc takes you back to the same result. You can also click a row to select it and click it again to open it.

Ctrl-F or `/` starts a search. Down moves to results. In a Keychain vault, Enter also searches usernames, domains and tags. Use Ctrl-N to create an item, Ctrl-E to edit and Ctrl-D or `*` to toggle a favorite. In a form, Up and Down change fields and Ctrl-S starts a review. Ctrl-L locks.

Both vault types use OpenTUI, including in monochrome and 16-color terminals. The selection arrow works without color. Keys sits between Passkeys and Licenses. Below Licenses, Down moves through Manage folders, Overview, Password health, Access activity and Agent access. Trash stays at the bottom as the list scrolls. Press Shift-T to go straight there.

| To                  | From the library                                                                                                |
| ------------------- | --------------------------------------------------------------------------------------------------------------- |
| Switch vaults       | Shift-V locks the current vault and opens Vault Manager.                                                        |
| Change settings     | Press `,` in Vault Manager. General sets the idle lock. Appearance offers 18K or 999 and System, Light or Dark. |
| View recent access  | Shift-Y shows activity for this vault on this device.                                                           |
| Review agent access | Shift-A opens the selected Keychain item's grants or the file vault's permission menu.                          |

In the library, `,` opens Appearance directly for Keychain and Settings for a file. File tools return to the unlock screen after a review. Use F2 for more actions.

Press `r` on an entry to reveal it. Press `r` again to hide it, or wait up to ten seconds. In a file vault this shortcut shows the primary field or current code. Select a different field from Actions. Recovery codes still require explicit use.

Press `]` to cycle through the entry types in the current results. Shift-J opens Folders and `h` checks password health. F2 or Ctrl-P opens the actions menu. In the manager, Settings → Vaults lets you change the opening vault.

On Mac, choose Settings → General → Lock after inactivity in Vault Manager. The terminal uses the same setting for Keychain and KeePass. Choose 1, 2, 5, 10, 15 or 30 minutes. The default is five minutes. Debug builds and local builds made with `node scripts/build-native.mjs --development` also offer one hour and start there if you haven't saved a choice. An unlocked library session lasts at most one hour, even while you use it. Clipboard and sharing timers run separately.

Edits to a file vault use the revision you reviewed. The vault locks after the action. Open a Wi-Fi record and choose **Show Wi-Fi QR** to display its network credentials for up to 20 seconds. The vault tools also handle attachments, folders and encrypted backup copies.
