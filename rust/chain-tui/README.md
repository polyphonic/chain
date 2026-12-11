# Vault terminal

From the repository root on macOS or Linux:

```sh
export OPENTUI_LIB_DIR="$(sh scripts/opentui-native.sh)"
cargo run --locked --manifest-path rust/Cargo.toml -p chain-terminal -- --demo
```

The demo uses in-memory records. Omit `--demo` to choose a vault, or pass `--kdbx PATH` to open a KeePass file. For Chain-owned Apple Keychain records, launch `chain tui` from the provisioned Mac bundle.

At the Apple Keychain lock screen, press `p` to use your Mac login password instead of Touch ID. Enter the password in the macOS dialog. The first unlock and the first one after seven days require the password. KeePass uses the file's own master password and any required key file.

On Windows, extract the matching `windows-x64` or `windows-arm64` native archive from [OpenTUI v0.9.17](https://github.com/anomalyco/opentui/releases/tag/v0.9.17). Set `OPENTUI_LIB_DIR` to the extracted directory before building with Cargo. Keep the archive’s license and FFmpeg source notices with redistributed builds.

Use Left and Right to move between the library, results and item details. Up and Down select a row or scroll the details. Press Enter on an item to focus its details, then Enter again for its actions. Left or Esc takes you back to the same result. You can also click a row to select it and click it again to open it.

Ctrl-F or `/` starts a search. Down moves to results. In a Keychain vault, Enter also searches usernames, domains and tags. Use Ctrl-N to create an item, Ctrl-E to edit and Ctrl-D or `*` to toggle a favorite. In a form, Up and Down change fields and Ctrl-S starts a review. Ctrl-L locks.

Both vault types use OpenTUI, including in monochrome and 16-color terminals. The selection arrow works without color.

F2 or Ctrl-P opens the actions menu in Keychain and the vault tools in KeePass. In Keychain, choose **Manage projects** to edit the project list, or **Import and recovery** to preview a CSV, create an encrypted backup or restore an archive. Press `,` for appearance or F1 for all shortcuts.

KeePass edits use the revision you reviewed. The vault locks after the action. Open a Wi-Fi record and choose **Show Wi-Fi QR** to display its network credentials for up to 20 seconds. The vault tools also handle attachments, KeePass groups and encrypted backup copies.
