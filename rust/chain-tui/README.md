# Vault terminal

From the repository root on macOS or Linux:

```sh
export OPENTUI_LIB_DIR="$(sh scripts/opentui-native.sh)"
cargo run --locked --manifest-path rust/Cargo.toml -p chain-terminal -- --demo
```

The demo uses in-memory records. Omit `--demo` to choose a vault, or pass `--kdbx PATH` to open a KeePass file. For Chain-owned Apple Keychain records, launch `chain tui` from the provisioned Mac bundle.

At the Apple Keychain lock screen, press `p` to use your Mac login password instead of Touch ID. Enter the password in the macOS dialog. The first unlock and the first one after seven days require the password. KeePass uses the file's own master password and any required key file.

On Windows, extract the matching `windows-x64` or `windows-arm64` native archive from [OpenTUI v0.9.17](https://github.com/anomalyco/opentui/releases/tag/v0.9.17). Set `OPENTUI_LIB_DIR` to the extracted directory before building with Cargo. Keep the archive’s license and FFmpeg source notices with redistributed builds.

In the library, `/` or Ctrl-F focuses search. Enter moves from search to results; Enter again opens the selected item. Click a row to select it and click the selected row to open it. `1`, `2`, and `3` switch between all items, favorites, and trash. `*` changes the selected item's favorite status. Ctrl-L locks.

Both vault types use OpenTUI, including in monochrome and 16-color terminals. The selection arrow works without color.

F2 opens the vault tools. In a Keychain vault, choose **Manage projects** to edit the project list, or **Import and recovery** to preview a CSV, create an encrypted backup or restore an archive. F3 returns to the library from the item screen.

KeePass edits use the revision you reviewed. The vault locks after the action. Open a Wi-Fi record and choose **Show Wi-Fi QR** to display its network credentials for up to 20 seconds. The vault tools also handle attachments, KeePass groups and encrypted backup copies.
