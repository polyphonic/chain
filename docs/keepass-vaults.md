# Open a KeePass vault

Open a KDBX 4.0 or 4.1 database with `chain --kdbx /absolute/path/to/Personal.kdbx`. For an older database, use KeePassXC to save a version 4 copy and keep the original. The device catalog stores the location and a fingerprint. If a file moves, choose **Locate a moved file**. Copying a database does not copy its agent grants.

For a new vault in the signed Mac library, confirm the proposed filename in Chain on iCloud Drive. Choose **Choose another location** to enter a path or open the file picker. If iCloud Drive is unavailable, use **Create a KeePass vault** from the library.

New master passwords must be at least 12 UTF-8 bytes long. Store the password and any key file separately from the vault. The first password unlock in the Mac library offers Touch ID for the rest of the session. Quick unlock still requires any key file. Leaving the vault ends enrollment. After seven days or a clock rollback the password is due again.

## One operation at a time

`chain kdbx list FILE` returns IDs, titles, categories and revisions. `search FILE TEXT` matches metadata such as tags and domains. `inspect FILE ID` adds field names. Use `get FILE ID --field password --reveal` to print a value as JSON. For files saved by `import-file`, use `attachment FILE ID --field attachment --reveal` to get the name and base64 data. Treat both outputs as plaintext. The shell and any downstream reader can retain them.

Run these commands in a terminal for a hidden password prompt, or pass `--stdin-json` and pipe one UTF-8 object of at most 1 MiB from a trusted caller. `add` and `edit` require the pipe. Never put the password in a command argument. A synthetic add request looks like this:

```json
{
  "masterPassword": "synthetic-example-only",
  "record": {
    "version": 1,
    "label": "Example",
    "category": "password",
    "fields": { "username": "fixture", "password": "synthetic-item" }
  }
}
```

Include `keyFile` alongside `masterPassword` if required. Omit `record` for other operations. `add` rejects duplicate titles within a category unless you pass `--allow-duplicate`. `edit` replaces the whole record. Inspect it before editing and pass the complete `revision` string to `--expected-revision`. The token covers the encrypted file too, so another editor's save invalidates it even if this entry looks unchanged.

```sh
chain kdbx delete "$file" "$id" --expected-revision "$revision" --yes
chain kdbx list "$file" --trash
chain kdbx restore "$file" "$id" --expected-revision "$trash_revision"
```

Use the new revision from the trash listing for `restore` or `purge`. Purge also requires `--yes` and removes the entry from the current file. Old encrypted copies may still contain it.

## Backups and conflicts

`chain kdbx backup FILE NEW_FILE` verifies an encrypted copy. `chain kdbx recover BACKUP NEW_FILE` verifies and registers a restored copy. Both require an unused `.kdbx` destination. Unlock the backup with its original factors. An ordinary edit keeps the displaced ciphertext beside the vault as `NAME.UUID.backup.kdbx`. Review those copies separately from access history.

Check `chain kdbx status FILE` for the provider's upload report and available [history capacity](threat-model.md#local-history). An upload report cannot confirm delivery to another device. If the provider reports conflicting versions, preserve both files. Use F2 **Compare backup or conflict copy**, resolve the conflict in the provider, then reopen and inspect the selected copy before making a new edit.

`chain kdbx audit FILE` shows recent access receipts on this device. It cannot report actions in other editors. See the [KDBX specification](https://keepass.info/help/kb/kdbx.html) for file-format details.
