# Open a KeePass vault

Open a KDBX 4.0 or 4.1 database with `chain --kdbx /absolute/path/to/Personal.kdbx`. For an older database, save a version 4 copy in a compatible editor and keep the original. The device catalog stores the location and a fingerprint. If a file moves, choose **Locate a moved file**. Copying a database does not copy its agent grants.

In `chain tui`, choose **Add vault** and then **Create in iCloud Drive**. Confirm the filename in the Chain folder. If iCloud Drive is unavailable or you prefer another folder, select **Choose another location** or **Enter a path**. Tab completes paths.

With iCloud Drive enabled, macOS syncs the encrypted file automatically. On another device, open that file with its master password and any required key file.

New master passwords must be at least 12 UTF-8 bytes long. Store the password and any key file separately from the vault. The first password unlock in the Mac library offers Touch ID for the rest of the session. Quick unlock still requires any key file. Leaving the vault ends enrollment. After seven days or a clock rollback the password is due again.

## One operation at a time

`chain kdbx list FILE` returns IDs, titles, categories and revisions. `search FILE TEXT` matches metadata such as tags and domains. `inspect FILE ID` adds field names. Use `get FILE ID --field password --reveal` to print a value as JSON. For files saved by `import-file`, use `attachment FILE ID --field attachment --reveal` to get the name and base64 data. Treat both outputs as plaintext. The shell and any downstream reader can retain them.

`ls`, `db-create` and `rm` are shortcuts for `list`, `create` and `delete`. `rm` only moves an entry to the trash. `show` inspects by default. To print a current verification code, supply the authenticator's ID.

```sh
chain kdbx ls "$file"
chain kdbx show "$file" "$id"
chain kdbx show "$file" "$id" --field username --reveal
chain kdbx show "$file" "$authenticator" --totp --reveal
```

On a Mac with the signed CLI, `chain kdbx clip "$file" "$id" --field password` copies a value without printing it. Use `--totp` for an authenticator item, or `--field otp` for a login with a typed OTP field. Chain copies the current code and never the seed. The clipboard clears after at most 30 seconds, sooner if the code expires. Copying another value first cancels that cleanup.

`db-info FILE` counts groups (including the root), active items by category, Chain trash and entries Chain cannot interpret. `analyze FILE` checks supported logins locally for weak or reused passwords. It returns IDs and findings without titles, passwords or hashes. Both operations write access receipts. Use `status FILE` to check history capacity without using a receipt.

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

Include `keyFile` alongside `masterPassword` if required. `add` rejects duplicate titles within a category unless you pass `--allow-duplicate`. Only `add` and full-record `edit` take a `record` object. Use version 2 for records with `fieldTypes` (such as `{"otp":"mfa"}`) and version 3 for records with `metadata`.

## Edit one field

Read the item with `chain kdbx show "$file" "$id"`. Choose an existing field and copy the complete `revision` string. It covers the encrypted file, so another editor's save invalidates it even if this entry looks unchanged.

```sh
chain kdbx edit "$file" "$id" --field password --expected-revision "$revision" --stdin-json
```

Pipe one JSON object to the command, for example `{"masterPassword":"synthetic-example-only","value":"synthetic-new-password"}`. Supply `keyFile` if needed. Chain changes just that field and returns a new revision. To replace the whole record, omit `--field` and send `record` instead of `value`.

## Trash and restore

```sh
chain kdbx delete "$file" "$id" --expected-revision "$revision" --yes
chain kdbx list "$file" --trash
chain kdbx restore "$file" "$id" --expected-revision "$trash_revision"
```

Use the new revision from the trash listing for `restore` or `purge`. Purge also requires `--yes` and removes the entry from the current file. Old encrypted copies may still contain it.

## Organize entries in groups

`groups` lists the root and its descendants outside the recycle bin. Choose by ID, since names can repeat. Use the parent's revision for `mkdir`, the group's own revision for `group-rename` or `rmdir`, and the item's revision for `mv`. Every save invalidates earlier revisions.

```sh
chain kdbx groups "$file"
chain kdbx mkdir "$file" "$parent" --name Work --expected-revision "$parent_revision"
chain kdbx show "$file" "$id"
chain kdbx mv "$file" "$id" "$work" --expected-revision "$item_revision" --yes
chain kdbx ls "$file" --group "$work"
```

Use the ID returned by `mkdir` for `work`. `ls --group` lists direct entries only. `rmdir` requires `--yes` and refuses the root and groups that still contain items or subgroups.

## Attach a file to an existing entry

Use `attachment-import` for a native binary attachment up to 16 MiB. Chain takes the name from the source file and refuses a duplicate name. Use absolute paths. Inspect the entry again after saving to get the new revision, attachment names and byte counts.

```sh
chain kdbx attachment-import "$file" "$id" /absolute/path/example.bin --expected-revision "$revision"
chain kdbx show "$file" "$id"
chain kdbx attachment-export "$file" "$id" example.bin --output /absolute/path/copy.bin --expected-revision "$new_revision" --reveal
```

The export creates a private, unencrypted file and refuses to overwrite an existing path. To store a small file as its own item instead, use `import-file` (8 KiB maximum).

To unlink a named binary, use `chain kdbx attachment-rm "$file" "$id" example.bin --expected-revision "$new_revision" --yes`. Earlier versions and backups can still contain the file. For a typed attachment field, edit the record instead.

## Change the password or key file

Use the database `revision` from `db-info`, rather than an entry revision:

```sh
chain kdbx db-info "$file"
chain kdbx db-edit "$file" --expected-revision "$db_revision" --yes
```

Supply the current password and any key file, then the new ones. With `--stdin-json`, include a `newFactors` object alongside the current factors. Omitting `keyFile` from `newFactors` removes the key-file requirement. Keep the old factors for backups.

## Preview imports and merges

```sh
chain kdbx import "$file" "$csv" --format generic-csv
chain kdbx import "$file" "$csv" --format generic-csv --apply --expected-revision "$import_revision"
```

Use an absolute path to the CSV. Other formats are `apple-csv`, `chrome-csv` and `firefox-csv`. Check the row numbers and statuses. If `canApply` is true, use the preview's `revision` for the second command. Changing the CSV contents, format or database invalidates the preview.

To combine independent changes, start with two copies and their last common backup:

```sh
chain kdbx merge "$file" "$other" --base "$backup" --output "$merged"
chain kdbx merge "$file" "$other" --base "$backup" --output "$merged" --apply --expected-revision "$merge_revision"
```

Use the merge preview's `revision` with the same inputs and destination. For `--stdin-json`, add `baseFactors` and `otherFactors` objects, each with its own `masterPassword` and optional `keyFile`. Chain refuses conflicting edits and writes only to a new file. Open that file with the selected vault's factors.

## Backups and conflicts

`chain kdbx backup FILE NEW_FILE` verifies an encrypted copy. `chain kdbx recover BACKUP NEW_FILE` verifies and registers a restored copy. Both require an unused `.kdbx` destination. Unlock the backup with its original factors. An ordinary edit keeps the displaced ciphertext beside the vault as `NAME.UUID.backup.kdbx`. Review those copies separately from access history.

Check `chain kdbx status FILE` for the provider's upload report and available [history capacity](threat-model.md#local-history). An upload report cannot confirm delivery to another device. If the provider reports conflicting versions, preserve both files. Use F2 **Compare backup or conflict copy**, resolve the conflict in the provider, then reopen and inspect the selected copy before making a new edit.

`chain kdbx audit FILE` shows recent access receipts on this device. It cannot report actions in other editors.
