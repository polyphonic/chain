# Open a KeePass vault

Open a KDBX 4.0 or 4.1 database with `chain /absolute/path/to/Personal.kdbx`. For an older database, save a version 4 copy in a compatible editor and keep the original. The device catalog stores the location and a fingerprint. If a file moves, choose **Locate a moved file**. Copying a database does not copy its agent grants.

In `chain tui`, choose **Add vault** and then **Create in iCloud Drive**. Confirm the filename in the Chain folder. If iCloud Drive is unavailable or you prefer another folder, select **Choose another location** or **Enter a path**. Tab completes paths.

With iCloud Drive enabled, macOS syncs the encrypted file automatically. On another device, open that file with its master password and any required key file.

New master passwords must be at least 12 UTF-8 bytes long. Store the password and any key file separately from the vault. On Apple devices, choose Touch ID or Face ID in the vault’s Unlock Options. Chain keeps enrollment on that device. You still need any required key file. By default Chain asks for the master password again after 14 days. You can choose 7 days, 30 days or every unlock.

## What changes when you open the library

When you unlock a file in the library, Chain adds a protected `chain.v1.keepass.record` string and a `chain.v1.revision` entry in CustomData where needed. This happens even with agent access off. A login mapping points to KeePass fields such as `UserName` and `Password`. The password stays in its original field. Chain leaves entry UUIDs, groups, timestamps, history and attachments in place.

If you remove the mapping in another editor, Chain adds it again on the next library open. It can’t recover every app-specific choice from the native fields. Entries without a clear mapping get a generic descriptor. Chain preserves damaged and newer descriptors and lists unrecognized active entries as read-only. Check their titles, groups and UUIDs in All Items, then inspect the originals in KeePass.

Chain identifies Archive and the Recycle Bin by UUID. It recreates a missing Archive as an empty group, even if the old one went into the Recycle Bin. A missing enabled Recycle Bin also comes back empty. Chain respects a disabled Recycle Bin. An ordinary group with the same name keeps its contents.

Chain keeps an encrypted copy before saving these changes. Opening an already prepared file leaves its bytes alone. AutoFill, agent requests, backup inspection and one-off list and search commands skip this setup. Agent grants live on the device and require a separate decision. After another editor saves the database, review and grant access again.

### Record versions and upgrades

The `v1` in `chain.v1.keepass.record` identifies the KeePass mapping. Its `schemaVersion` describes the portable record: 1 for basic fields, 2 for typed fields and 3 for metadata. A native edit can change which version the record needs. Chain reads the current KeePass values, including tags and entry expiry, and keeps existing field bindings. A mapping identifies how to read an entry. It proves neither who created it nor who may use it.

Chain leaves unknown mapping versions and malformed descriptors untouched. There is no separate upgrade command yet. A future upgrade must preview changes, check the reviewed file again and save an encrypted predecessor. It must keep UUIDs, unknown fields, native history, attachments and group membership, then reopen the saved file to verify the result. It must never convert an unreadable entry by guessing its type or carry a grant across a changed file.

## Fields and history in other editors

The Apple library lists additional KeePass strings on supported active entries under **KeePass Fields**. Reveal or copy a value to read it. Chain checks the open file and entry revision and records that access. Edit these fields in the original editor. Chain excludes reserved names, OTP settings and passkey material from this list. A field name alone never authorizes an agent.

Chain reads a supported `otpauth://totp/` URI in the native `otp` field. Even if the Chain descriptor is unreadable, an owner can generate a code from a valid URI on an active entry. That does not establish a login identity for AutoFill. Keep other OTP fields in their original editor. KeePassXC's `KPEX_PASSKEY_` attributes use a different key representation and credential ID encoding. Chain leaves those strings in place. Use a supported credential transfer for passkeys.

For a field edit, Chain adds the previous entry to native `History` without nesting older history. Setup leaves history intact. Chain preserves `HistoryMaxItems` and `HistoryMaxSize` but does not enforce those limits or provide a history browser. Use another editor to inspect or prune old versions. The activity log records access, and encrypted snapshots hold earlier copies of the whole file.

Chain uses UUIDs to look up entries and groups. It preserves `OverrideURL`, Auto-Type settings, placeholders and [field references](https://keepass.info/help/base/fieldrefs.html) as data. It does not run commands, type sequences or resolve references for disclosure. The password generator and search are Chain features. To recover a damaged database, restore an encrypted copy under a new name. If you need KeePass repair, work on a separate copy and compare the recovered groups and entries before using it.

Treat a reference as text even if it names a familiar entry. Any future expansion would need a unique active target, owner review of both entries and an audited read of the target field. Missing, ambiguous, circular, archived and recycled targets must stay unresolved. Permission to read the source entry cannot authorize another entry.

## Why a `.chainlock` file appears

When the CLI creates or saves `Personal.kdbx`, it uses an empty file beside it called `Personal.kdbx.chainlock`. Chain takes an exclusive operating system lock on that file while writing. The lock stays on the same file even as Chain replaces the encrypted database. A second local Chain writer has to wait and retry.

The operating system releases the lock when the writer closes the file or exits. The empty file stays in place. It contains no keys, passwords or vault data. Leave it alone, even after a crash. Deleting it during a save could let a second writer start.

Older builds use `Personal.kdbx.chain-lock`. Chain also locks that file if it already exists. Close older builds before switching versions. Other KeePass editors and other devices can still write independently. With iCloud Drive, finish saving on one device and wait for the change to arrive before editing on another.

## One operation at a time

Use the absolute file path as `"$file"` in these examples. For a Keychain vault, the same `--vault` option takes a vault UUID. `ls` returns IDs, titles, categories and revisions. `search TEXT` matches metadata such as tags and domains. `show ID` adds field names. `--reveal` prints plaintext that the shell or a downstream reader can retain.

Use `db` for operations on the file itself. Older scripts using `kdbx` still work.

```sh
chain --vault "$file" ls
chain --vault "$file" show "$id"
chain --vault "$file" show "$id" --field username --reveal
chain --vault "$file" ls --codes
chain --vault "$file" show "$authenticator" --totp --reveal
```

On a Mac with the signed CLI, `chain --vault "$file" clip "$id" --field password` copies a value without printing it. Use `--totp` for an authenticator or a login with a typed OTP field. Chain copies the current code and never the seed. The clipboard clears after at most 30 seconds, sooner if the code expires. Copying another value first cancels that cleanup.

`chain db info FILE` counts groups (including the root), active items by category, items in the Recycle Bin and entries Chain cannot interpret. `chain --vault "$file" analyze` checks supported logins locally for weak or reused passwords. It returns IDs and findings without titles, passwords or hashes. Both operations write access receipts. Use `chain db status FILE` to check history capacity without using a receipt.

Run these commands in a terminal for a hidden password prompt, or pass `--stdin-json` and pipe one UTF-8 object of at most 1 MiB from a trusted caller. `add` and `edit` require the pipe. Never put the password in a command argument. A synthetic add request looks like this:

```json
{
  "masterPassword": "synthetic-example-only",
  "record": {
    "version": 1,
    "label": "Example",
    "category": "login",
    "fields": { "username": "fixture", "password": "synthetic-item" }
  }
}
```

Include `keyFile` alongside `masterPassword` if required. `add` rejects duplicate titles within a category unless you pass `--allow-duplicate`. Only `add` and full-record `edit` take a `record` object. Use version 2 for records with `fieldTypes` (such as `{"otp":"mfa"}`) and version 3 for records with `metadata`.

## Edit one field

Read the item with `chain --vault "$file" show "$id"`. Choose an existing field and copy the complete `revision` string. It covers the encrypted file, so another editor's save invalidates it even if this entry looks unchanged.

```sh
chain --vault "$file" edit "$id" --field password --expected-revision "$revision" --stdin-json
```

Pipe one JSON object to the command, for example `{"masterPassword":"synthetic-example-only","value":"synthetic-new-password"}`. Supply `keyFile` if needed. Chain changes just that field and returns a new revision. To replace the whole record, omit `--field` and send `record` instead of `value`.

## Trash and restore

```sh
chain --vault "$file" rm "$id" --expected-revision "$revision" --yes
chain --vault "$file" trash list
chain --vault "$file" trash restore "$id" --expected-revision "$trash_revision"
```

Use the new revision from the trash listing for `restore` or `purge`. Purge also requires `--yes` and removes the entry from the current file. Old encrypted copies may still contain it.

## Organize entries in groups

`group list` shows the root and its descendants outside the recycle bin. Choose by ID, since names can repeat. Use the parent's revision to create a group, the group's own revision to rename or delete it, and the item's revision to move it. Every save invalidates earlier revisions.

```sh
chain --vault "$file" group list
chain --vault "$file" group create "$parent" --name Work --expected-revision "$parent_revision"
chain --vault "$file" show "$id"
chain --vault "$file" group assign "$id" --group "$work" --expected-revision "$item_revision" --yes
chain --vault "$file" ls --group "$work"
```

Use the ID returned by `group create` for `work`. `ls --group` lists direct entries only. `group rm` requires `--yes` and refuses the root and groups that still contain items or subgroups.

On Mac, open a group’s shortcut menu and choose **Add Subgroup**. On iPhone or iPad, touch and hold the group. A new subgroup starts with its parent’s icon. Changing an icon later affects that group alone. Chain preserves native icon references and displays its own group symbols.

For a text search, Chain uses the nearest explicit `EnableSearching` setting, starting with the entry’s own group. With no setting, search is enabled. You can still browse excluded entries directly. Search exclusion is a display preference and doesn’t revoke permissions. Chain preserves `EnableAutoType` and `DefaultAutoTypeSequence` and resolves them up the same tree. It doesn’t send keystrokes or run Auto-Type sequences.

## Attach a file to an existing entry

Use `attachment add` for a native binary attachment up to 16 MiB. Chain takes the name from the source file and refuses a duplicate name. Use absolute paths. Inspect the entry again after saving to get the new revision, attachment names and byte counts.

```sh
chain db attachment add "$file" "$id" /absolute/path/example.bin --expected-revision "$revision"
chain --vault "$file" show "$id"
chain db attachment export "$file" "$id" example.bin --output /absolute/path/copy.bin --expected-revision "$new_revision" --reveal
```

The export creates a private, unencrypted file and refuses to overwrite an existing path. To store a file as its own item, use `chain --vault "$file" attachment import PATH --label TITLE`. Chain imports up to 16 MiB per file or key. Both the encrypted database and its expanded contents must fit within 128 MiB, including history.

Use `attachment export` for named binaries, including larger files added in KeePassXC. For a file item up to 16 MiB, `chain --vault "$file" attachment read "$id" --field attachment --reveal` prints the filename and base64 data. Keychain accepts up to 16 KiB per file or key.

To unlink a named binary, use `chain db attachment rm "$file" "$id" example.bin --expected-revision "$new_revision" --yes`. Earlier versions and backups can still contain the file. For a typed attachment field, edit the record instead.

## Change the password or key file

Use the database `revision` from `db info`, rather than an entry revision:

```sh
chain db info "$file"
chain db change-key "$file" --expected-revision "$db_revision" --yes
```

Supply the current password and any key file, then the new ones. With `--stdin-json`, include a `newFactors` object alongside the current factors. Omitting `keyFile` from `newFactors` removes the key-file requirement. Keep the old factors for backups.

## Preview imports and merges

```sh
chain db import "$file" "$csv" --format generic-csv
chain db import "$file" "$csv" --format generic-csv --apply --expected-revision "$import_revision"
```

Use an absolute path to the CSV. Other formats are `apple-csv`, `chrome-csv` and `firefox-csv`. Check the row numbers and statuses. If `canApply` is true, use the preview's `revision` for the second command. Changing the CSV contents, format or database invalidates the preview.

To combine independent changes, start with two copies and their last common backup:

```sh
chain db merge "$file" "$other" --base "$backup" --output "$merged"
chain db merge "$file" "$other" --base "$backup" --output "$merged" --apply --expected-revision "$merge_revision"
```

Use the merge preview's `revision` with the same inputs and destination. For `--stdin-json`, add `baseFactors` and `otherFactors` objects, each with its own `masterPassword` and optional `keyFile`. Chain refuses conflicting edits and writes only to a new file. Open that file with the selected vault's factors.

## Backups and conflicts

`chain db backup FILE NEW_FILE` verifies an encrypted copy. `chain db recover BACKUP NEW_FILE` verifies and registers a restored copy. Both require an unused `.kdbx` destination. Unlock the backup with its original password and any key file. Hardware challenge-response requires the Mac app.

Before an edit, Chain verifies an encrypted copy in `Backups/KeePass`. The signed Mac clients share this folder in the Chain App Group. A standalone terminal uses its catalog folder. Keep the catalog on local storage. Chain retains ten pre-edit versions per database root and path. The Apple app also keeps up to seven changed snapshots while you use the vault. Archived copies and conflicts are separate. Older `NAME.UUID.backup.kdbx` files beside the database remain available for comparison.

Run `chain db status FILE` and use a path from `localBackups` as `BACKUP`. **Restore a Copy** in the Apple app also works if you lose the original. On another computer, transfer an encrypted `.kdbx` and bring the original unlock factors separately. The file carries entries and attachments. Chain’s local aliases, grants and access history stay separate. Register the file again on Windows or Linux. Without the file or a usable backup, Chain cannot recover it.

Check `chain db status FILE` for the provider's upload report and available [history capacity](threat-model.md#local-history). An upload report cannot confirm delivery to another device. If the provider reports conflicting versions, preserve both files. Use F2 **Compare backup or conflict copy**, resolve the conflict in the provider, then reopen and inspect the selected copy before making a new edit.

`chain db audit FILE` shows recent access receipts on this device. It cannot report actions in other editors. In the Apple app, **Settings → Vaults → [vault] → Sync access history** uploads encrypted batches while the vault is unlocked. This is separate from iCloud Drive and daily backups.
