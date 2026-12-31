# Record backup and restore

## Moving to another Mac

Enable iCloud Keychain on the same Apple Account and use **Find Apple Keychain vaults** in Chain. Apple syncs eligible records, including new credentials and attachments. Check the destination before retiring the original Mac. Reconnect GnuPG, review agent permissions and set up AutoFill again. For a [KeePass vault](keepass-vaults.md#backups-and-conflicts), open the `.kdbx` file with the original factors.

In the Apple app, open the vault and choose **Overview → Sync**. **Back Up Now** checks for local changes. Only the original device can open automatic local Keychain snapshots.

To keep a separate copy in private iCloud storage, turn on **Back up changed vault daily**. New setups include this device’s activity. Check **Last verified backup** and **Activity backed up** separately. In Vault Manager, choose **Recover from private iCloud backups** with the same Apple Account and iCloud Keychain. Only older archives may ask for a saved recovery code. A recovered KeePass file still needs its original unlock factors.

## Manual Keychain archive

`chain backup --output PATH` asks privately for a separate recovery password and its confirmation, authenticates with macOS immediately before reading the vault, then creates an Apple Encrypted Archive using Apple's scrypt password profile. No custom cipher or key derivation is implemented. Choose a strong recovery password of 16–512 UTF-8 bytes and store it independently of this Mac. The Mac login password is not the backup password.

The archive contains the selected vault's Chain records, including fields, tags, IDs, timestamps and inline attachments. A manual backup includes local-only records. If the same vault stores an encrypted document and its decryption key, this backup contains both. Back up any other vaults, external keys and external files separately. The archive excludes agent grants and audit history.

The current Keychain backend refuses to create a new device-only credential, including one from an older archive. If preview reports `localCustodyUnsupported`, keep the original archive and source device. Chain stops before inserting records and never silently uploads the older secrets. Test restoration before replacing a device.

Chain encrypts the records in memory, writes to a new path and decrypts the result to check it. A failure after the write may leave a valid archive. Inspect it before retrying.

```sh
chain backup --output /absolute/path/chain-records.aea
chain setup --name Personal
chain restore --file /absolute/path/chain-records.aea
chain restore --file /absolute/path/chain-records.aea --apply
```

Restore defaults to preview. It validates the whole bundle and checks existing IDs before writing. Identical records are skipped using byte-preserving encoded comparisons; differing records are conflicts and never overwritten. Any existing grants, including expired grants, block restore until explicitly revoked. Restoring creates no permissions. Reauthorize agents deliberately afterward.

Restoration uses per-record atomic Keychain inserts, not a vault-wide transaction. After interruption or audit failure, preview again to identify completed records and remaining work. Do not run another mutating client during backup/restore. Backup enumerates records individually and does not provide a point-in-time snapshot across concurrent writers. Current audit history continues; source history is not spliced into the local chain.

If restoration attempted any insert before failing, stderr contains a JSON error
even without `--json-errors`. `error.restoreProgress.attempts` lists each attempted
`id` and whether its insert, readback and individual completion receipt finished
(`completed`). `unattemptedCount` counts planned inserts not reached. It excludes
identical records skipped during preview. `mayHaveCommitted` is always true when
this progress is present, including cancellation or failure of the final receipt.
An incomplete attempt may already be stored; all attempts being complete does
not make the overall failed operation successful. The receipt contains no labels,
fields, recovery password or dependency error text.

Keep the source archive intact. Resolve the reported storage or
audit problem, then preview the same source again. Inspect differing IDs before
any further write; retry only after reviewing the new plan. Restore never rolls
back a completed insert or overwrites a differing record. A killed
process or lost stderr can prevent delivery of a receipt, so preview remains
necessary after any interrupted run. Progress is not crash recovery proof.

A Keychain archive is not a backup of a KeePass document or its master factors. Keep encrypted file backups separately and verify restoration on an isolated account. Restoring a record archive does not restore agent grants or device audit history.
