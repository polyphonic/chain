# Threat model

The signed Keychain owner uses macOS authentication for sensitive operations. It can access only its entitled groups, not the entire Passwords database. Applications embedding the library must authenticate the person before using owner APIs. A KDBX file is protected by its master factors; opening the document does not authorize agents.

Agent access on Mac requires both device policy and the selected vault's permission. A grant binds the agent to specific records and fields. Revocation and expiry stop future reads; a host can keep values already disclosed. Grant changes, recovery material and OTP seeds are unavailable through the agent tools. A compromised host with the user's privileges can inspect process memory or alter launch configuration.

Chain writes a start receipt before a sensitive operation and a completion receipt before returning its result. Reads fail closed if audit storage fails. A write may already have taken effect when its final receipt fails: reopen and verify the record before retrying. Receipts contain operation metadata, not passwords. Device-local records do not prove what a caller later did with a value. Keep secrets out of titles, paths and labels.

## Local history

The signed Mac Keychain owner keeps encrypted SQLCipher databases in its provisioned history directory. A device-only Keychain item protects the catalog key. Changing `CHAIN_HOME` does not redirect this history. Each receipt database stops growing at 512 MiB. A larger existing database keeps its current size. The 4 MiB journal target applies after a checkpoint; a reader can keep a larger live journal open.

The standalone KeePass terminal uses private, unencrypted JSON receipts. Each vault has up to 16,384 directory entries for access activity. A separate edit directory has the same limit across the catalog. A normal read needs two slots. Use `chain kdbx status FILE` or F2 **Check history capacity** to check remaining slots without consuming any. The count is a snapshot, not a reservation. Access history is append-only through the API. Someone with control of the local account can change files.

Chain does not discard old receipts by age. If a writer is busy, close other sessions before retrying. If storage is full, even an audited history query can fail. Keep the original files and device keys. Free unrelated disk space for a disk-full error. For a full portable receipt directory, close all writers, preserve the directory in a separate private archive and verify the copy before moving the original out of the active catalog. The archived events will no longer appear in recent activity. This procedure applies only to portable JSON receipts. Do not move an enrolled SQLCipher database or its journal. Automatic compaction and recovery at the encrypted size limit are still open.

[Recovery](recovery.md) explains what is absent from an archive. Backend tests do not establish physical device sync, native AutoFill acceptance or secure erasure of process memory.
