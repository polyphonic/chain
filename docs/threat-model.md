# Threat model

The signed Keychain owner uses macOS authentication for sensitive operations. It can access only its entitled groups, not the entire Passwords database. Applications embedding the library must authenticate the person before using owner APIs. A KDBX file is protected by its master factors; opening the document does not authorize agents.

Agent access on Mac requires both device policy and the selected vault's permission. A grant binds the agent to specific records and fields. Revocation and expiry stop future reads; a host can keep values already disclosed. Grant changes, recovery material and OTP seeds are unavailable through the agent tools. A compromised host with the user's privileges can inspect process memory or alter launch configuration.

Chain writes a start receipt before a sensitive operation and a completion receipt before returning its result. Reads fail closed if audit storage fails. A write may already have taken effect when its final receipt fails: reopen and verify the record before retrying. Receipts contain operation metadata, not passwords. Device-local records do not prove what a caller later did with a value. Keep secrets out of titles, paths and labels.

## OpenPGP signing on Mac

The owner chooses an existing GnuPG installation and a trusted home. Chain checks the executable and directory identities again on use. Discovery asks GnuPG for a public listing with local key availability. Automatic key lookup, import and retrieval are disabled. GnuPG controls its agent, pinentry, token access and any cached passphrase. Protect the installation, agent configuration, keyring and original backups independently of Chain. A link contains no private key. An owner who grants a read of its `value` discloses the signing fingerprint.

The Git launcher fixes one repository, Keychain vault, link ID and agent name for the connection. The agent name identifies the launch configuration. It does not authenticate the client process. The owner must approve each Git invocation, including local hooks, and then approve the proposed signature. The review shows the tree ID. Inspect the staged diff in a trusted Git client. Hooks and repository configuration run with the user’s privileges and can have side effects even if the owner denies the signature.

Git uses Chain as its OpenPGP program for one invocation. The helper relays a bounded commit through an inherited socket pair. The owner process checks the branch, parent, staged tree, subject and author/committer format. It rechecks the link revision and Git state around approval and signature delivery. GnuPG must report a detached signature from the selected full fingerprint. Chain compares the resulting commit object with the submitted bytes and returned signature before reporting success. The MCP host receives only the commit ID.

The existing authentication and record-read receipts cover approvals and use of the public link. Git history is the record of the resulting commit. Revocation and cancellation cannot recall an issued signature, reverse hooks or undo a commit. An agent with independent shell or filesystem access may already be able to use GnuPG outside Chain. Limit that access separately.

## Local history

On Mac, the signed clients keep SQLCipher databases in their shared App Group. A device-only Keychain item protects the catalog. Changing `CHAIN_HOME` selects a different terminal catalog without redirecting encrypted history. Each receipt database stops growing at 512 MiB. A larger existing database keeps its current size. The 4 MiB journal target applies after a checkpoint; a reader can keep a larger live journal open.

After unlocking a KeePass file, the Mac clients use its authenticated root UUID and canonical path to select one local history for reads and edits. A copy or a move to another path starts a separate history. Replacing a file at the same path with a copy that has the same root reuses that history. Each registration keeps its own grants and write approvals. The signed terminal and its bundled CLI verify each other's signatures before exchanging receipt metadata. The CLI holds the database keys. If it stops responding, the terminal stops disclosing values. Fresh enrollment ignores file receipts and earlier private histories.

`chain db status FILE` and F2 **Check history capacity** show the percentage of the encrypted database in use without adding receipts. A standalone, unprovisioned Rust build stores unencrypted JSON receipts in private directories and reports remaining slots. It allows 16,384 directory entries per vault for access and another 16,384 per catalog for edits. A normal read needs two slots. Access history is append-only through the API. Someone with control of the local account can change files.

Chain does not discard old receipts by age. If a writer is busy, close other sessions before retrying. If storage is full, even an audited history query can fail. Keep the original files and device keys. Free unrelated disk space for a disk-full error. For a full portable receipt directory, close all writers, preserve the directory in a separate private archive and verify the copy before moving the original out of the active catalog. The archived events will no longer appear in recent activity. This procedure applies only to portable JSON receipts. Do not move an enrolled SQLCipher database or its journal. Automatic compaction and recovery at the encrypted size limit are still open.

[Recovery](recovery.md) explains what is absent from an archive. Backend tests do not establish physical device sync, native AutoFill acceptance or secure erasure of process memory.
