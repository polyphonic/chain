# Threat model

The signed Keychain owner uses macOS authentication for sensitive operations. It can access only its entitled groups, not the entire Passwords database. Applications embedding the library must authenticate the person before using owner APIs. A KDBX file is protected by its master factors; opening the document does not authorize agents.

Agent access on Mac requires both device policy and the selected vault's permission. A grant binds the agent to specific records and fields. Revocation and expiry stop future reads; a host can keep values already disclosed. Grant changes, recovery material and OTP seeds are unavailable through the agent tools. A compromised host with the user's privileges can inspect process memory or alter launch configuration.

Chain writes a start receipt before a sensitive operation and a completion receipt before returning its result. Reads fail closed if audit storage fails. A write may already have taken effect when its final receipt fails: reopen and verify the record before retrying. Receipts contain operation metadata, not passwords. Device-local records do not prove what a caller later did with a value. Keep secrets out of titles, paths and labels.

[Recovery](recovery.md) explains what is absent from an archive. Backend tests do not establish physical device sync, native AutoFill acceptance or secure erasure of process memory.
