// Standalone, provisioned storage acceptance. The probe generates every UUID.
// It accepts no arguments and can address only its own synthetic namespace.
import ChainApple
import ChainCore
import Foundation
import Security

struct Contract: Decodable {
    let label, username, original, replacement: String
    let invalid: [String]
}

func proof() throws {
    guard CommandLine.arguments.count == 1,
          let group = Bundle.main.object(forInfoDictionaryKey: "ChainKeychainAccessGroup") as? String else {
        throw ChainError.invalidInput
    }
    let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures/password-edit.json")
    let contract = try JSONDecoder().decode(Contract.self, from: Data(contentsOf: fixture))
    let vaultID = UUID()
    let namespace = "chain.synthetic." + vaultID.uuidString.lowercased()
    func reopen() -> KeychainStore { KeychainStore(namespace: namespace, accessGroup: group, vaultID: vaultID) }
    let store = reopen(), vault = OwnedVault(store: store, audit: MemoryAudit(), recovery: AppleRecoveryEngine())
    _ = try vault.initialize(name: "Synthetic password edit", caller: .human)
    var descriptorExists = true
    defer { if descriptorExists { try? store.deleteVaultDescriptor() } }
    for policy in [RecordStoragePolicy.iCloud, .localOnly] {
        let record = try CredentialRecord(label: contract.label, category: .password,
            fields: ["username": contract.username, "password": contract.original], tags: ["synthetic"], storagePolicy: policy)
        let id = UUID()
        if policy == .localOnly {
            do {
                _ = try vault.access.createRecord(record, id: id, allowDuplicate: true, caller: .human)
                throw ChainError.storageFailure
            } catch ChainError.localCustodyUnsupported {}
            guard try store.summary(id) == nil else { throw ChainError.storageFailure }
            print("PASS rejected device-only credential")
            continue
        }
        _ = try vault.access.createRecord(record, id: id, allowDuplicate: true, caller: .human)
        var entryExists = true
        defer { if entryExists { try? store.delete(id) } }
        let before = try store.read(id), revision = try RecordRevision.token(before.summary)
        for invalid in contract.invalid {
            do {
                _ = try vault.access.editPassword(id, password: invalid, expectedRevision: revision, caller: .human)
                throw ChainError.storageFailure
            } catch ChainError.invalidInput {}
        }
        let saved = try vault.access.editPassword(id, password: contract.replacement, expectedRevision: revision, caller: .human)
        do {
            _ = try vault.access.editPassword(id, password: contract.original, expectedRevision: revision, caller: .human)
            throw ChainError.storageFailure
        } catch ChainError.conflict {}
        let after = try reopen().read(id)
        guard try RecordRevision.token(saved) != revision, after.summary == saved,
              after.summary.id == id, after.summary.createdAt == before.summary.createdAt,
              after.storagePolicy == policy, after.tags == before.tags,
              after.fields.mapValues({ Array($0.utf8) }) == record.fields.merging(["password": contract.replacement], uniquingKeysWith: { _, new in new }).mapValues({ Array($0.utf8) })
        else { throw ChainError.storageFailure }
        let deleted = try vault.access.moveToTrash(id, expectedRevision: RecordRevision.token(saved), caller: .human)
        guard try vault.access.list(.human).isEmpty, try vault.access.recentlyDeleted(caller: .human).count == 1
        else { throw ChainError.storageFailure }
        _ = try vault.access.restoreDeleted(id, expectedRevision: deleted.revision, caller: .human)
        guard try vault.access.read(id, field: "password", caller: .human) == contract.replacement else { throw ChainError.storageFailure }
        if policy == .iCloud {
            let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".aar")
            defer { try? FileManager.default.removeItem(at: file) }
            let password = "synthetic-archive-" + UUID().uuidString
            guard try vault.access.backup(to: file, password: password, caller: .human).verified else { throw ChainError.storageFailure }
            let original = try reopen().read(id)
            _ = try vault.access.editPassword(id, password: contract.original,
                expectedRevision: RecordRevision.token(original.summary), caller: .human)
            guard try vault.access.restoreArchive(from: file, password: password, caller: .human).conflicts == [id]
            else { throw ChainError.storageFailure }
            try store.delete(id)
            guard try vault.access.restoreArchive(from: file, password: password, caller: .human).insert == [id] else { throw ChainError.storageFailure }
            _ = try vault.access.restoreArchive(from: file, password: password, apply: true, caller: .human)
            guard try reopen().read(id).fields["password"] == contract.replacement else { throw ChainError.storageFailure }
            print("PASS encrypted archive, divergent revision, preview and recovery")
        }
        let current = try store.read(id)
        let trash = try vault.access.moveToTrash(id, expectedRevision: RecordRevision.token(current.summary), caller: .human)
        try vault.access.purgeDeleted(id, expectedRevision: trash.revision, caller: .human)
        guard try store.summaries().isEmpty else { throw ChainError.storageFailure }
        entryExists = false
        print("PASS Data Protection Keychain password edit, stale rejection and reopen (\(policy.rawValue))")
    }
    let file = try CredentialAttachment(name: ".env.production", data: Data("TOKEN=synthetic\r\n".utf8))
    let draft = try CredentialRecord(label: "Synthetic file", category: .secureNote,
        fields: ["value": file.name, "attachment": file.value()], fieldTypes: ["attachment": .attachment],
        metadata: ["chain": .object(["kind": .string("file"), "fileType": .string("public.data")])])
    let item = try vault.access.createRecord(draft, caller: .human).item.id
    defer { try? store.delete(item) }
    let grant = try Grant(agent: "synthetic", itemIDs: [item], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
    try store.insertGrant(grant)
    defer { try? store.revokeGrant(grant.id) }
    _ = try vault.rename("Synthetic renamed", caller: .human)
    for (kind, id, category) in [("record", item, "Chain File"), ("grant", grant.id, "Chain Permission")] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true, kSecReturnAttributes as String: true,
            kSecAttrService as String: namespace + ".keychain." + vaultID.uuidString.lowercased() + "." + kind,
            kSecAttrAccount as String: id.uuidString.lowercased(), kSecAttrSynchronizable as String: kind == "record"
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let attributes = result as? [String: Any],
              attributes[kSecAttrDescription as String] as? String == category,
              (attributes[kSecAttrLabel as String] as? String)?.contains("Synthetic renamed") == true
        else { throw ChainError.storageFailure }
    }
    guard let raw = try reopen().read(item).fields["attachment"], try CredentialAttachment(value: raw) == file
    else { throw ChainError.storageFailure }
    try store.revokeGrant(grant.id)
    try store.delete(item)
    print("PASS file bytes and renamed Keychain file and permission metadata")
    try vault.deleteEmpty(caller: .human)
    descriptorExists = false
}

do { try proof() }
catch {
    // Report only the stable Chain error code. The fixture and responses stay private.
    print("FAIL password edit storage proof (\((error as? ChainError)?.rawValue ?? "setup"))")
    exit(1)
}
