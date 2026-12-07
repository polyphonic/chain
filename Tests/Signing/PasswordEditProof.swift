// Standalone, provisioned storage acceptance. The probe generates every UUID.
// It accepts no arguments and can address only its own synthetic namespace.
import ChainApple
import ChainCore
import Foundation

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
    let namespace = "io.polyphonic.chain.synthetic." + vaultID.uuidString.lowercased()
    func reopen() -> KeychainStore { KeychainStore(namespace: namespace, accessGroup: group, vaultID: vaultID) }
    let store = reopen(), vault = OwnedVault(store: store, audit: MemoryAudit())
    _ = try vault.initialize(name: "Synthetic password edit", caller: .human)
    var descriptorExists = true
    defer { if descriptorExists { try? store.deleteVaultDescriptor() } }
    for policy in [RecordStoragePolicy.iCloud, .localOnly] {
        let record = try CredentialRecord(label: contract.label, category: .password,
            fields: ["username": contract.username, "password": contract.original], tags: ["synthetic"], storagePolicy: policy)
        let id = UUID()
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
        try store.delete(id)
        entryExists = false
        print("PASS Data Protection Keychain password edit, stale rejection and reopen (\(policy.rawValue))")
    }
    try store.deleteVaultDescriptor()
    descriptorExists = false
}

do { try proof() }
catch {
    // Report only the stable Chain error code. The fixture and responses stay private.
    print("FAIL password edit storage proof (\((error as? ChainError)?.rawValue ?? "setup"))")
    exit(1)
}
