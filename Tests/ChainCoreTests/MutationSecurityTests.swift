import XCTest
@testable import ChainCore

final class MutationSecurityTests: XCTestCase {
    func testGenericWritesUseStructuredValidationWithoutChangingInvalidUpdates() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        for (category, fields) in [(Category.password, ["value": "synthetic"]),
                                   (.password, ["password": ""]), (.totp, ["value": "invalid!"]),
                                   (.creditCard, ["number": "123", "expiryMonth": "99", "expiryYear": "2026"]),
                                   (.apiKey, ["value": "synthetic", "custom": "unclassified"])] {
            XCTAssertThrowsError(try access.create(SecretItem(label: "Synthetic", category: category, fields: fields), caller: .human))
        }
        XCTAssertTrue(try store.summaries().isEmpty)
        let login = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-password"])
        try access.create(login, caller: .human)
        XCTAssertThrowsError(try access.update(login.summary.id, fields: ["password": ""], caller: .human))
        XCTAssertEqual(try store.read(login.summary.id), login)
        XCTAssertNil(try access.presentation(login.summary.id, caller: .human).fields.first?.value)
    }

    func testLegacyPasswordIsConcealedAndExplicitlyRecoverableAndConvertible() throws {
        let legacy = try SecretItem(label: "Legacy synthetic", category: .password, fields: ["value": "synthetic-old"], fieldTypes: ["value": .plaintext])
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try access.restore(RecoveryBundle(items: [legacy]), caller: .human)
        XCTAssertNil(try access.presentation(legacy.summary.id, caller: .human).fields.first?.value)
        XCTAssertEqual(try access.recoveryBundle(caller: .human).items.first, legacy)
        XCTAssertThrowsError(try access.update(legacy.summary.id, fields: ["value": "synthetic-new"], caller: .human))
        let converted = try CredentialRecord(label: legacy.summary.label, category: .password, fields: ["password": legacy.fields["value"]!])
        _ = try access.replaceRecord(legacy.summary.id, record: converted, expectedRevision: RecordRevision.token(legacy.summary), caller: .human)
        XCTAssertEqual(try access.record(legacy.summary.id, caller: .human).item.fields["password"], "synthetic-old")
    }

    func testSystemIdentityAndMetadataCannotBeWrittenThroughPublicMutations() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let record = try CredentialRecord(label: "Synthetic", category: .secureNote, fields: ["value": "synthetic"])
        XCTAssertThrowsError(try access.createRecord(record, id: FolderCatalog.recordID, caller: .human))
        XCTAssertThrowsError(try access.create(record.item(id: FolderCatalog.recordID), caller: .human))
        let spoof = try CredentialRecord(label: "Synthetic", category: .secureNote, fields: ["value": "synthetic"], metadata: ["chain.system": .string("folders")])
        XCTAssertThrowsError(try access.createRecord(spoof, caller: .human))
        let normal = try access.createRecord(record, caller: .human)
        XCTAssertThrowsError(try access.replaceRecord(normal.item.id, record: spoof, caller: .human))
        let folder = try VaultFolder(name: "Synthetic")
        _ = try access.replaceFolders([folder], expectedRevision: nil, caller: .human)
        let catalog = try store.read(FolderCatalog.recordID)
        let forgedGrant = try Grant(agent: "synthetic-agent", itemIDs: [FolderCatalog.recordID], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        XCTAssertThrowsError(try access.grant(forgedGrant, caller: .human))
        try store.insertGrant(forgedGrant)
        XCTAssertTrue(try access.list(.agent("synthetic-agent")).isEmpty)
        XCTAssertThrowsError(try access.read(FolderCatalog.recordID, field: "value", caller: .agent("synthetic-agent")))
        try store.revokeGrant(forgedGrant.id)
        XCTAssertThrowsError(try access.update(FolderCatalog.recordID, fields: ["value": "bad"], caller: .human))
        XCTAssertThrowsError(try access.delete(FolderCatalog.recordID, caller: .human))
        XCTAssertThrowsError(try access.delete(FolderCatalog.recordID, expectedRevision: RecordRevision.token(catalog.summary), caller: .human))
        XCTAssertThrowsError(try access.replaceRecord(FolderCatalog.recordID, record: record, caller: .human))
        let restored = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try restored.restore(access.recoveryBundle(caller: .human), caller: .human)
        XCTAssertEqual(try restored.snapshot(caller: .human).folders, [folder])
        XCTAssertThrowsError(try restored.restorePlan(RecoveryBundle(items: [record.item(id: FolderCatalog.recordID)]), caller: .human))
    }
    func testOldOTPAtReservedIdentityCannotBeMutatedByLinkAPI() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let otp = try TOTPCredential(secret: "JBSWY3DPEHPK3PXP").item(label: "Synthetic collision", id: FolderCatalog.recordID)
        try store.insert(otp)
        XCTAssertThrowsError(try access.linkOTP(FolderCatalog.recordID, loginID: nil, caller: .human))
        XCTAssertEqual(try store.read(FolderCatalog.recordID), otp)
    }
}
