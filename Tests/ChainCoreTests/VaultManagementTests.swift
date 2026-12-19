import XCTest
@testable import ChainCore

/// A store whose descriptor deletion lets another writer act first (synthetic race).
private final class RacingStore: VaultStore {
    let base = MemoryStore()
    var beforeDelete: (() throws -> Void)?
    func summaries() throws -> [ItemSummary] { try base.summaries() }
    func read(_ id: UUID) throws -> SecretItem { try base.read(id) }
    func insert(_ item: SecretItem) throws { try base.insert(item) }
    func update(_ item: SecretItem) throws { try base.update(item) }
    func delete(_ id: UUID) throws { try base.delete(id) }
    func grants() throws -> [Grant] { try base.grants() }
    func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
    func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    func vaultDescriptor() throws -> VaultDescriptor { try base.vaultDescriptor() }
    func insertVaultDescriptor(_ descriptor: VaultDescriptor) throws { try base.insertVaultDescriptor(descriptor) }
    func updateVaultDescriptor(_ descriptor: VaultDescriptor) throws { try base.updateVaultDescriptor(descriptor) }
    func deleteVaultDescriptor() throws { try beforeDelete?(); beforeDelete = nil; try base.deleteVaultDescriptor() }
}

final class VaultManagementTests: XCTestCase {
    func testPermanentDeletionRequiresFreshOwnerReview() throws {
        let vault = OwnedVault(store: MemoryStore(), audit: MemoryAudit())
        try vault.initialize(name: "Synthetic", caller: .human)
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "fixture"])
        try vault.access.create(item, caller: .human)
        XCTAssertThrowsError(try vault.reviewDeletion(caller: .agent("a")))
        let old = try vault.reviewDeletion(caller: .human)
        try vault.insertGrant(Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"],
                                    expiresAt: Date().addingTimeInterval(60)))
        XCTAssertThrowsError(try vault.deleteReviewed(old, caller: .human))
        let review = try vault.reviewDeletion(caller: .human)
        XCTAssertEqual(review.grantCount, 1)
        XCTAssertEqual(review.recordCount, 1)
        XCTAssertThrowsError(try vault.deleteReviewed(review, caller: .agent("a")))
        XCTAssertEqual(try vault.summaries().count, 1)
        try vault.deleteReviewed(review, caller: .human)
        XCTAssertFalse(try vault.status(caller: .human).initialized)
    }
    func testEmptyVaultDeletionRacingAnInsertKeepsTheRecordReachable() throws {
        for racingGrant in [false, true] {
            let store = RacingStore()
            let vault = OwnedVault(store: store, audit: MemoryAudit())
            let descriptor = try vault.initialize(name: "Synthetic", caller: .human)
            let item = try SecretItem(label: "Synthetic Late", category: .apiKey, fields: ["value": "synthetic"])
            store.beforeDelete = {
                // Another device writes after the emptiness check, before deletion.
                if racingGrant {
                    try store.base.insertGrant(Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"],
                                                     expiresAt: Date().addingTimeInterval(60)))
                } else { try store.base.insert(item) }
            }
            XCTAssertThrowsError(try vault.deleteEmpty(caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertEqual(try vault.status(caller: .human).initialized, true)
            XCTAssertEqual(try store.vaultDescriptor(), descriptor, "the vault stays reachable")
            if !racingGrant { XCTAssertEqual(try vault.read(item.summary.id), item) }
        }
    }
    func testVaultRenameEmptyDeletionAndHumanBoundary() throws {
        let vault = OwnedVault(store: MemoryStore(), audit: MemoryAudit())
        let descriptor = try vault.initialize(name: "Personal", caller: .human)
        XCTAssertEqual(try vault.rename("Work", caller: .human).id, descriptor.id)
        XCTAssertThrowsError(try vault.rename("Wrong", caller: .agent("a")))
        XCTAssertThrowsError(try vault.rename("\u{1b}[2J", caller: .human))
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try vault.access.create(item, caller: .human)
        XCTAssertThrowsError(try vault.deleteEmpty(caller: .human))
        try vault.access.delete(item.summary.id, caller: .human)
        XCTAssertThrowsError(try vault.deleteEmpty(caller: .agent("a")))
        try vault.deleteEmpty(caller: .human)
        XCTAssertFalse(try vault.status(caller: .human).initialized)
        XCTAssertThrowsError(try vault.read(item.summary.id))
    }
    func testNamedVaultsDoNotShareGrantsOrRecords() throws {
        let a = OwnedVault(store: MemoryStore(), audit: MemoryAudit()), b = OwnedVault(store: MemoryStore(), audit: MemoryAudit())
        _ = try a.initialize(caller: .human); _ = try b.initialize(caller: .human)
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try a.access.create(item, caller: .human)
        let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        try a.access.grant(grant, caller: .human)
        XCTAssertEqual(try a.access.read(item.summary.id, field: "value", caller: .agent("a")), "synthetic")
        XCTAssertThrowsError(try b.access.read(item.summary.id, field: "value", caller: .agent("a")))
        XCTAssertTrue(try b.access.list(.human).isEmpty)
    }
    func testLegacyMigrationRetainsOriginalsIsResumableAndExcludesGrants() throws {
        let source = MemoryStore(), destination = MemoryStore()
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try source.insert(item)
        try source.insertGrant(Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60)))
        let access = AccessController(store: destination, audit: MemoryAudit())
        XCTAssertEqual(try access.migrateLegacy(source, apply: false, caller: .human).insert, [item.summary.id])
        XCTAssertTrue(try destination.summaries().isEmpty)
        _ = try access.migrateLegacy(source, apply: true, caller: .human)
        XCTAssertEqual(try source.read(item.summary.id), item)
        XCTAssertEqual(try destination.read(item.summary.id), item)
        XCTAssertTrue(try destination.grants().isEmpty)
        XCTAssertEqual(try access.migrateLegacy(source, apply: true, caller: .human).unchanged, [item.summary.id])
        XCTAssertThrowsError(try access.migrateLegacy(source, apply: true, caller: .agent("a")))
        _ = try access.update(item.summary.id, fields: ["value": "synthetic-changed"], caller: .human)
        XCTAssertFalse(try access.migrateLegacy(source, apply: false, caller: .human).canApply)
        XCTAssertThrowsError(try access.migrateLegacy(source, apply: true, caller: .human))
    }
    func testLinkedOTPNeverBecomesAgentReadable() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let login = try LoginCredential(username: "synthetic", password: "synthetic-password").item(label: "Example")
        let otp = try TOTPCredential(uri: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP").item(label: "Example MFA")
        try access.create(login, caller: .human); try access.create(otp, caller: .human)
        _ = try access.linkOTP(otp.summary.id, loginID: login.summary.id, caller: .human)
        XCTAssertEqual(try store.read(otp.summary.id).summary.linkedLoginID, login.summary.id)
        XCTAssertThrowsError(try access.linkOTP(otp.summary.id, loginID: UUID(), caller: .human))
        XCTAssertThrowsError(try access.linkOTP(otp.summary.id, loginID: nil, caller: .agent("a")))
        let grant = try Grant(agent: "a", itemIDs: [login.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
        try access.grant(grant, caller: .human)
        XCTAssertEqual(try access.list(.agent("a")).map(\.id), [login.summary.id])
        XCTAssertThrowsError(try access.read(otp.summary.id, field: "value", caller: .agent("a")))
        XCTAssertThrowsError(try access.editableRecord(login.summary.id, caller: .agent("a")))
        _ = try access.update(otp.summary.id, fields: ["issuer": "Synthetic"], caller: .human)
        XCTAssertEqual(try store.read(otp.summary.id).summary.linkedLoginID, login.summary.id)
        _ = try access.linkOTP(otp.summary.id, loginID: nil, caller: .human)
        XCTAssertNil(try store.read(otp.summary.id).summary.linkedLoginID)
    }
    func testStaleEditorDoesNotOverwriteChangedRecord() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let record = try CredentialRecord(label: "Synthetic", category: .secureNote, fields: ["value": "synthetic note"])
        let created = try access.createRecord(record, caller: .human)
        let original = try access.editableRecord(created.item.id, caller: .human)
        _ = try access.update(created.item.id, fields: ["value": "synthetic update"], caller: .human)
        XCTAssertThrowsError(try access.replaceRecord(created.item.id, record: record, expected: original, caller: .human))
        XCTAssertEqual(try store.read(created.item.id).fields["value"], "synthetic update")
    }
    func testMCPFiltersCannotExpandGrantsOrChangeVault() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let one = try SecretItem(label: "Example API", category: .apiKey, fields: ["value": "synthetic-allowed"])
        let two = try SecretItem(label: "Hidden API", category: .apiKey, fields: ["value": "synthetic-denied"])
        try access.create(one, caller: .human); try access.create(two, caller: .human)
        try access.grant(Grant(agent: "a", itemIDs: [one.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60)), caller: .human)
        let server = try MCPServer(access: access, agent: "a")
        func request(_ method: String, _ params: [String: Any], id: Int? = 1) throws -> [String: Any]? {
            var json: [String: Any] = ["jsonrpc": "2.0", "method": method, "params": params]
            if let id { json["id"] = id }
            return server.handle(try JSONSerialization.data(withJSONObject: json))
        }
        _ = try request("initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "synthetic", "version": "1"]])
        _ = try request("notifications/initialized", [:], id: nil)
        let response = try XCTUnwrap(request("tools/call", ["name": "chain_list", "arguments": ["search": "Example", "category": "api-key"]]))
        let result = try XCTUnwrap(response["result"] as? [String: Any])
        let rows = try XCTUnwrap(result["content"] as? [[String: Any]])
        let text = try XCTUnwrap(rows[0]["text"] as? String)
        XCTAssertTrue(text.contains(one.summary.id.uuidString)); XCTAssertFalse(text.contains(two.summary.id.uuidString))
        for arguments: [String: Any] in [["vault": UUID().uuidString], ["agent": "other"], ["category": "invalid"], ["search": 123]] {
            let response = try XCTUnwrap(request("tools/call", ["name": "chain_list", "arguments": arguments]))
            XCTAssertEqual((response["result"] as? [String: Any])?["isError"] as? Bool, true)
        }
    }

}
