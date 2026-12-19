import XCTest
@testable import ChainCore

final class AgentPolicyTests: XCTestCase {
    private let epoch = Date(timeIntervalSince1970: 1_800_000_000)
    func testGrantedFieldReceiptSurvivesReopenWithoutStoringTheValue() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let key = Data(repeating: 17, count: 32), vault = UUID(), store = MemoryStore()
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-test-value"])
        let grant = try Grant(agent: "fixture", audience: .exact, lifetime: .untilRevoked, approval: .onUse,
                              itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: epoch)
        try store.insert(item)
        try store.insertGrant(grant)
        do {
            let sink = try RustAuditStore(directory: directory, vaultID: vault, key: key, create: true)
            let controller = AccessController(store: store, audit: sink, now: { self.epoch }, approveAgentAccess: { _ in })
            XCTAssertEqual(try controller.read(item.summary.id, field: "value", caller: .agent("fixture")), "synthetic-test-value")
        }
        let reopened = try RustAuditStore(directory: directory, vaultID: vault, key: key, create: false)
        let row = try XCTUnwrap(reopened.recentReceipts().first { $0.event.operation == .read && $0.event.outcome == .succeeded })
        XCTAssertEqual(row.action, "chain_read")
        XCTAssertEqual(row.fields, ["value"])
        XCTAssertEqual(row.grantID, grant.id)
        XCTAssertEqual(row.approval, .onUse)
        XCTAssertNil(try reopened.replicationBatch(after: 0).bytes.range(of: Data("synthetic-test-value".utf8)))
        XCTAssertTrue(try reopened.recentReceipts(matching: []).isEmpty)
        for index in 0..<101 {
            try reopened.append(AuditEvent(id: UUID(), time: epoch.addingTimeInterval(Double(index + 1)), actor: "human",
                                          operation: .list, itemID: nil, outcome: .succeeded, requestID: UUID()))
        }
        XCTAssertFalse(try reopened.recentReceipts().contains { $0.id == row.id })
        let first = try reopened.ownerPage()
        XCTAssertEqual(first.rows.count, 100)
        let cursor = try XCTUnwrap(first.next)
        let older = try reopened.ownerPage(before: cursor)
        XCTAssertTrue(Set(first.rows.map(\.id)).isDisjoint(with: older.rows.map(\.id)))
        XCTAssertEqual(older.rows.first { $0.id == row.id }?.grantID, grant.id)
        XCTAssertNil(older.next)
        XCTAssertEqual(try reopened.recentReceipts(matching: [row.id]).map(\.id), [row.id])
    }
    func testItemPolicyExpectedSetUsesPublicDatePrecision() throws {
        let now = epoch.addingTimeInterval(0.123)
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { now })
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try access.create(item, caller: .human)
        let grant = try Grant(agent: "a", audience: .exact, lifetime: .untilRevoked, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: now)
        try access.grant(grant, caller: .human)
        let wire = try Codec.decode(Grant.self, Codec.encode(grant))
        XCTAssertTrue(try access.replaceItemGrants(item.summary.id, expected: [wire], desired: [], caller: .human).isEmpty)
    }
    func testItemPolicyValidatesBeforeRevocationAndRejectsStaleOrMultiItemChanges() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { self.epoch })
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try access.create(item, caller: .human)
        let old = try Grant(agent: "old", audience: .exact, lifetime: .untilRevoked, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: epoch)
        try access.grant(old, caller: .human)
        let invalid = try Grant(agent: "new", audience: .exact, lifetime: .untilRevoked, itemIDs: [item.summary.id], fields: ["missing"], expiresAt: nil, now: epoch)
        XCTAssertThrowsError(try access.replaceItemGrants(item.summary.id, expected: [old], desired: [invalid], caller: .human))
        XCTAssertEqual(try access.grants(caller: .human), [old])
        XCTAssertThrowsError(try access.replaceItemGrants(item.summary.id, expected: [], desired: [], caller: .human))
        XCTAssertThrowsError(try access.replaceItemGrants(item.summary.id, expected: [old], desired: [], caller: .agent("old")))
        let next = try Grant(agent: nil, audience: .anyAgent, lifetime: .untilRevoked, approval: .onUse, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: epoch)
        XCTAssertEqual(try access.replaceItemGrants(item.summary.id, expected: [old], desired: [next], caller: .human), [next])
        XCTAssertThrowsError(try access.replaceItemGrants(item.summary.id, expected: [old], desired: [], caller: .human))
        let multi = try Grant(agent: "a", audience: .exact, lifetime: .untilRevoked, itemIDs: [item.summary.id, UUID()], fields: ["value"], expiresAt: nil, now: epoch)
        try store.insertGrant(multi)
        XCTAssertThrowsError(try access.replaceItemGrants(item.summary.id, expected: [next, multi], desired: [], caller: .human))
        XCTAssertEqual(try access.grants(caller: .human).count, 2)
    }
    func testDeletionRevokesGrantsAndOldOrphanGrantsCannotAttachToRecreatedIDs() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { self.epoch })
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try access.create(item, caller: .human)
        let grant = try Grant(agent: "a", audience: .exact, lifetime: .untilRevoked, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: epoch)
        try access.grant(grant, caller: .human)
        try access.delete(item.summary.id, expectedRevision: RecordEnvelope(item).revision, caller: .human)
        XCTAssertTrue(try access.grants(caller: .human).isEmpty)
        try store.insertGrant(grant)
        XCTAssertThrowsError(try access.create(item, caller: .human))
        XCTAssertThrowsError(try access.createRecord(CredentialRecord(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"]), id: item.summary.id, caller: .human))
    }
    func testStandingWildcardKeepsExactFieldAndRevocation() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { self.epoch })
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic", "username": "visible"])
        try store.insert(item)
        let grant = try Grant(agent: nil, audience: .anyAgent, lifetime: .untilRevoked, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: epoch)
        try access.grant(grant, caller: .human)
        for agent in ["one", "two"] { XCTAssertEqual(try access.read(item.summary.id, field: "value", caller: .agent(agent)), "synthetic") }
        XCTAssertThrowsError(try access.read(item.summary.id, field: "username", caller: .agent("one")))
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("*")))
        try access.revoke(grant.id, caller: .human)
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("two")))
    }
    func testExplicitExtendedLifetimeAndOldReaderDenial() throws {
        let grant = try Grant(agent: "a", audience: .exact, lifetime: .extended, approval: .onUse, itemIDs: [UUID()], fields: ["value"], expiresAt: epoch.addingTimeInterval(60), now: epoch)
        let encoded = try Codec.encode(grant)
        XCTAssertEqual(try Codec.decode(Grant.self, encoded), grant)
        let row = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertNil(row["issuedAt"], "Version 1 readers require issuedAt, so cannot ignore approval")
        XCTAssertNotNil(row["authorizedAt"])
        XCTAssertThrowsError(try Grant(agent: "a", audience: .exact, lifetime: .extended, itemIDs: [UUID()], fields: ["value"], expiresAt: epoch.addingTimeInterval(31_536_001), now: epoch))
        XCTAssertThrowsError(try Grant(agent: nil, audience: .anyAgent, lifetime: .untilRevoked, itemIDs: [UUID()], fields: ["*"], expiresAt: nil, now: epoch))
        var unknown = row; unknown["version"] = 999
        XCTAssertFalse(try Codec.decode(Grant.self, JSONSerialization.data(withJSONObject: unknown)).valid(at: epoch))
    }
    func testOnUseRequiresFreshTrustedApprovalAndRechecksRevocation() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try store.insert(item)
        let grant = try Grant(agent: "a", audience: .exact, lifetime: .untilRevoked, approval: .onUse, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: epoch)
        try store.insertGrant(grant)
        let noApprover = AccessController(store: store, audit: audit, now: { self.epoch })
        XCTAssertThrowsError(try noApprover.read(item.summary.id, field: "value", caller: .agent("a")))
        var calls = 0, revoke = false
        let approved = AccessController(store: store, audit: audit, now: { self.epoch }, approveAgentAccess: { request in
            calls += 1
            XCTAssertEqual(request.agent, "a"); XCTAssertEqual(request.field, "value"); XCTAssertEqual(request.grantID, grant.id)
            if revoke { try store.revokeGrant(grant.id) }
        })
        for _ in 0..<2 { XCTAssertEqual(try approved.read(item.summary.id, field: "value", caller: .agent("a")), "synthetic") }
        XCTAssertEqual(calls, 2)
        revoke = true
        XCTAssertThrowsError(try approved.read(item.summary.id, field: "value", caller: .agent("a")))
        XCTAssertEqual(calls, 3)
        XCTAssertEqual(try audit.events().filter { $0.operation == .authentication && $0.outcome == .succeeded }.count, 3)
    }
    func testOnUseCancellationAndAuditFailureNeverReadSecret() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try store.insert(item)
        try store.insertGrant(Grant(agent: "a", audience: .exact, lifetime: .untilRevoked, approval: .onUse, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil, now: epoch))
        let denied = AccessController(store: store, audit: audit, now: { self.epoch }, approveAgentAccess: { _ in throw ChainError.cancelled })
        XCTAssertThrowsError(try denied.read(item.summary.id, field: "value", caller: .agent("a")))
        XCTAssertFalse(try audit.events().contains { $0.operation == .read && $0.outcome == .succeeded })
        final class FailingAudit: AuditSink {
            func append(_ event: AuditEvent) throws { if event.operation == .authentication && event.outcome == .succeeded { throw ChainError.auditFailure } }
            func events() throws -> [AuditEvent] { [] }
        }
        let failed = AccessController(store: store, audit: FailingAudit(), now: { self.epoch }, approveAgentAccess: { _ in })
        XCTAssertThrowsError(try failed.read(item.summary.id, field: "value", caller: .agent("a"))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
    }
}
