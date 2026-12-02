import XCTest

@testable import ChainCore

final class AccessTests: XCTestCase {
    func testFieldIsolationExpiryRevocationAndRedaction() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        var time = Date(timeIntervalSince1970: 1_800_000_000)
        let access = AccessController(store: store, audit: audit, now: { time })
        let item = try SecretItem(label: "sensitive-label", category: .apiKey,
                                  fields: ["value": "SECRET_NEVER_LOG", "admin": "ADMIN_NEVER_LOG"], fieldTypes: ["admin": .password])
        let other = try SecretItem(label: "other", category: .password, fields: ["password": "other-secret"])
        try access.create(item, caller: .human); try access.create(other, caller: .human)
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("agent"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        XCTAssertTrue(try access.list(.agent("agent")).isEmpty)
        let grant = try Grant(agent: "agent", itemIDs: [item.summary.id], fields: ["value"], expiresAt: time.addingTimeInterval(30), now: time)
        try access.grant(grant, caller: .human)
        XCTAssertEqual(try access.list(.agent("agent")).map(\.id), [item.summary.id])
        XCTAssertEqual(try access.read(item.summary.id, field: "value", caller: .agent("agent")), "SECRET_NEVER_LOG")
        for (id, field, caller) in [(item.summary.id, "admin", Caller.agent("agent")), (other.summary.id, "value", .agent("agent")), (item.summary.id, "value", .agent("someone-else"))] {
            XCTAssertThrowsError(try access.read(id, field: field, caller: caller))
        }
        time = time.addingTimeInterval(30)
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("agent")))
        time = time.addingTimeInterval(-1)
        try access.revoke(grant.id, caller: .human)
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("agent")))
        let log = String(decoding: try Codec.encode(audit.events()), as: UTF8.self)
        for secret in ["SECRET_NEVER_LOG", "ADMIN_NEVER_LOG", "sensitive-label", "other-secret"] { XCTAssertFalse(log.contains(secret)) }
        XCTAssertTrue(try access.events(caller: .agent("agent")).allSatisfy { $0.actor == "agent:agent" })
    }
    func testAgentsCannotManageItemsOrGrantsAndSensitiveCategoriesCannotBeGranted() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        for category in [Category.walletRecovery, .creditCard, .totp, .environmentKey, .vaultPassword] {
            let item = try SecretItem(label: "Private", category: category, fields: ["value": "test"])
            // Legacy malformed records must still be denied to agents.
            try store.insert(item)
            let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
            XCTAssertThrowsError(try access.grant(grant, caller: .human))
            XCTAssertThrowsError(try access.grant(grant, caller: .agent("a")))
            XCTAssertThrowsError(try access.delete(item.summary.id, caller: .agent("a")))
            XCTAssertThrowsError(try access.create(item, caller: .agent("a")))
        }
    }
    func testAuditFailureBlocksDisclosureAndMutations() throws {
        final class BrokenAudit: AuditSink {
            var remaining = 0
            func append(_ event: AuditEvent) throws {
                guard remaining > 0 else { throw ChainError.auditFailure }; remaining -= 1
            }
            func events() throws -> [AuditEvent] { [] }
        }
        let store = MemoryStore(), audit = BrokenAudit(), access = AccessController(store: store, audit: BrokenAudit())
        let item = try SecretItem(label: "Test", category: .apiKey, fields: ["value": "secret"])
        XCTAssertThrowsError(try access.create(item, caller: .human))
        XCTAssertTrue(try store.summaries().isEmpty)
        try store.insert(item)
        audit.remaining = 1 // start succeeds, completion receipt fails
        let readAccess = AccessController(store: store, audit: audit)
        XCTAssertThrowsError(try readAccess.read(item.summary.id, field: "value", caller: .human)) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
    }
    func testGrantValidation() {
        for agent in ["", "../escape", "bad\nname", "trailing\n", String(repeating: "a", count: 65)] {
            XCTAssertThrowsError(try Grant(agent: agent, itemIDs: [UUID()], fields: ["value"], expiresAt: Date().addingTimeInterval(60)))
        }
        XCTAssertThrowsError(try Grant(agent: "ok", itemIDs: [UUID()], fields: ["*"], expiresAt: Date().addingTimeInterval(60)))
        XCTAssertThrowsError(try Grant(agent: "ok", itemIDs: [UUID()], fields: ["value"], expiresAt: Date().addingTimeInterval(90_000)))
    }
}
