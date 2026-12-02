import XCTest
@testable import ChainCore

final class GrantRevocationTests: XCTestCase {
    private final class InterleavingAudit: AuditSink {
        let base = MemoryAudit()
        var callback: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws { try base.append(event); try callback?(event) }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    func testRevocationPreviewRejectsPermissionsAddedDuringItsAuditWrite() throws {
        let store = Store(), audit = InterleavingAudit(), access = AccessController(store: store, audit: audit)
        let added = try Grant(agent: "target", audience: .exact, lifetime: .untilRevoked,
            itemIDs: [UUID()], fields: ["value"], expiresAt: nil)
        audit.callback = { event in
            if event.operation == .grants && event.outcome == .succeeded { try store.insertGrant(added) }
        }
        XCTAssertThrowsError(try access.grantRevocationPlan(agent: "target", caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try audit.events().last?.outcome, .failed)
        audit.callback = nil
        XCTAssertEqual(try access.grantRevocationPlan(agent: "target", caller: .human).grantIDs, [added.id])
    }
    func testBulkRevocationDoesNotDeletePolicyReplacedDuringPerGrantAudit() throws {
        let store = Store(), audit = InterleavingAudit(), access = AccessController(store: store, audit: audit)
        let original = try grant(store, agent: "target", item: UUID())
        let plan = try access.grantRevocationPlan(agent: "target", caller: .human)
        var encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(original)) as? [String: Any])
        encoded["agent"] = "other"
        let replacement = try Codec.decode(Grant.self, JSONSerialization.data(withJSONObject: encoded))
        audit.callback = { event in
            if event.operation == .revoke && event.itemID == original.id && event.outcome == .started {
                try store.insertGrant(replacement)
            }
        }
        let receipt = try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, caller: .human)
        XCTAssertFalse(receipt.complete); XCTAssertTrue(receipt.revokedIDs.isEmpty)
        XCTAssertEqual(receipt.failures.first?.id, original.id)
        XCTAssertEqual(receipt.failures.first?.code, "conflict")
        XCTAssertEqual(try store.grants(), [replacement])
    }
    func testBulkCompletionReconcilesPermissionsAddedDuringFinalAudit() throws {
        let store = Store(), audit = InterleavingAudit(), access = AccessController(store: store, audit: audit)
        let original = try grant(store, agent: "target", item: UUID())
        let plan = try access.grantRevocationPlan(agent: "target", caller: .human)
        let added = try Grant(agent: "target", audience: .exact, lifetime: .untilRevoked, itemIDs: [UUID()], fields: ["value"], expiresAt: nil)
        audit.callback = { event in
            if event.operation == .revoke && event.itemID == nil && event.outcome == .succeeded { try store.insertGrant(added) }
        }
        let receipt = try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, caller: .human)
        XCTAssertFalse(receipt.complete); XCTAssertEqual(receipt.revokedIDs, [original.id])
        XCTAssertEqual(receipt.remainingGrantIDs, [added.id]); XCTAssertTrue(receipt.failures.isEmpty)
        XCTAssertEqual(try store.grants(), [added])
    }
    func testBulkCompletionCannotClaimSuccessWhenFinalReconciliationFails() throws {
        let store = Store(), audit = InterleavingAudit(), access = AccessController(store: store, audit: audit)
        let original = try grant(store, agent: "target", item: UUID())
        let plan = try access.grantRevocationPlan(agent: "target", caller: .human)
        audit.callback = { event in
            if event.operation == .revoke && event.itemID == nil && event.outcome == .succeeded { store.failQueries = true }
        }
        let receipt = try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, caller: .human)
        XCTAssertFalse(receipt.complete); XCTAssertEqual(receipt.revokedIDs, [original.id])
        XCTAssertNil(receipt.remainingGrantIDs); XCTAssertEqual(receipt.reconciliationError, "storageFailure")
        XCTAssertTrue(try store.base.grants().isEmpty)
    }
    private final class ReviewedFailureAudit: AuditSink {
        let phase: AuditOutcome
        let base = MemoryAudit()
        init(_ phase: AuditOutcome) { self.phase = phase }
        func append(_ event: AuditEvent) throws {
            if event.operation == .revoke && event.outcome == phase { throw ChainError.auditFailure }
            try base.append(event)
        }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    func testReviewedRevocationReportsAuditFailureBeforeOrAfterMutation() throws {
        for phase in [AuditOutcome.started, .succeeded] {
            let store = MemoryStore(), access = AccessController(store: store, audit: ReviewedFailureAudit(phase))
            let grant = try Grant(agent: "synthetic", itemIDs: [UUID()], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
            try store.insertGrant(grant)
            XCTAssertThrowsError(try access.revokeReviewedGrant(grant, caller: .human)) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertEqual(try store.grants().isEmpty, phase == .succeeded)
        }
    }
    func testReviewedRevocationRejectsStalePolicyAndNeverRevokesAnotherGrant() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit()), item = UUID()
        let expected = try Grant(agent: "synthetic", itemIDs: [item], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        let other = try Grant(agent: "other", itemIDs: [item], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        try store.insertGrant(expected); try store.insertGrant(other)
        XCTAssertThrowsError(try access.revokeReviewedGrant(expected, caller: .agent("synthetic"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        var altered = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(expected)) as? [String: Any])
        altered["fields"] = ["username"]
        let current = try Codec.decode(Grant.self, JSONSerialization.data(withJSONObject: altered))
        try store.insertGrant(current)
        XCTAssertThrowsError(try access.revokeReviewedGrant(expected, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try store.grants().count, 2)
        try access.revokeReviewedGrant(current, caller: .human)
        XCTAssertEqual(try store.grants(), [other])
        XCTAssertThrowsError(try access.revokeReviewedGrant(current, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try store.grants(), [other])
    }
    func testReviewedRevocationAcceptsWirePrecisionAndRemovesSharedScopeInFull() throws {
        let store = MemoryStore(), audit = MemoryAudit(), access = AccessController(store: store, audit: audit)
        let grant = try Grant(agent: nil, audience: .anyAgent, lifetime: .untilRevoked, approval: .onUse,
                              itemIDs: [UUID(), UUID()], fields: ["value"], expiresAt: nil)
        try store.insertGrant(grant)
        let wire = try Codec.decode(Grant.self, Codec.encode(grant))
        try access.revokeReviewedGrant(wire, caller: .human)
        XCTAssertTrue(try store.grants().isEmpty)
        let events = try audit.events().filter { $0.operation == .revoke }
        XCTAssertEqual(events.map(\.outcome), [.started, .succeeded])
    }
    func testGrantWireEncodingIsCanonicalAcrossSetConstructionAndReload() throws {
        let ids = (0..<20).map { _ in UUID() }, fields = (0..<20).map { "field-\($0)" }
        let grant = try Grant(agent: "synthetic", itemIDs: Set(ids), fields: Set(fields), expiresAt: Date().addingTimeInterval(60))
        let canonical = try Codec.encode(grant)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: canonical) as? [String: Any])
        XCTAssertEqual(object["itemIDs"] as? [String], ids.map(\.uuidString).sorted())
        XCTAssertEqual(object["fields"] as? [String], fields.sorted())
        // Simulate a new Keychain decode on every plan/read. Wire precision is
        // deliberately seconds; compare canonical encoding rather than Date bits.
        for _ in 0..<20 {
            var shuffled = object
            shuffled["itemIDs"] = ids.shuffled().map(\.uuidString)
            shuffled["fields"] = fields.shuffled()
            let loaded = try Codec.decode(Grant.self, JSONSerialization.data(withJSONObject: shuffled))
            XCTAssertEqual(try Codec.encode(loaded), canonical)
        }
    }
    private final class Store: SecretStore {
        let base = MemoryStore()
        var failure: UUID?
        var failQueries = false
        func summaries() throws -> [ItemSummary] { try base.summaries() }
        func read(_ id: UUID) throws -> SecretItem { try base.read(id) }
        func insert(_ item: SecretItem) throws { try base.insert(item) }
        func update(_ item: SecretItem) throws { try base.update(item) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func grants() throws -> [Grant] { if failQueries { throw ChainError.storageFailure }; return try base.grants() }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { if id == failure { throw ChainError.storageFailure }; try base.revokeGrant(id) }
    }
    private func grant(_ store: Store, agent: String?, item: UUID) throws -> Grant {
        let grant = try Grant(agent: agent, audience: agent == nil ? .anyAgent : .exact, lifetime: .untilRevoked,
                              itemIDs: [item], fields: ["value"], expiresAt: nil)
        try store.insertGrant(grant); return grant
    }
    func testSharedGrantRevocationRequiresReviewedPlanAndExplicitAcknowledgement() throws {
        let store = Store(), access = AccessController(store: store, audit: MemoryAudit()), item = UUID()
        _ = try grant(store, agent: "target", item: item)
        let unrelated = try grant(store, agent: "other", item: item)
        let shared = try grant(store, agent: nil, item: item)
        let plan = try access.grantRevocationPlan(agent: "target", caller: .human)
        XCTAssertEqual(plan.grantIDs.count, 2); XCTAssertEqual(plan.sharedGrantIDs, [shared.id])
        XCTAssertThrowsError(try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, caller: .human)) { XCTAssertEqual($0 as? ChainError, .confirmationMismatch) }
        XCTAssertEqual(try store.grants().count, 3)
        XCTAssertThrowsError(try access.revokeAgentGrants(agent: "target", expectedRevision: "stale", includeAnyAgent: true, caller: .human))
        let result = try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, includeAnyAgent: true, caller: .human)
        XCTAssertTrue(result.complete); XCTAssertEqual(result.revokedIDs.count, 2)
        XCTAssertEqual(try store.grants(), [unrelated])
        XCTAssertTrue(try Codec.decode(GrantRevocationReceipt.self, Codec.encode(result)).complete)
    }
    func testNewPermissionInvalidatesPreviewAndAgentsCannotPreviewOrRevoke() throws {
        let store = Store(), access = AccessController(store: store, audit: MemoryAudit()), item = UUID()
        _ = try grant(store, agent: "target", item: item)
        let plan = try access.grantRevocationPlan(agent: "target", caller: .human)
        _ = try grant(store, agent: "target", item: UUID())
        XCTAssertThrowsError(try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertThrowsError(try access.grantRevocationPlan(agent: "target", caller: .agent("target")))
        XCTAssertThrowsError(try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, caller: .agent("target")))
        XCTAssertEqual(try store.grants().count, 2)
    }
    func testPartialRevocationReportsExactRemainingIDsAndStopsWithoutGrantingAnything() throws {
        let store = Store(), access = AccessController(store: store, audit: MemoryAudit())
        for _ in 0..<3 { _ = try grant(store, agent: "target", item: UUID()) }
        let plan = try access.grantRevocationPlan(agent: "target", caller: .human)
        store.failure = plan.grantIDs[1]
        let receipt = try access.revokeAgentGrants(agent: "target", expectedRevision: plan.revision, caller: .human)
        XCTAssertFalse(receipt.complete); XCTAssertEqual(receipt.revokedIDs, [plan.grantIDs[0]])
        XCTAssertEqual(receipt.remainingGrantIDs, Array(plan.grantIDs.dropFirst()))
        XCTAssertEqual(receipt.failures.first?.id, store.failure)
        XCTAssertEqual(receipt.failures.first?.code, "storageFailure")
        store.failure = nil
        let next = try access.grantRevocationPlan(agent: "target", caller: .human)
        XCTAssertTrue(try access.revokeAgentGrants(agent: "target", expectedRevision: next.revision, caller: .human).complete)
    }
}
