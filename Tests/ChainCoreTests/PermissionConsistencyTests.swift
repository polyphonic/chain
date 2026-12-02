import XCTest
@testable import ChainCore

final class PermissionConsistencyTests: XCTestCase {
    private let epoch = Date(timeIntervalSince1970: 1_800_000_000)
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var onEvent: ((AuditEvent) throws -> Void)?
        var onCompletion: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws {
            try base.append(event)
            try onEvent?(event)
            if event.outcome == .succeeded { try onCompletion?(event) }
        }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func item() throws -> SecretItem {
        try SecretItem(label: "Synthetic permission", category: .apiKey, fields: ["value": "synthetic-secret"])
    }
    private func grant(_ item: SecretItem, seconds: TimeInterval = 60) throws -> Grant {
        try Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["value"], expiresAt: epoch.addingTimeInterval(seconds), now: epoch)
    }
    func testOwnerGrantListRejectsChangesDuringCompletion() throws {
        let store = MemoryStore(), audit = Audit(), item = try item(), grant = try grant(item)
        try store.insert(item); try store.insertGrant(grant)
        audit.onCompletion = { if $0.operation == .grants { try store.revokeGrant(grant.id) } }
        XCTAssertThrowsError(try AccessController(store: store, audit: audit, now: { self.epoch }).grants(caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertEqual(try audit.events().last?.outcome, .failed)
    }
    func testSingleAndReviewedRevocationRejectRecreatedGrantAfterCompletion() throws {
        for reviewed in [false, true] {
            let store = MemoryStore(), audit = Audit(), item = try item(), grant = try grant(item)
            try store.insert(item); try store.insertGrant(grant)
            audit.onCompletion = { event in
                if event.operation == .revoke && event.itemID == grant.id { try store.insertGrant(grant) }
            }
            let access = AccessController(store: store, audit: audit, now: { self.epoch })
            XCTAssertThrowsError(try {
                if reviewed { try access.revokeReviewedGrant(grant, caller: .human) }
                else { try access.revoke(grant.id, caller: .human) }
            }()) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertEqual(try store.grants().map(\.id), [grant.id])
        }
    }
    func testItemPolicyReplacementRechecksItsOutermostReceipt() throws {
        for clear in [false, true] {
            let store = MemoryStore(), audit = Audit(), item = try item(), original = try grant(item), replacement = try grant(item)
            try store.insert(item); try store.insertGrant(original)
            audit.onCompletion = { event in
                guard event.operation == .grant && event.itemID == item.summary.id else { return }
                if clear { try store.insertGrant(replacement) }
                else { try store.revokeGrant(replacement.id) }
            }
            let access = AccessController(store: store, audit: audit, now: { self.epoch })
            XCTAssertThrowsError(try access.replaceItemGrants(item.summary.id, expected: [original], desired: clear ? [] : [replacement], caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .conflict)
            }
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
        }
    }
    func testGrantPreviewRejectsChangedRecordOrExpiryAfterItsReceipt() throws {
        for expires in [false, true] {
            let store = MemoryStore(), audit = Audit(), item = try item(), grant = try grant(item, seconds: 1)
            try store.insert(item)
            var time = epoch
            audit.onCompletion = { event in
                guard event.operation == .grants else { return }
                if expires { time = self.epoch.addingTimeInterval(2) }
                else { var changed = item; changed.summary.revision = UUID(); try store.update(changed) }
            }
            let access = AccessController(store: store, audit: audit, now: { time })
            XCTAssertThrowsError(try access.grantPreview(grant, caller: .human)) {
                XCTAssertEqual($0 as? ChainError, expires ? .expired : .conflict)
            }
            XCTAssertTrue(try store.grants().isEmpty)
        }
    }
    func testGrantCreationRejectsRevocationDuringItsCompletionReceipt() throws {
        let store = MemoryStore(), audit = Audit(), item = try item(), grant = try grant(item)
        try store.insert(item)
        audit.onCompletion = { event in
            if event.operation == .grant && event.itemID == grant.id { try store.revokeGrant(grant.id) }
        }
        let access = AccessController(store: store, audit: audit, now: { self.epoch })
        XCTAssertThrowsError(try access.grant(grant, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertTrue(try store.grants().isEmpty)
    }
    func testGrantCreationRefusesPolicyCapacityBeforeWriting() throws {
        let store = MemoryStore(), item = try item()
        try store.insert(item)
        for _ in 0..<10_000 { try store.insertGrant(grant(item)) }
        let candidate = try grant(item)
        let access = AccessController(store: store, audit: MemoryAudit(), now: { self.epoch })
        XCTAssertThrowsError(try access.grant(candidate, caller: .human)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        XCTAssertEqual(try store.grants().count, 10_000)
        XCTAssertFalse(try store.grants().contains(where: { $0.id == candidate.id }))
    }
    func testItemPolicyCannotRevokeUnreviewedPolicyThatReusedAnOldGrantID() throws {
        let store = MemoryStore(), audit = Audit(), selected = try item(), other = try item()
        let original = try grant(selected), desired = try grant(selected)
        var encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(original)) as? [String: Any])
        encoded["itemIDs"] = [other.summary.id.uuidString]
        let unreviewed = try Codec.decode(Grant.self, JSONSerialization.data(withJSONObject: encoded))
        try store.insert(selected); try store.insert(other); try store.insertGrant(original)
        var previews = 0
        audit.onCompletion = { event in
            guard event.operation == .grants else { return }
            previews += 1
            // First list establishes the reviewed set; the desired policy's
            // preview is the second receipt, before any revocation occurs.
            if previews == 2 { try store.revokeGrant(original.id); try store.insertGrant(unreviewed) }
        }
        let access = AccessController(store: store, audit: audit, now: { self.epoch })
        XCTAssertThrowsError(try access.replaceItemGrants(selected.summary.id, expected: [original], desired: [desired], caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertEqual(try store.grants(), [unreviewed])
    }
    func testRecordDeletionPreservesPolicyChangedDuringItsRevocationStart() throws {
        let store = MemoryStore(), audit = Audit(), selected = try item(), other = try item(), original = try grant(selected)
        var encoded = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(original)) as? [String: Any])
        encoded["itemIDs"] = [other.summary.id.uuidString]
        let unreviewed = try Codec.decode(Grant.self, JSONSerialization.data(withJSONObject: encoded))
        try store.insert(selected); try store.insert(other); try store.insertGrant(original)
        audit.onEvent = { event in
            if event.operation == .revoke && event.itemID == original.id && event.outcome == .started {
                try store.revokeGrant(original.id); try store.insertGrant(unreviewed)
            }
        }
        let access = AccessController(store: store, audit: audit, now: { self.epoch })
        XCTAssertThrowsError(try access.delete(selected.summary.id, expectedRevision: RecordRevision.token(selected.summary), caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertEqual(try store.grants(), [unreviewed])
        XCTAssertEqual(try store.read(selected.summary.id), selected)
    }
}
