import XCTest
@testable import ChainCore

final class TrashBrowsingTests: XCTestCase {
    private final class Store: SecretStore {
        let base = MemoryStore()
        var reads = 0
        var afterRead: (() throws -> Void)?
        func summaries() throws -> [ItemSummary] { try base.summaries() }
        func read(_ id: UUID) throws -> SecretItem {
            reads += 1; let item = try base.read(id); try afterRead?(); return item
        }
        func insert(_ item: SecretItem) throws { try base.insert(item) }
        func update(_ item: SecretItem) throws { try base.update(item) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func grants() throws -> [Grant] { try base.grants() }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    }
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var completed: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws {
            try base.append(event)
            if event.outcome == .succeeded { try completed?(event) }
        }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func tombstone(fields: [String: String] = ["value": "synthetic-retained-secret"]) throws -> SecretItem {
        let time = Date(timeIntervalSince1970: 1_800_000_000)
        return try SecretItem(label: "Synthetic deleted note", category: .deleted, fields: fields, now: time,
            metadata: [TrashRecord.key: .object(["version": .integer(1), "category": .string("secure-note"), "deletedAt": try .encoded(time), "expiresAt": try .encoded(time.addingTimeInterval(30 * 86400))])])
    }
    func testMetadataBrowsingDoesNotReadRetainedPayloadsAndInspectionReadsOnlySelection() throws {
        let store = Store(), audit = Audit(), access = AccessController(store: store, audit: audit)
        let selected = try tombstone(), other = try tombstone()
        var malformed = try tombstone(); malformed.metadata = [:]
        for item in [selected, other, malformed] { try store.insert(item) }
        let rows = try access.recentlyDeletedSummaries(caller: .human)
        XCTAssertEqual(rows.count, 3); XCTAssertEqual(store.reads, 0)
        XCTAssertFalse(String(decoding: try Codec.encode(rows), as: UTF8.self).contains("synthetic-retained-secret"))
        let details = try access.inspectDeleted(selected.summary.id, expectedRevision: RecordRevision.token(selected.summary), caller: .human)
        XCTAssertEqual(details.item.id, selected.summary.id); XCTAssertEqual(store.reads, 1)
        XCTAssertFalse(String(decoding: try Codec.encode(details), as: UTF8.self).contains("synthetic-retained-secret"))
        XCTAssertThrowsError(try access.inspectDeleted(selected.summary.id, expectedRevision: "stale", caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertThrowsError(try access.inspectDeleted(malformed.summary.id, expectedRevision: RecordRevision.token(malformed.summary), caller: .human))
        store.reads = 0
        XCTAssertThrowsError(try access.recentlyDeletedSummaries(caller: .agent("synthetic"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        XCTAssertThrowsError(try access.inspectDeleted(selected.summary.id, expectedRevision: RecordRevision.token(selected.summary), caller: .agent("synthetic"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        XCTAssertEqual(store.reads, 0)
    }
    func testFullTrashScanAndSelectedInspectionRejectChangesDuringReadAndCompletion() throws {
        for operation in ["list", "inspect"] {
            for phase in ["read", "audit", "delete"] {
                let store = Store(), audit = Audit(), item = try tombstone()
                try store.insert(item)
                var replacement = item; replacement.summary.revision = UUID()
                var changed = false
                func change() throws {
                    guard !changed else { return }; changed = true
                    if phase == "delete" { try store.delete(item.summary.id) }
                    else { try store.update(replacement) }
                }
                if phase == "read" { store.afterRead = { try change() } }
                else { audit.completed = { event in
                    if event.operation == (operation == "list" ? .list : .read) { try change() }
                } }
                let access = AccessController(store: store, audit: audit)
                XCTAssertThrowsError(try operation == "list" ? access.recentlyDeleted(caller: .human) :
                    [access.inspectDeleted(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)]) {
                    XCTAssertEqual($0 as? ChainError, .conflict, "\(operation) / \(phase)")
                }
                XCTAssertEqual(try audit.events().last?.outcome, .failed)
            }
        }
    }
    func testFullTrashScanBoundsAggregatePayloadAndMetadataRemainsBrowsable() throws {
        let store = Store(), access = AccessController(store: store, audit: MemoryAudit())
        let fields = Dictionary(uniqueKeysWithValues: (0..<32).map { ("field\($0)", String(repeating: "x", count: 16_384)) })
        for _ in 0..<40 { try store.insert(tombstone(fields: fields)) }
        XCTAssertThrowsError(try access.recentlyDeleted(caller: .human)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        XCTAssertLessThan(store.reads, 40)
        store.reads = 0
        let rows = try access.recentlyDeletedSummaries(caller: .human)
        XCTAssertEqual(rows.count, 40); XCTAssertEqual(store.reads, 0)
        XCTAssertNoThrow(try access.inspectDeleted(rows[0].id, expectedRevision: RecordRevision.token(rows[0]), caller: .human))
        XCTAssertEqual(store.reads, 1)
    }
    func testCancellationStopsTrashScanBeforeRemainingPayloadsAreRead() throws {
        let store = Store(), gate = OwnerOperationGate(timeout: 60)
        for _ in 0..<5 { try store.insert(tombstone()) }
        store.afterRead = { if store.reads == 2 { gate.invalidate() } }
        let access = AccessController(store: store, audit: MemoryAudit())
        XCTAssertThrowsError(try access.withOperationCheckpoint({ try gate.check() }) {
            try access.recentlyDeleted(caller: .human)
        }) { XCTAssertEqual($0 as? ChainError, .authenticationRequired) }
        XCTAssertEqual(store.reads, 2)
    }
}
