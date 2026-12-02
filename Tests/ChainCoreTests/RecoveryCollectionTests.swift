import XCTest
@testable import ChainCore

final class RecoveryCollectionTests: XCTestCase {
    private final class Source: SecretStore, @unchecked Sendable {
        let base = MemoryStore()
        var reads = 0
        var reported: [ItemSummary]?
        var afterRead: (() throws -> Void)?
        func summaries() throws -> [ItemSummary] { try reported ?? base.summaries() }
        func read(_ id: UUID) throws -> SecretItem {
            reads += 1
            let item = try base.read(id), action = afterRead
            afterRead = nil; try action?()
            return item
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
        var onEvent: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws { try base.append(event); try onEvent?(event) }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    func testMigrationStopsCollectingAtPayloadLimitBeforeWritingOrReadingWholeSource() throws {
        let source = Source(), target = MemoryStore(), access = AccessController(store: target, audit: MemoryAudit())
        let fields = Dictionary(uniqueKeysWithValues: (0..<32).map { ("field\($0)", String(repeating: "x", count: 16_384)) })
        for number in 0..<100 { try source.insert(SecretItem(label: "Synthetic \(number)", category: .secureNote, fields: fields)) }
        for apply in [false, true] {
            source.reads = 0
            XCTAssertThrowsError(try access.migrateLegacy(source, apply: apply, caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
                XCTAssertNil(MachineError($0).restoreProgress)
            }
            XCTAssertLessThan(source.reads, 34)
            XCTAssertTrue(try target.summaries().isEmpty)
            XCTAssertEqual(try source.summaries().count, 100)
        }
    }
    func testCollectionRejectsDuplicateOversizedAndMismatchedSummaryLists() throws {
        for mode in ["duplicate", "oversized", "mismatch"] {
            let source = Source(), target = MemoryStore()
            let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic"])
            try source.insert(item)
            var summary = item.summary; summary.label = "Different synthetic"
            source.reported = mode == "mismatch" ? [summary] : Array(repeating: item.summary, count: mode == "duplicate" ? 2 : 10_001)
            for migrate in [false, true] {
                source.reads = 0
                let access = AccessController(store: migrate ? target : source, audit: MemoryAudit())
                XCTAssertThrowsError(try {
                    if migrate { _ = try access.migrateLegacy(source, apply: true, caller: .human) }
                    else { _ = try access.recoveryBundle(caller: .human) }
                }()) {
                    XCTAssertEqual($0 as? ChainError, mode == "mismatch" ? .conflict : .invalidInput)
                }
                XCTAssertEqual(source.reads, mode == "mismatch" ? 1 : 0)
                XCTAssertTrue(try target.summaries().isEmpty)
            }
        }
    }
    func testSourceMutationAndCancellationStopMigrationBeforeAnyDestinationWrite() throws {
        for cancel in [false, true] {
            let source = Source(), target = MemoryStore(), access = AccessController(store: target, audit: MemoryAudit())
            for number in 0..<3 { try source.insert(SecretItem(label: "Synthetic \(number)", category: .password, fields: ["password": "synthetic"])) }
            if !cancel {
                source.afterRead = { try source.insert(SecretItem(label: "New synthetic", category: .password, fields: ["password": "synthetic"])) }
            }
            XCTAssertThrowsError(try access.withOperationCheckpoint({
                if cancel && source.reads > 0 { throw ChainError.cancelled }
            }) { try access.migrateLegacy(source, apply: true, caller: .human) }) {
                XCTAssertEqual($0 as? ChainError, cancel ? .cancelled : .conflict)
                XCTAssertNil(MachineError($0).restoreProgress)
            }
            XCTAssertEqual(source.reads, cancel ? 1 : 3)
            XCTAssertTrue(try target.summaries().isEmpty)
        }
    }
    func testCompletionAuditSourceChangeRejectsBackupAndReportsCompletedMigrationWrites() throws {
        for migrate in [false, true] {
            let source = Source(), target = MemoryStore(), audit = Audit()
            let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-original"])
            try source.insert(item)
            let access = AccessController(store: migrate ? target : source, audit: audit)
            audit.onEvent = { event in
                if event.operation == (migrate ? .vaultMigration : .backup) && event.outcome == .succeeded {
                    var changed = item; changed.summary.label = "Changed synthetic"; changed.fields["password"] = "synthetic-changed"
                    try source.update(changed)
                }
            }
            XCTAssertThrowsError(try {
                    if migrate { _ = try access.migrateLegacy(source, apply: true, caller: .human) }
                    else { _ = try access.recoveryBundle(caller: .human) }
                }()) {
                let problem = MachineError($0)
                XCTAssertEqual(problem.code, "conflict")
                if migrate {
                    XCTAssertTrue(problem.mayHaveCommitted)
                    XCTAssertEqual(problem.restoreProgress?.attempts.map(\.id), [item.summary.id])
                    XCTAssertEqual(problem.restoreProgress?.attempts.map(\.completed), [true])
                    XCTAssertEqual(problem.restoreProgress?.unattemptedCount, 0)
                } else { XCTAssertNil(problem.restoreProgress) }
            }
            XCTAssertEqual(try source.read(item.summary.id).fields["password"], "synthetic-changed")
            if migrate { XCTAssertEqual(try target.read(item.summary.id).fields, item.fields) }
        }
    }
}
