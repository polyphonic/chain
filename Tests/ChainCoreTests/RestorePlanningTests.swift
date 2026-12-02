import XCTest
@testable import ChainCore

final class RestorePlanningTests: XCTestCase {
    // All callbacks run synchronously in these fixtures.
    private final class Store: SecretStore, @unchecked Sendable {
        let base = MemoryStore()
        var reads = 0, inserts = 0, serialize = false
        var reported: [ItemSummary]?
        var reportedGrants: [Grant]?
        var afterRead: (() throws -> Void)?
        func summaries() throws -> [ItemSummary] { try reported ?? base.summaries() }
        func read(_ id: UUID) throws -> SecretItem {
            reads += 1
            let item = try base.read(id), action = afterRead
            afterRead = nil; try action?()
            return item
        }
        func insert(_ item: SecretItem) throws {
            inserts += 1
            try base.insert(serialize ? Codec.decode(SecretItem.self, Codec.encode(item)) : item)
        }
        func update(_ item: SecretItem) throws { try base.update(item) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func grants() throws -> [Grant] { try reportedGrants ?? base.grants() }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    }
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var onEvent: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws { try base.append(event); try onEvent?(event) }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func item(_ label: String = "Synthetic") throws -> SecretItem {
        try SecretItem(label: label, category: .password, fields: ["password": "synthetic-secret"])
    }
    private func invoke(_ route: String, _ bundle: RecoveryBundle, access: AccessController, source: Store, apply: Bool) throws -> RestorePlan {
        switch route {
        case "archive": return try access.restoreArchive(from: URL(fileURLWithPath: "/unused-synthetic.aea"), password: "synthetic", apply: apply, caller: .human)
        case "migration": return try access.migrateLegacy(source, apply: apply, caller: .human)
        default: return try apply ? access.restore(bundle, caller: .human) : access.restorePlan(bundle, caller: .human)
        }
    }
    func testDestinationBoundsAndMismatchedSummariesRefuseBeforeWrites() throws {
        let item = try item(), bundle = try RecoveryBundle(items: [item])
        for mode in ["duplicate", "oversized", "full", "mismatch", "duplicateGrants", "oversizedGrants"] {
            let store = Store(); try store.base.insert(item)
            if mode == "full" {
                store.reported = (0..<10_000).map { ItemSummary(id: UUID(), label: "Other \($0)", category: .password, createdAt: item.summary.createdAt, updatedAt: item.summary.updatedAt) }
            } else if mode == "mismatch" {
                var summary = item.summary; summary.revision = UUID(); store.reported = [summary]
            } else if mode.hasSuffix("Grants") {
                let grant = try Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
                store.reportedGrants = Array(repeating: grant, count: mode == "duplicateGrants" ? 2 : 10_001)
            } else { store.reported = Array(repeating: item.summary, count: mode == "duplicate" ? 2 : 10_001) }
            let access = AccessController(store: store, audit: MemoryAudit())
            for apply in [false, true] {
                XCTAssertThrowsError(try apply ? access.restore(bundle, caller: .human) : access.restorePlan(bundle, caller: .human)) {
                    XCTAssertEqual($0 as? ChainError, mode == "mismatch" ? .conflict : .invalidInput)
                    XCTAssertNil(MachineError($0).restoreProgress)
                }
                XCTAssertEqual(store.inserts, 0)
            }
            XCTAssertEqual(store.reads, mode == "mismatch" ? 2 : 0)
        }
    }
    func testComparisonBudgetStopsBeforeReadingAllLargeDestinationRecords() throws {
        let store = Store(), items = try (0..<100).map { try item("Synthetic \($0)") }
        let fields = Dictionary(uniqueKeysWithValues: (0..<32).map { ("field\($0)", String(repeating: "x", count: 16_384)) })
        for var item in items { item.fields = fields; try store.base.insert(item) }
        let bundle = try RecoveryBundle(items: items), access = AccessController(store: store, audit: MemoryAudit())
        for apply in [false, true] {
            store.reads = 0
            XCTAssertThrowsError(try apply ? access.restore(bundle, caller: .human) : access.restorePlan(bundle, caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .invalidInput); XCTAssertNil(MachineError($0).restoreProgress)
            }
            XCTAssertLessThan(store.reads, 34); XCTAssertGreaterThan(store.reads, 30)
            XCTAssertEqual(store.inserts, 0)
        }
    }
    func testBundleValidationChecksCancellationBetweenRecords() throws {
        let bundle = try RecoveryBundle(items: (0..<100).map { try item("Synthetic \($0)") })
        var checks = 0
        XCTAssertThrowsError(try bundle.validate(checkpoint: {
            checks += 1
            if checks == 4 { throw ChainError.cancelled }
        })) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        XCTAssertEqual(checks, 4)
        let fields = Dictionary(uniqueKeysWithValues: (0..<32).map { ("field\($0)", String(repeating: "x", count: 16_384)) })
        // Reuse field storage across records; validation must not serialize an
        // unbounded aggregate before discovering the 16 MiB limit.
        let oversized = try (0..<100).map { try SecretItem(label: "Synthetic \($0)", category: .secureNote, fields: fields) }
        XCTAssertThrowsError(try RecoveryBundle(items: oversized)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
    }
    func testDestinationChangesAndCancellationDuringPlanningPreventWrites() throws {
        let first = try item("Existing"), next = try item("New"), bundle = try RecoveryBundle(items: [first, next])
        for mode in ["insert", "replace", "cancel"] {
            let store = Store(); try store.base.insert(first)
            if mode != "cancel" {
                store.afterRead = {
                    if mode == "insert" { try store.base.insert(next) }
                    else { var changed = first; changed.summary.revision = UUID(); changed.fields["password"] = "changed-synthetic"; try store.base.update(changed) }
                }
            }
            let access = AccessController(store: store, audit: MemoryAudit())
            XCTAssertThrowsError(try access.withOperationCheckpoint({ if mode == "cancel" && store.reads > 0 { throw ChainError.cancelled } }) {
                try access.restore(bundle, caller: .human)
            }) {
                XCTAssertEqual($0 as? ChainError, mode == "cancel" ? .cancelled : .conflict)
                XCTAssertNil(MachineError($0).restoreProgress)
            }
            XCTAssertEqual(store.inserts, 0)
        }
    }
    func testFinalReceiptChangesAreRejectedAcrossPreviewAndRestoreWrappers() throws {
        let items = try (0..<3).map { try item("Synthetic \($0)") }, bundle = try RecoveryBundle(items: items)
        for route in ["direct", "archive", "migration"] {
            for apply in [false, true] {
                for mutateGrant in [false, true] {
                    let store = Store(), source = Store(), audit = Audit()
                    for item in items { try source.base.insert(item) }
                    if !apply { try store.base.insert(items[0]) }
                    let engine = PlatformTests.RecoverySpy(); engine.bytes = try Codec.encode(bundle)
                    let access = AccessController(store: store, audit: audit, recovery: engine)
                    var completions = 0
                    audit.onEvent = { event in
                        let operation: AuditOperation = route == "migration" ? .vaultMigration : apply ? .restore : .importPreview
                        if event.operation == operation && event.outcome == .succeeded {
                            completions += 1
                            if completions == (route == "archive" ? 2 : 1) {
                                if mutateGrant {
                                    try store.base.insertGrant(Grant(agent: "synthetic", itemIDs: [items[0].summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60)))
                                } else {
                                    var changed = try store.base.read(items[0].summary.id)
                                    changed.summary.revision = UUID(); changed.fields["password"] = "changed-synthetic"
                                    try store.base.update(changed)
                                }
                            }
                        }
                    }
                    XCTAssertThrowsError(try invoke(route, bundle, access: access, source: source, apply: apply)) {
                        let problem = MachineError($0)
                        XCTAssertEqual(problem.code, "conflict", "\(route), apply=\(apply), grant=\(mutateGrant)")
                        if apply {
                            XCTAssertTrue(problem.mayHaveCommitted)
                            XCTAssertEqual(problem.restoreProgress?.attempts.count, 3)
                            XCTAssertTrue(problem.restoreProgress?.attempts.allSatisfy(\.completed) == true)
                            XCTAssertEqual(problem.restoreProgress?.unattemptedCount, 0)
                        } else { XCTAssertNil(problem.restoreProgress) }
                        let text = String(decoding: try! Codec.encode(problem), as: UTF8.self)
                        XCTAssertFalse(text.contains("Synthetic")); XCTAssertFalse(text.contains("synthetic"))
                    }
                    XCTAssertEqual(store.inserts, apply ? 3 : 0)
                }
            }
        }
    }
    func testSerializedTimestampPrecisionPreservesIdempotentRestoration() throws {
        let store = Store(); store.serialize = true
        let bundle = try RecoveryBundle(items: [item()]), access = AccessController(store: store, audit: MemoryAudit())
        XCTAssertEqual(try access.restore(bundle, caller: .human).insert.count, 1)
        XCTAssertEqual(try access.restore(bundle, caller: .human).unchanged.count, 1)
        XCTAssertEqual(store.inserts, 1)
    }
}
