import XCTest
@testable import ChainCore

final class RestoreFailureTests: XCTestCase {
    private final class Store: SecretStore {
        let base = MemoryStore()
        var phase: String, inserts = 0, failRead = false
        init(_ phase: String = "none") { self.phase = phase }
        func summaries() throws -> [ItemSummary] { try base.summaries().sorted { $0.id.uuidString < $1.id.uuidString } }
        func read(_ id: UUID) throws -> SecretItem {
            if failRead { failRead = false; throw ChainError.storageFailure }
            return try base.read(id)
        }
        func insert(_ item: SecretItem) throws {
            inserts += 1
            if inserts == 2 && phase == "before" { throw ChainError.storageFailure }
            try base.insert(item)
            if inserts == 2 && phase == "after" { throw NSError(domain: "synthetic-secret-do-not-report", code: 1) }
            if inserts == 2 && phase == "cancel" { throw CancellationError() }
            if inserts == 2 && phase == "readback" { failRead = true }
        }
        func update(_ item: SecretItem) throws { try base.update(item) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func grants() throws -> [Grant] { try base.grants() }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    }
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var phase: String
        let route: String
        var count = 0, failed = false
        init(_ phase: String, route: String) { self.phase = phase; self.route = route }
        func append(_ event: AuditEvent) throws {
            if phase == "persistent" && failed { throw ChainError.auditFailure }
            let matches: Bool
            if phase == "outer" {
                matches = event.operation == (route == "migration" ? .vaultMigration : .restore) && event.outcome == .succeeded
            } else {
                matches = event.operation == .create && event.outcome == (phase == "start" ? .started : .succeeded)
            }
            if ["start", "completion", "persistent", "outer"].contains(phase) && matches {
                count += 1
                let target = phase == "outer" ? (route == "archive" ? 2 : 1) : 2
                if !failed && count == target { failed = true; throw ChainError.auditFailure }
            }
            try base.append(event)
        }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func bundle() throws -> RecoveryBundle {
        try RecoveryBundle(items: (1...3).map {
            try SecretItem(id: UUID(uuidString: String(format: "11111111-1111-1111-1111-%012d", $0))!,
                label: "Synthetic record \($0)", category: .password,
                fields: ["password": " synthetic-secret-e\u{301}-\($0) "], now: Date(timeIntervalSince1970: 100))
        })
    }
    private func restore(_ route: String, _ bundle: RecoveryBundle, _ access: AccessController, source: Store) throws -> RestorePlan {
        switch route {
        case "archive": return try access.restoreArchive(from: URL(fileURLWithPath: "/unused-synthetic.aea"), password: "synthetic", apply: true, caller: .human)
        case "migration": return try access.migrateLegacy(source, apply: true, caller: .human)
        default: return try access.restore(bundle, caller: .human)
        }
    }
    func testPartialRestoreReportsIdentitiesThroughEveryWrapperAndRetriesIdempotently() throws {
        for route in ["direct", "archive", "migration"] {
            for phase in ["before", "after", "readback", "cancel", "start", "completion", "persistent", "outer"] {
                let bundle = try bundle(), source = Store(), store = Store(phase), audit = Audit(phase, route: route)
                for item in bundle.items { try source.insert(item) }
                let engine = PlatformTests.RecoverySpy(); engine.bytes = try Codec.encode(bundle)
                let access = AccessController(store: store, audit: audit, recovery: engine)
                do {
                    _ = try restore(route, bundle, access, source: source)
                    XCTFail("Expected interrupted restore: \(route), \(phase)")
                } catch let failure as RecoveryRestoreFailure {
                    let problem = MachineError(failure, mayHaveCommitted: false)
                    XCTAssertTrue(problem.mayHaveCommitted)
                    XCTAssertNil(problem.importProgress)
                    XCTAssertEqual(problem.code, phase == "cancel" ? "cancelled" : ["start", "completion", "persistent", "outer"].contains(phase) ? "auditFailure" : "storageFailure")
                    let progress = try XCTUnwrap(problem.restoreProgress)
                    let count = phase == "outer" ? 3 : 2
                    XCTAssertEqual(progress.attempts.map(\.id), bundle.items.prefix(count).map(\.summary.id))
                    XCTAssertEqual(progress.attempts.map(\.completed), phase == "outer" ? [true, true, true] : [true, false])
                    XCTAssertEqual(progress.unattemptedCount, 3 - count)
                    XCTAssertEqual(try store.summaries().count, phase == "outer" ? 3 : ["before", "start"].contains(phase) ? 1 : 2)
                    let data = try Codec.encode(problem), text = String(decoding: data, as: UTF8.self)
                    XCTAssertFalse(text.contains("synthetic")); XCTAssertFalse(text.contains("Synthetic"))
                    XCTAssertFalse(String(describing: failure).contains("synthetic"))
                    XCTAssertEqual(try Codec.decode(MachineError.self, data).restoreProgress?.attempts.map(\.id), progress.attempts.map(\.id))
                    // Recover only by a fresh preview and idempotent insert; no rollback.
                    store.phase = "none"; audit.phase = "none"
                    XCTAssertEqual(try access.restorePlan(bundle, caller: .human).unchanged.count, try store.summaries().count)
                    _ = try restore(route, bundle, access, source: source)
                    XCTAssertEqual(try store.summaries().count, 3)
                    for item in bundle.items {
                        XCTAssertEqual(try Codec.encode(store.read(item.summary.id)), try Codec.encode(item))
                        XCTAssertEqual(try Codec.encode(source.read(item.summary.id)), try Codec.encode(item))
                    }
                    XCTAssertTrue(try store.grants().isEmpty)
                }
            }
        }
    }
    func testPreflightFailuresAndReadOnlyPreviewDoNotClaimAttemptedWrites() throws {
        let bundle = try bundle(), store = Store(), access = AccessController(store: store, audit: MemoryAudit())
        _ = try access.restorePlan(bundle, caller: .human)
        XCTAssertEqual(store.inserts, 0)
        XCTAssertThrowsError(try access.restore(bundle, caller: .agent("synthetic"))) {
            XCTAssertEqual($0 as? ChainError, .denied); XCTAssertNil(MachineError($0).restoreProgress)
        }
        var conflicting = bundle.items[0]; conflicting.fields["password"] = "synthetic-conflict"
        try store.insert(conflicting)
        XCTAssertThrowsError(try access.restore(bundle, caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict); XCTAssertNil(MachineError($0).restoreProgress)
        }
        XCTAssertEqual(store.inserts, 1)
        let old = Data("{\"code\":\"storageFailure\",\"message\":\"Failure\",\"mayHaveCommitted\":true}".utf8)
        XCTAssertNil(try Codec.decode(MachineError.self, old).restoreProgress)
    }
}
