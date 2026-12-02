import XCTest
@testable import ChainCore

final class ImportPlanningTests: XCTestCase {
    // The operation checkpoint runs synchronously on the same test thread.
    private final class Store: SecretStore, @unchecked Sendable {
        let base = MemoryStore()
        var reads = 0, inserts = 0, serialize = false
        var reported: [ItemSummary]?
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
    private func input(_ rows: String) throws -> CredentialImport {
        try CredentialImport(data: Data(("title,password\n" + rows).utf8), format: .genericCSV)
    }
    private func failWithoutWrites(_ input: CredentialImport, store: Store, code: ChainError) throws {
        let count = store.inserts
        for apply in [false, true] {
            XCTAssertThrowsError(try AccessController(store: store, audit: MemoryAudit()).importCredentials(input, apply: apply, caller: .human)) {
                XCTAssertEqual($0 as? ChainError, code)
                XCTAssertNil(MachineError($0).importProgress)
            }
            XCTAssertEqual(store.inserts, count)
        }
    }
    func testRepeatedRowsReadEachExistingSecretOnceAndReuseStagedIdentity() throws {
        let input = try input(String(repeating: "Synthetic,synthetic\n", count: 1_000))
        for existing in [false, true] {
            let store = Store(), audit = Audit()
            if existing { try store.base.insert(input.records[0].record.item()) }
            let rows = try AccessController(store: store, audit: audit).importCredentials(input, apply: true, caller: .human)
            XCTAssertEqual(rows.filter { $0.status == "insert" }.count, existing ? 0 : 1)
            XCTAssertEqual(rows.filter { $0.status == "unchanged" }.count, existing ? 1_000 : 999)
            XCTAssertEqual(store.reads, existing ? 1 : 2) // Existing comparison, or immediate plus final-receipt write verification.
            XCTAssertEqual(try store.summaries().count, 1)
        }
    }
    func testAmbiguousDuplicateLabelsConflictWithoutReadingSecrets() throws {
        let input = try input("Synthetic,synthetic\n")
        let store = Store()
        for _ in 0..<2 { try store.base.insert(input.records[0].record.item()) }
        let access = AccessController(store: store, audit: MemoryAudit())
        XCTAssertEqual(try access.importCredentials(input, caller: .human).map(\.status), ["conflict"])
        XCTAssertThrowsError(try access.importCredentials(input, apply: true, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(store.reads, 0); XCTAssertEqual(store.inserts, 0)
    }
    func testUnsortedDistinctImportsResolveEveryExistingIdentity() throws {
        let store = Store()
        let originals = try input((0..<300).reversed().map { "Synthetic \($0),synthetic-\($0)\n" }.joined())
        for entry in originals.records { try store.base.insert(entry.record.item()) }
        let incoming = try input((0..<300).map { "SYNTHETIC \($0),synthetic-\($0)\n" }.joined())
        let rows = try AccessController(store: store, audit: MemoryAudit()).importCredentials(incoming, apply: true, caller: .human)
        XCTAssertEqual(rows.count, 300); XCTAssertTrue(rows.allSatisfy { $0.status == "unchanged" })
        XCTAssertEqual(store.reads, 300); XCTAssertEqual(store.inserts, 0)
    }
    func testIndexPreservesFoundationUnicodeDuplicateComparison() throws {
        let pairs = [("ß", "ss"), ("Σ", "ς"), ("é", "e\u{301}"), ("K", "K"), ("İ", "i"), ("I", "ı"), ("SYNTHETIC", "synthetic")]
        for (first, second) in pairs {
            let input = try input("\(first),synthetic\n\(second),synthetic\n")
            for existing in [false, true] {
                let store = Store()
                if existing { try store.base.insert(input.records[0].record.item()) }
                let rows = try AccessController(store: store, audit: MemoryAudit()).importCredentials(input, caller: .human)
                XCTAssertEqual(rows.map(\.status), [existing ? "unchanged" : "insert", first.caseInsensitiveCompare(second) == .orderedSame ? "unchanged" : "insert"], "\(first) / \(second)")
            }
        }
    }
    func testCountAndAggregateInputLimitsRejectBeforeWrites() throws {
        let otp = "otpauth://totp/Synthetic:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let expanded = try CredentialImport(data: Data(("title,password,otpauth\n" + String(repeating: "Synthetic,synthetic,\(otp)\n", count: 5_001)).utf8), format: .genericCSV)
        XCTAssertEqual(expanded.records.count, 10_002)
        try failWithoutWrites(expanded, store: Store(), code: .invalidInput)
        let payload = String(repeating: "x", count: 16_384)
        let large = try CredentialImport(data: Data(("title,password,notes\n" + (0..<1_010).map { "Synthetic \($0),synthetic,\(payload)\n" }.joined()).utf8), format: .genericCSV)
        XCTAssertTrue(large.invalid.isEmpty); XCTAssertEqual(large.records.count, 1_010)
        try failWithoutWrites(large, store: Store(), code: .invalidInput)
    }
    func testStoreBoundsAndSummaryMismatchRefuseBeforeWrites() throws {
        let input = try input("Synthetic,synthetic\n")
        let item = try input.records[0].record.item()
        for mode in ["duplicate", "oversized", "full", "mismatch"] {
            let store = Store(); try store.base.insert(item)
            if mode == "full" {
                store.reported = (0..<10_000).map { ItemSummary(id: UUID(), label: "Other \($0)", category: .password, createdAt: item.summary.createdAt, updatedAt: item.summary.updatedAt) }
            } else if mode == "mismatch" {
                var summary = item.summary; summary.revision = UUID(); store.reported = [summary]
            } else { store.reported = Array(repeating: item.summary, count: mode == "duplicate" ? 2 : 10_001) }
            try failWithoutWrites(input, store: store, code: mode == "mismatch" ? .conflict : .invalidInput)
            XCTAssertEqual(store.reads, mode == "mismatch" ? 2 : 0)
        }
    }
    func testExistingPayloadBudgetStopsReadingBeforeWholeStoreIsLoaded() throws {
        let store = Store()
        var fields = Dictionary(uniqueKeysWithValues: (0..<31).map { ("field\($0)", String(repeating: "x", count: 16_384)) })
        fields["password"] = "synthetic"
        for number in 0..<100 { try store.base.insert(SecretItem(label: "Synthetic \(number)", category: .password, fields: fields)) }
        let input = try input((0..<100).map { "Synthetic \($0),synthetic\n" }.joined())
        try failWithoutWrites(input, store: store, code: .invalidInput)
        XCTAssertLessThan(store.reads, 72); XCTAssertGreaterThan(store.reads, 60)
    }
    func testMutationAndCancellationDuringPlanningPreventWrites() throws {
        for cancel in [false, true] {
            let input = try input("Existing,synthetic\nNew,synthetic\n"), store = Store()
            try store.base.insert(input.records[0].record.item())
            if !cancel { store.afterRead = { try store.base.insert(input.records[1].record.item()) } }
            let access = AccessController(store: store, audit: MemoryAudit())
            XCTAssertThrowsError(try access.withOperationCheckpoint({ if cancel && store.reads > 0 { throw ChainError.cancelled } }) {
                try access.importCredentials(input, apply: true, caller: .human)
            }) {
                XCTAssertEqual($0 as? ChainError, cancel ? .cancelled : .conflict)
                XCTAssertNil(MachineError($0).importProgress)
            }
            XCTAssertEqual(store.inserts, 0)
        }
    }
    func testFinalAuditMutationRejectsPreviewAndPreservesCompletedImportReceipts() throws {
        for apply in [false, true] {
            let store = Store(), audit = Audit(), input = try input("Synthetic,synthetic\n")
            audit.onEvent = { event in
                if event.operation == (apply ? .credentialImport : .importPreview) && event.outcome == .succeeded {
                    try store.base.insert(SecretItem(label: "Concurrent synthetic", category: .password, fields: ["password": "synthetic"]))
                }
            }
            XCTAssertThrowsError(try AccessController(store: store, audit: audit).importCredentials(input, apply: apply, caller: .human)) {
                let problem = MachineError($0)
                XCTAssertEqual(problem.code, "conflict")
                if apply {
                    XCTAssertTrue(problem.mayHaveCommitted)
                    XCTAssertEqual(problem.importProgress?.attempts.map(\.completed), [true])
                    XCTAssertEqual(problem.importProgress?.unattemptedCount, 0)
                } else { XCTAssertNil(problem.importProgress) }
            }
            XCTAssertEqual(store.inserts, apply ? 1 : 0)
        }
    }
    func testStoredTimestampPrecisionDoesNotCreateFalseImportConflicts() throws {
        let store = Store(); store.serialize = true
        let access = AccessController(store: store, audit: MemoryAudit()), input = try input("Synthetic,synthetic\n")
        XCTAssertEqual(try access.importCredentials(input, apply: true, caller: .human).map(\.status), ["insert"])
        XCTAssertEqual(try access.importCredentials(input, apply: true, caller: .human).map(\.status), ["unchanged"])
        XCTAssertEqual(store.inserts, 1)
    }
}
