import XCTest
@testable import ChainCore

final class ImportFailureTests: XCTestCase {
    private let csv = "title,password\nSynthetic one,synthetic-value-one\nSynthetic two,synthetic-value-two\nSynthetic three,synthetic-value-three\n"
    private final class Store: SecretStore {
        let base = MemoryStore()
        var phase: String, inserts = 0, failRead = false
        init(_ phase: String) { self.phase = phase }
        func summaries() throws -> [ItemSummary] { try base.summaries() }
        func read(_ id: UUID) throws -> SecretItem {
            if failRead { failRead = false; throw ChainError.storageFailure }
            return try base.read(id)
        }
        func insert(_ item: SecretItem) throws {
            inserts += 1
            if inserts == 2 && phase == "before" { throw ChainError.storageFailure }
            try base.insert(item)
            if inserts == 2 && phase == "after" { throw NSError(domain: "synthetic-value-two", code: 1) }
            if inserts == 2 && phase == "cancelled" { throw CancellationError() }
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
        let phase: String
        var count = 0, failed = false
        init(_ phase: String) { self.phase = phase }
        func append(_ event: AuditEvent) throws {
            let matches = phase == "outer" ? event.operation == .credentialImport && event.outcome == .succeeded :
                event.operation == .create && event.outcome == (phase == "start" ? .started : .succeeded)
            if ["start", "completion", "outer"].contains(phase) && matches {
                count += 1
                if !failed && count == (phase == "outer" ? 1 : 2) { failed = true; throw ChainError.auditFailure }
            }
            try base.append(event)
        }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    func testPartialImportReportsUncertainIdentityAndStopsBeforeNextWrite() throws {
        for phase in ["before", "after", "cancelled", "readback", "start", "completion", "outer"] {
            let store = Store(phase), audit = Audit(phase), access = AccessController(store: store, audit: audit)
            let input = try CredentialImport(data: Data(csv.utf8), format: .genericCSV)
            do { _ = try access.importCredentials(input, apply: true, caller: .human); XCTFail("Expected failure: \(phase)") }
            catch let failure as CredentialImportFailure {
                let problem = MachineError(failure, mayHaveCommitted: false)
                XCTAssertTrue(problem.mayHaveCommitted)
                if phase == "cancelled" { XCTAssertEqual(problem.code, "cancelled") }
                let progress = try XCTUnwrap(problem.importProgress)
                let attempts = progress.attempts
                XCTAssertEqual(attempts.map(\.row), phase == "outer" ? [2, 3, 4] : [2, 3])
                XCTAssertEqual(attempts.map(\.completed), phase == "outer" ? [true, true, true] : [true, false])
                XCTAssertEqual(progress.unattemptedCount, phase == "outer" ? 0 : 1)
                XCTAssertEqual(Set(attempts.map(\.id)).count, attempts.count)
                XCTAssertEqual(try store.summaries().count, phase == "outer" ? 3 : ["before", "start"].contains(phase) ? 1 : 2)
                for attempt in attempts where attempt.completed { XCTAssertEqual(try store.read(attempt.id).summary.category, attempt.category) }
                let encoded = try Codec.encode(problem)
                let text = String(decoding: encoded, as: UTF8.self)
                for secret in ["synthetic-value", "Synthetic one", "Synthetic two", "Synthetic three"] { XCTAssertFalse(text.contains(secret)) }
                XCTAssertEqual(try Codec.decode(MachineError.self, encoded).importProgress?.attempts.map(\.id), attempts.map(\.id))
                XCTAssertFalse(String(describing: failure).contains("synthetic"))
                // A fresh preview reconciles actual state; retry never duplicates
                // a write which committed before its verification failed.
                store.phase = "none"
                let preview = try access.importCredentials(input, caller: .human)
                XCTAssertEqual(preview.filter { $0.status == "unchanged" }.count, try store.summaries().count)
                _ = try access.importCredentials(input, apply: true, caller: .human)
                XCTAssertEqual(try store.summaries().count, 3)
                XCTAssertTrue(try store.grants().isEmpty)
            }
        }
    }
    func testPreflightAndAgentFailuresNeverContainWriteProgress() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let input = try CredentialImport(data: Data((csv + "Synthetic one,different\n").utf8), format: .genericCSV)
        for caller in [Caller.human, .agent("synthetic")] {
            XCTAssertThrowsError(try access.importCredentials(input, apply: true, caller: caller)) {
                XCTAssertNil(MachineError($0).importProgress)
                XCTAssertTrue($0 is ChainError)
            }
        }
        XCTAssertTrue(try store.summaries().isEmpty)
        let old = Data("{\"code\":\"storageFailure\",\"message\":\"Failure\",\"mayHaveCommitted\":true}".utf8)
        XCTAssertNil(try Codec.decode(MachineError.self, old).importProgress)
    }
}
