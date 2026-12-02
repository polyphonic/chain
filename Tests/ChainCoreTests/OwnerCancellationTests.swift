import XCTest
@testable import ChainCore

@MainActor final class OwnerCancellationTests: XCTestCase {
    private final class Probe: @unchecked Sendable {
        let entered = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var count = 0
        func completed() { lock.lock(); defer { lock.unlock() }; count += 1 }
        var completions: Int { lock.lock(); defer { lock.unlock() }; return count }
    }
    private final class Audit: AuditSink {
        let probe: Probe, phase: AuditOutcome
        var blocked = false
        init(_ probe: Probe, phase: AuditOutcome) { self.probe = probe; self.phase = phase }
        func append(_ event: AuditEvent) throws {
            if event.operation == .create && event.outcome == .succeeded { probe.completed() }
            if !blocked && event.operation == .create && event.outcome == phase {
                blocked = true; probe.entered.signal()
                guard probe.release.wait(timeout: .now() + 5) == .success else { throw ChainError.auditFailure }
            }
        }
        func events() throws -> [AuditEvent] { [] }
    }
    private final class Clock { var time: TimeInterval = 0 }
    private func exercise(_ trigger: String, phase: AuditOutcome = .succeeded, batch: Bool = false) async throws {
        let probe = Probe(), clock = Clock()
        let vault = OwnedVault(store: MemoryStore(), audit: Audit(probe, phase: phase))
        try vault.initialize(caller: .human)
        let session = try OwnerSession(vault: vault, idleTimeout: trigger == "deadline" ? 0.2 : 300,
            clock: { trigger == "deadline" ? OwnerSession.continuousTime() : clock.time }, authenticate: {})
        defer { session.close(); probe.release.signal() }
        try await session.unlock()
        let ids = [UUID(), UUID(), UUID()]
        let record = try JSONValue.encoded(CredentialRecord(label: "Synthetic", category: .password, fields: ["password": "synthetic-only"]))
        let task = Task {
            if batch {
                return try await session.request("record.batchCreate", params: ["records": .array(ids.map { .object(["id": .string($0.uuidString), "record": record, "allowDuplicate": .bool(true)]) })])
            }
            return try await session.request("import.apply", params: ["format": .string("generic-csv"),
                "csv": .string("title,password\nSynthetic first,synthetic-one\nSynthetic second,synthetic-two\nSynthetic third,synthetic-three\n")])
        }
        let entered = await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: probe.entered.wait(timeout: .now() + 5) == .success) }
        }
        XCTAssertTrue(entered)
        switch trigger {
        case "cancel": task.cancel()
        case "close": session.close()
        case "idle": clock.time = 301; session.expireIfNeeded()
        case "lifetime": clock.time = 3601; session.expireIfNeeded()
        case "deadline": try await Task.sleep(for: .milliseconds(300))
        default: session.lock(reason: "sleep")
        }
        probe.release.signal()
        do { _ = try await task.value; XCTFail("Invalidated work returned success") }
        catch let error as OwnerOperationFailure {
            XCTAssertTrue(error.problem.mayHaveCommitted)
            XCTAssertTrue(["cancelled", "authenticationRequired"].contains(error.problem.code))
        }
        XCTAssertEqual(probe.completions, phase == .started ? 0 : 1, "\(trigger) must stop subsequent writes")
        if trigger != "close" {
            try await session.unlock()
            let records = try await session.records()
            XCTAssertEqual(records.count, phase == .started ? 0 : 1)
            // A new operation gets a fresh gate, not the cancelled one's state.
            let next = try CredentialRecord(label: "Synthetic next", category: .password, fields: ["password": "synthetic-next"])
            _ = try await session.create(next, id: UUID())
        }
    }
    func testLockStopsRemainingImportWrites() async throws { try await exercise("lock") }
    func testCancellationStopsRemainingImportWrites() async throws { try await exercise("cancel") }
    func testCloseStopsRemainingImportWrites() async throws { try await exercise("close") }
    func testIdleExpiryStopsRemainingImportWrites() async throws { try await exercise("idle") }
    func testLifetimeExpiryStopsRemainingImportWrites() async throws { try await exercise("lifetime") }
    func testOperationDeadlineDoesNotNeedAHostTimer() async throws { try await exercise("deadline") }
    func testLockDuringStartReceiptPreventsFirstInsert() async throws { try await exercise("lock", phase: .started) }
    func testLockStopsRemainingClientIDBatchWrites() async throws { try await exercise("lock", batch: true) }
}
