import XCTest
@testable import ChainCore

final class AuditCancellationTests: XCTestCase {
    private final class ScanningAudit: AuditSink {
        var rows: [AuditEvent] = (0..<100).map { _ in
            AuditEvent(id: UUID(), time: Date(), actor: "agent:other", operation: .read,
                       itemID: nil, outcome: .succeeded, requestID: UUID())
        }
        var visited = 0
        var cancelled = false
        var cancelAt: Int? = 3
        var onCancel: (() -> Void)?
        func append(_ event: AuditEvent) throws { rows.append(event) }
        func events() throws -> [AuditEvent] { rows }
        func forEachEvent(_ visit: (AuditEvent) throws -> Void) throws {
            for row in rows {
                visited += 1
                if visited == cancelAt { cancelled = true; onCancel?() }
                try visit(row)
            }
        }
    }
    func testMCPCancellationStopsAuditScanEvenForAnotherActorsRows() throws {
        let audit = ScanningAudit()
        let server = try MCPServer(access: AccessController(store: MemoryStore(), audit: audit), agent: "synthetic")
        _ = server.handle(Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic","version":"1"}}}"#.utf8))
        _ = server.handle(Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8))
        let response = try XCTUnwrap(server.handle(Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"chain_audit","arguments":{}}}"#.utf8), checkpoint: {
            if audit.cancelled { throw ChainError.cancelled }
        }))
        XCTAssertEqual(audit.visited, 3)
        let result = try XCTUnwrap(response["result"] as? [String: Any])
        XCTAssertEqual(result["isError"] as? Bool, true)
        XCTAssertEqual((result["content"] as? [[String: String]])?.first?["text"], "cancelled")
        XCTAssertEqual(audit.rows.suffix(2).map(\.outcome), [.started, .failed])
    }
    func testOwnerOperationInvalidationStopsScanBeforeFilteredRowsAccumulate() throws {
        let audit = ScanningAudit(), gate = OwnerOperationGate(timeout: 60)
        audit.onCancel = { gate.invalidate() }
        let access = AccessController(store: MemoryStore(), audit: audit)
        XCTAssertThrowsError(try access.withOperationCheckpoint({ try gate.check() }) {
            try access.events(caller: .human, query: AuditQuery(outcome: .denied))
        }) { XCTAssertEqual($0 as? ChainError, .authenticationRequired) }
        XCTAssertEqual(audit.visited, 3)
        XCTAssertEqual(audit.rows.suffix(2).map(\.outcome), [.started, .failed])
    }
    func testUncancelledAuditQueryPreservesActorFilteringAndBoundedTail() throws {
        let audit = ScanningAudit(); audit.cancelAt = nil
        let expected = Array(audit.rows.suffix(5))
        let access = AccessController(store: MemoryStore(), audit: audit)
        let rows = try access.events(caller: .agent("other"), query: AuditQuery(outcome: .succeeded, limit: 5))
        XCTAssertEqual(rows, expected)
        XCTAssertEqual(audit.visited, 101)
        XCTAssertTrue(try access.events(caller: .agent("synthetic"), query: AuditQuery(outcome: .succeeded)).isEmpty)
    }
}
