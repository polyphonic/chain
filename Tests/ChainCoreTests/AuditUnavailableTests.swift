import XCTest
@testable import ChainCore

/// An audit store that never opened means the requested operation never started.
final class AuditUnavailableTests: XCTestCase {
    func testAnUnopenedAuditReportsNothingCommitted() throws {
        for problem in [MachineError(AuditUnavailable()), MachineError(AuditUnavailable(), mayHaveCommitted: true)] {
            XCTAssertEqual(problem.code, "auditFailure")
            XCTAssertFalse(problem.mayHaveCommitted)
        }
        XCTAssertTrue(MachineError(ChainError.auditFailure).mayHaveCommitted, "a failure after opening stays uncertain")
    }
}
