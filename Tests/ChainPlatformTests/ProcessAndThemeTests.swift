import XCTest
@testable import ChainCLI

final class ProcessAndThemeTests: XCTestCase {
    func testQuietDependencyHasBoundedLifetimeAndSanitizedFailure() throws {
        let runner = ToolRunner(executable: URL(fileURLWithPath: "/bin/sleep"), prefix: [])
        let start = ContinuousClock.now
        XCTAssertThrowsError(try runner.quiet(["10"], directory: nil, timeout: 0.05))
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(3))
        XCTAssertNoThrow(try runner.quiet(["0"], directory: nil, timeout: 2))
        XCTAssertThrowsError(try runner.quiet(["0"], directory: nil, timeout: -.infinity))
    }
}
