import XCTest
import Foundation
@testable import ChainCore

/// Golden MCP sessions: exact response bytes as the stdio transport writes them.
/// Tool calls run against an empty synthetic store, so outcomes are deterministic.
final class MCPParityTests: XCTestCase {
    func testSwiftAndRustMCPCoreMatchGoldenSessions() throws {
        let fixtures = RecordParityTests.fixtures
        let input = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtures.appendingPathComponent("mcp.input.json"))) as! [String: Any]
        var outputs: [[String]] = []
        for session in input["sessions"] as! [[String]] {
            let server = try MCPServer(access: AccessController(store: MemoryStore(), audit: MemoryAudit()), agent: "synthetic-agent", uptime: { 0 })
            outputs.append(try session.map { frame in
                guard let response = server.handle(Data(frame.utf8)) else { return "silent" }
                return String(decoding: try JSONSerialization.data(withJSONObject: response, options: [.sortedKeys]), as: UTF8.self)
            })
        }
        let url = fixtures.appendingPathComponent("mcp.expected.json")
        if ProcessInfo.processInfo.environment["CHAIN_REGENERATE_PARITY"] == "1" {
            XCTFail("The golden was recorded from the retired Swift engine and is frozen; edit it deliberately, with review.")
            return
        }
        let golden = (try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any])["responses"] as! [[String]]
        XCTAssertEqual(outputs.count, golden.count)
        for (index, (actual, expected)) in zip(outputs, golden).enumerated() {
            for (frame, (a, e)) in zip(actual, expected).enumerated() where a != e {
                XCTFail("session \(index) frame \(frame): \(a) != \(e)")
            }
        }
    }
}
