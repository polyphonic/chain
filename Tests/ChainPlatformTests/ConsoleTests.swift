import XCTest
@testable import ChainCLI
@testable import ChainCore

final class ConsoleTests: XCTestCase {
    func testMetadataKeepsValuesAndTerminalControlsOffScreen() throws {
        var item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
        item.summary.label = "Title\u{1b}]52;c;text\u{7}\n\u{202e}Mixed"
        item.tags = ["test\u{9}\u{9}tag"]
        for width in [40, 100] {
            let console = Console(interactive: true, columns: width, color: false)
            let inspection = console.inspection(RecordReceipt(item))
            XCTAssertTrue(inspection.contains("value"))
            for text in [inspection, console.items([item.summary])] {
                XCTAssertTrue(text.contains(item.summary.id.uuidString))
                XCTAssertFalse(text.contains("synthetic-private"))
                XCTAssertFalse(text.contains("\n�Mixed"))
                XCTAssertNil(text.replacingOccurrences(of: "\n", with: "").rangeOfCharacter(from: .controlCharacters))
            }
        }
    }

    func testGrantReviewShowsSharedScopeApprovalAndLifetime() throws {
        let item = UUID()
        let grant = try Grant(agent: nil, audience: .anyAgent, lifetime: .untilRevoked, approval: .onUse,
                              itemIDs: [item], fields: ["value"], expiresAt: nil)
        let text = Console(interactive: true, columns: 80, color: false).grants([grant])
        for marker in ["All agents", grant.id.uuidString, item.uuidString, "value", "Each read", "Until revoked"] {
            XCTAssertTrue(text.contains(marker))
        }
    }
}
