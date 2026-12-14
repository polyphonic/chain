import XCTest
@testable import ChainCLI
@testable import ChainCore

final class ConsoleTests: XCTestCase {
    func testShowRevisionWorksForCurrentAndLegacyFieldEdits() throws {
        for legacy in [false, true] {
            var item = try SecretItem(label: "Synthetic", category: .password,
                                      fields: ["username": "owner", "password": "synthetic-private"])
            if legacy { item.summary.revision = nil }
            let store = MemoryStore(), controller = AccessController(store: store, audit: MemoryAudit())
            try store.insert(item)
            let receipt = try controller.inspectRecord(item.summary.id, caller: .human)
            let review = try ItemReview(receipt)
            let output = try Codec.encode(review)
            XCTAssertFalse(String(decoding: output, as: UTF8.self).contains("synthetic-private"))
            let token = try XCTUnwrap(Codec.decode(JSONValue.self, output).object?["revision"]?.string)
            XCTAssertEqual(token.hasPrefix("legacy-"), legacy)
            let console = Console(interactive: true, columns: 80, color: false)
            XCTAssertTrue(console.inspection(receipt).contains(token))
            let show = try RustCLI.plan(["show", review.id.uuidString], console: console)
            XCTAssertEqual(show.shortcut, "record inspect")
            let plan = try RustCLI.plan(["secret", "update", review.id.uuidString, "--field", "password",
                                         "--stdin", "--expected-revision", token], console: console)
            XCTAssertEqual(plan.kind, "command")
            _ = try controller.update(review.id, fields: ["password": "synthetic-new"],
                                      expectedRevision: token, caller: .human)
            XCTAssertThrowsError(try controller.update(review.id, fields: ["username": "stale"],
                                                       expectedRevision: token, caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .conflict)
            }
            XCTAssertEqual(try store.read(review.id).fields, ["username": "owner", "password": "synthetic-new"])
        }
    }

    func testMetadataKeepsValuesAndTerminalControlsOffScreen() throws {
        var item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
        item.summary.label = "Title\u{1b}]52;c;text\u{7}\n\u{202e}Mixed"
        item.tags = ["test\u{9}\u{9}tag"]
        for width in [40, 100] {
            let console = Console(interactive: true, columns: width, color: false)
            let inspection = console.inspection(RecordReceipt(item))
            XCTAssertTrue(inspection.contains("Fields") && inspection.contains("value\n"))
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

    func testNextStepsKeepTheExplicitVaultAndOnlyUseIDs() throws {
        let vault = try VaultDescriptor(name: "Synthetic")
        let other = try VaultDescriptor(id: VaultDefaults.defaultID, name: "Example")
        let console = Console(interactive: true, columns: 80, color: false, selectedVault: vault.id)
        let catalog = console.vaults([vault, other])
        XCTAssertTrue(catalog.contains("Example (default)"))
        XCTAssertFalse(catalog.contains("Synthetic (default)"))
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
        for (text, route) in [
            (console.items([item.summary]), "item inspect"),
            (console.inspection(RecordReceipt(item)), "item get"),
        ] {
            let hint = try XCTUnwrap(text.components(separatedBy: "\n\n").last)
            XCTAssertTrue(hint.split(separator: "\n").allSatisfy { $0.count <= 80 })
            let command = hint.split(separator: "\n").dropFirst().joined(separator: " ")
            var args = command.split(separator: " ").filter { $0 != "\\" }.map(String.init)
            XCTAssertEqual(args.prefix(3), ["chain", "--vault", vault.id.uuidString])
            XCTAssertTrue(args.contains(item.summary.id.uuidString))
            XCTAssertFalse(command.contains("Synthetic") || command.contains("synthetic-private"))
            if route == "item get" {
                args[try XCTUnwrap(args.firstIndex(of: "FIELD"))] = "value"
            }
            let plan = try RustCLI.plan(Array(args.dropFirst()), console: console)
            XCTAssertEqual(plan.shortcut, route)
        }
    }
}
