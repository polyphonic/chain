import XCTest
@testable import ChainCore
@testable import ChainCLI

final class FavoriteCommandTests: XCTestCase {
    private func run(_ args: [String], _ access: AccessController) throws -> Data {
        var arguments = Arguments(values: args)
        return try FavoriteCommand(&arguments).execute(access)
    }
    func testCommandsReturnMetadataOnlyAndPreserveRecord() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-do-not-print"])
        try store.insert(item); let id = item.summary.id.uuidString
        let initial = try Codec.decode(FavoriteReceipt.self, run(["get", id], access))
        XCTAssertFalse(initial.favorite)
        let added = try run(["add", id, "--expected-revision", initial.revision], access)
        let receipt = try Codec.decode(FavoriteReceipt.self, added)
        XCTAssertTrue(receipt.favorite)
        for output in [added, try run(["get", id], access), try run(["list"], access)] {
            XCTAssertFalse(String(decoding: output, as: UTF8.self).contains("synthetic-do-not-print"))
        }
        XCTAssertThrowsError(try run(["remove", id, "--expected-revision", initial.revision], access))
        _ = try run(["remove", id, "--expected-revision", receipt.revision], access)
        XCTAssertEqual(try run(["list"], access), Data("[]".utf8))
        XCTAssertEqual(try store.read(item.summary.id).fields, item.fields)
    }
    func testInvalidArgumentsFailBeforeAuthentication() {
        let id = UUID().uuidString
        for values in [["get", "invalid"], ["add", id], ["remove", id, "--expected-revision", "bad"],
                       ["list", "--reveal"], ["add", FolderCatalog.recordID.uuidString, "--expected-revision", id], ["delete", id]] {
            var args = Arguments(values: values)
            XCTAssertThrowsError(try FavoriteCommand(&args))
        }
    }
}
