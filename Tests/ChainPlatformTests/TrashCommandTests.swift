import XCTest
@testable import ChainCLI
@testable import ChainCore

final class TrashCommandTests: XCTestCase {
    private func run(_ values: [String], _ access: AccessController) throws -> Data {
        var args = Arguments(values: values)
        return try TrashCommand(&args).execute(access)
    }
    func testTargetedRecoveryIsNotBlockedByAnUnrelatedMalformedTombstone() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .secureNote, fields: ["value": "synthetic-never-print"])
        let other = try SecretItem(label: "Synthetic malformed", category: .secureNote, fields: ["value": "synthetic-other"])
        try access.create(item, caller: .human); try access.create(other, caller: .human)
        let deleted = try access.moveToTrash(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        _ = try access.moveToTrash(other.summary.id, expectedRevision: RecordRevision.token(other.summary), caller: .human)
        var broken = try store.read(other.summary.id); broken.metadata = [:]; try store.update(broken)
        XCTAssertThrowsError(try run(["list"], access))
        let listed = try Codec.decode([ItemSummary].self, run(["list", "--summaries"], access))
        XCTAssertEqual(listed.count, 2)
        let id = item.summary.id.uuidString
        for args in [["inspect", id], ["inspect", id, "--expected-revision", deleted.revision], ["restore", id, "--yes"]] {
            let output = try run(args, access)
            XCTAssertFalse(String(decoding: output, as: UTF8.self).contains("synthetic-never-print"))
        }
        XCTAssertEqual(try store.read(item.summary.id).fields, item.fields)
        let current = try store.read(item.summary.id)
        let again = try access.moveToTrash(item.summary.id, expectedRevision: RecordRevision.token(current.summary), caller: .human)
        XCTAssertThrowsError(try run(["purge", id, "--yes", "--expected-revision", deleted.revision], access)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        _ = try run(["purge", id, "--yes", "--expected-revision", again.revision], access)
        XCTAssertThrowsError(try store.read(item.summary.id))
        XCTAssertNoThrow(try store.read(other.summary.id))
    }
    func testTrashInputIsValidatedBeforeAuthentication() {
        let id = UUID().uuidString
        for values in [["inspect", "bad"], ["inspect", FolderCatalog.recordID.uuidString],
                       ["inspect", id, "--expected-revision", "bad"], ["restore", id], ["purge", id],
                       ["list", "--summaries", "--reveal"], ["inspect", id, "--yes"]] {
            var args = Arguments(values: values)
            XCTAssertThrowsError(try TrashCommand(&args))
        }
    }
}
