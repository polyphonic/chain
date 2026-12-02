import XCTest
@testable import ChainCLI
@testable import ChainCore

final class FolderCommandTests: XCTestCase {
    private func run(_ args: [String], _ access: AccessController) throws -> Data {
        var arguments = Arguments(values: args)
        return try FolderCommand(&arguments).execute(access)
    }
    func testFolderCLICommandsPreserveRecordsAndOnlyReturnMetadata() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-never-print"])
        try access.create(item, caller: .human)
        let created = try Codec.decode(FolderSnapshot.self, run(["create", "--name", "Personal"], access))
        let folder = try XCTUnwrap(created.folders.first), revision = try XCTUnwrap(created.revision)
        XCTAssertThrowsError(try run(["create", "--name", "personal"], access))
        var projectArguments = Arguments(values: ["assign", item.summary.id.uuidString, "--project", folder.id.uuidString,
                                                 "--expected-revision", try RecordRevision.token(item.summary)])
        let assigned = try FolderCommand(&projectArguments, assignmentFlag: "--project").execute(access)
        XCTAssertEqual(try store.read(item.summary.id).metadata[FolderCatalog.itemMetadataKey]?.string, folder.id.uuidString.lowercased())
        XCTAssertFalse(String(decoding: assigned, as: UTF8.self).contains("synthetic-never-print"))
        let renamed = try Codec.decode(FolderSnapshot.self, run(["rename", folder.id.uuidString, "--name", "Work", "--expected-revision", revision], access))
        XCTAssertEqual(renamed.folders.first?.name, "Work")
        XCTAssertThrowsError(try run(["delete", folder.id.uuidString, "--expected-revision", revision, "--yes"], access))
        _ = try run(["delete", folder.id.uuidString, "--expected-revision", XCTUnwrap(renamed.revision), "--yes"], access)
        XCTAssertTrue(try access.folders(caller: .human).folders.isEmpty)
        XCTAssertEqual(try store.read(item.summary.id).fields["value"], "synthetic-never-print")
        let updated = try store.read(item.summary.id)
        _ = try run(["assign", item.summary.id.uuidString, "--clear", "--expected-revision", RecordRevision.token(updated.summary)], access)
        XCTAssertNil(try store.read(item.summary.id).metadata[FolderCatalog.itemMetadataKey])
        XCTAssertEqual(try store.read(item.summary.id).fields, item.fields)
    }
    func testInvalidFolderInputIsRejectedBeforeAnyStorageOrAuthentication() {
        let id = UUID().uuidString
        for values in [["create", "--name", ""], ["create", "--name", "bad\nname"],
                       ["rename", id, "--name", "Valid", "--expected-revision", "invalid"],
                       ["delete", id, "--expected-revision", id],
                       ["assign", id, "--clear", "--folder", id, "--expected-revision", id],
                       ["assign", FolderCatalog.recordID.uuidString, "--clear", "--expected-revision", id],
                       ["list", "--unexpected"]] {
            var args = Arguments(values: values)
            XCTAssertThrowsError(try FolderCommand(&args))
        }
    }
}
