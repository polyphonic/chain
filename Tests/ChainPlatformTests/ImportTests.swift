import XCTest
@testable import ChainCore
@testable import ChainApple
@testable import ChainCLI

final class ImportTests: XCTestCase {
    let header = "Title,URL,Username,Password,Notes,OTPAuth\r\n"
    func testFilePreviewBindsContentsTitleAndStorageWithoutReturningBytes() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent(".env.production")
        let bytes = Data("TOKEN=synthetic-a\r\n".utf8)
        try bytes.write(to: file)
        let owner = OwnerFiles(), store = MemoryStore()
        let access = AccessController(store: store, audit: MemoryAudit())
        var params: [String: JSONValue] = ["format": .string("attachment-local"), "path": .string(file.path),
                                           "label": .string("Synthetic configuration")]
        XCTAssertThrowsError(try owner.perform("file.preview", params, access))
        params["format"] = .string("attachment")
        let preview = try owner.perform("file.preview", params, access)
        let plan = try XCTUnwrap(preview.object?["plan"]?.object)
        XCTAssertEqual(Set(plan.keys), ["label", "bytes", "storagePolicy"])
        XCTAssertEqual(plan["storagePolicy"], .string("iCloud"))
        XCTAssertEqual(plan["label"], params["label"])
        XCTAssertEqual(plan["bytes"], try .encoded(bytes.count))
        params["receipt"] = try XCTUnwrap(preview.object?["receipt"])
        for (key, value) in [("format", "attachment-local"), ("label", "Another title")] {
            var changed = params
            changed[key] = .string(value)
            XCTAssertThrowsError(try owner.perform("file.apply", changed, access))
        }
        try Data("TOKEN=synthetic-b\r\n".utf8).write(to: file)
        XCTAssertThrowsError(try owner.perform("file.apply", params, access))
        XCTAssertTrue(try store.summaries().isEmpty)
        try bytes.write(to: file)
        _ = try owner.perform("file.apply", params, access)
        let item = try XCTUnwrap(store.summaries().first)
        XCTAssertEqual(try store.read(item.id).storagePolicy, .iCloud)
        XCTAssertEqual(try AttachmentExport.read(item.id, field: "attachment", access: access),
                       try CredentialAttachment(name: ".env.production", data: bytes))
        XCTAssertThrowsError(try owner.perform("file.apply", params, access))
        XCTAssertEqual(try store.summaries().count, 1)
    }

    func testOwnerFileReviewBindsCSVAndArchiveToReviewedContents() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let csv = dir.appendingPathComponent("synthetic.csv")
        func write(_ secret: String) throws {
            try Data((header + "Synthetic,https://example.test,synthetic,\(secret),,\r\n").utf8).write(to: csv)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: csv.path)
        }
        let owner = OwnerFiles(), store = MemoryStore()
        let access = AccessController(store: store, audit: MemoryAudit(), recovery: AppleRecoveryEngine())
        var params: [String: JSONValue] = ["format": .string("apple-csv"), "path": .string(csv.path)]
        try write("synthetic-original")
        let preview = try owner.perform("file.preview", params, access)
        params["receipt"] = try XCTUnwrap(preview.object?["receipt"])
        try write("synthetic-replacement")
        XCTAssertThrowsError(try owner.perform("file.apply", params, access))
        XCTAssertTrue(try store.summaries().isEmpty)
        try write("synthetic-original")
        _ = try owner.perform("file.apply", params, access)
        let item = try XCTUnwrap(store.summaries().first)
        XCTAssertEqual(try store.read(item.id).fields["password"], "synthetic-original")

        let archive = dir.appendingPathComponent("synthetic.aea")
        var restore: [String: JSONValue] = ["path": .string(archive.path), "password": .string("synthetic-archive-password")]
        XCTAssertEqual(try owner.perform("file.backup", restore, access).object?["verified"], .bool(true))
        XCTAssertThrowsError(try owner.perform("file.backup", restore, access))
        restore["format"] = .string("chain-archive")
        let other = MemoryStore()
        let destination = AccessController(store: other, audit: MemoryAudit(), recovery: AppleRecoveryEngine())
        let plan = try owner.perform("file.preview", restore, destination)
        restore["receipt"] = try XCTUnwrap(plan.object?["receipt"])
        XCTAssertThrowsError(try OwnerFiles().perform("file.apply", restore, destination))
        XCTAssertTrue(try other.summaries().isEmpty)
        _ = try owner.perform("file.apply", restore, destination)
        XCTAssertEqual(try other.read(item.id).fields["password"], "synthetic-original")
    }
    func testImportFileMustBePrivateRegularAndNotSymlinked() throws {
        let fm = FileManager.default, dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: dir) }
        let path = dir.appendingPathComponent("synthetic.csv"), link = dir.appendingPathComponent("link.csv")
        try Data(header.utf8).write(to: path)
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path.path)
        XCTAssertThrowsError(try ChainCLI.privateInputFile(path, limit: 1024))
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        XCTAssertEqual(try ChainCLI.privateInputFile(path, limit: 1024), Data(header.utf8))
        try fm.createSymbolicLink(at: link, withDestinationURL: path)
        XCTAssertThrowsError(try ChainCLI.privateInputFile(link, limit: 1024))
    }
}
