import XCTest
import Foundation
@testable import ChainCLI
import ChainCore

final class FunctionalWorkflowTests: XCTestCase {
    func testAttachmentReadRequiresExplicitDisclosureWithoutAnExportPath() throws {
        let id = UUID().uuidString
        let read = ["--vault", UUID().uuidString, "attachment", "read", id, "--field", "document"]
        let importFile = ["attachment", "import", "/unused/synthetic", "--label"]
        for args in [read, read + ["--reveal", "--output", "/unused/synthetic"], importFile + [""], importFile + ["Synthetic", "--local-only"]] {
            let plan = try RustCLI.plan(args, console: .current)
            XCTAssertThrowsError(try plan.require(at: "command"))
        }
        for args in [read + ["--reveal"], importFile + ["Synthetic"]] {
            let plan = try RustCLI.plan(args, console: .current)
            XCTAssertNoThrow(try plan.require(at: "command"))
        }
    }

    func testAttachmentExportPreservesBinaryBytesAndNeverReplacesExistingFiles() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let data = Data([0, 255, 13, 10, 128, 1])
        let attachment = try CredentialAttachment(name: "synthetic résumé.bin", data: data)
        let record = try SecretItem(label: "Synthetic", category: .secureNote,
                                    fields: ["value": "synthetic-note", "document": attachment.value()], fieldTypes: ["document": .attachment])
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        try access.create(record, caller: .human)
        XCTAssertEqual(try AttachmentExport.read(record.summary.id, field: "document", access: access), attachment)
        XCTAssertThrowsError(try AttachmentExport.read(record.summary.id, field: "value", access: access))
        let destination = directory.appendingPathComponent("export résumé.bin")
        try AttachmentExport.save(record.summary.id, field: "document", to: destination, access: access)
        XCTAssertEqual(try Data(contentsOf: destination), data)
        let permissions = try FileManager.default.attributesOfItem(atPath: destination.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(permissions?.intValue, 0o600)
        XCTAssertThrowsError(try AttachmentExport.save(record.summary.id, field: "document", to: destination, access: access)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertEqual(try Data(contentsOf: destination), data)
        let link = directory.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: destination)
        XCTAssertThrowsError(try AttachmentExport.save(record.summary.id, field: "document", to: link, access: access))
        XCTAssertThrowsError(try AttachmentExport.save(record.summary.id, field: "value", to: directory.appendingPathComponent("wrong"), access: access))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("wrong").path))
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: directory.path).contains { $0.hasPrefix(".chain-attachment-") })
        XCTAssertEqual(try access.editableRecord(record.summary.id, caller: .human).fields, record.fields)
    }

    func testEmptyAndMaximumSizeAttachmentsExportExactly() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        for count in [0, CredentialAttachment.maximumBytes] {
            let data = Data(repeating: 255, count: count), url = directory.appendingPathComponent(String(count))
            try AttachmentExport.write(CredentialAttachment(name: "synthetic", data: data), to: url)
            XCTAssertEqual(try Data(contentsOf: url), data)
        }
    }


}
