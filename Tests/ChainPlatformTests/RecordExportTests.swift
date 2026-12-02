import XCTest
import Foundation
import Darwin
@testable import ChainCore
@testable import ChainCLI

final class RecordExportTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return url
    }
    private func command(_ file: URL) throws -> RecordExportCommand {
        var args = Arguments(values: ["--json", "--reveal", "--output", file.path])
        return try RecordExportCommand(&args)
    }
    func testPrivateExportPreservesExactRecordsLinksAndPolicyWithoutReturningValues() throws {
        let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let folder = try VaultFolder(name: "Synthetic folder")
        _ = try access.replaceFolders([folder], expectedRevision: nil, caller: .human)
        let login = try SecretItem(label: "Synthetic login", category: .password,
            fields: ["password": "synthetic-secret-e\u{301}", "username": "", "notes": "  synthetic line\r\nsecond\n"], now: Date(timeIntervalSince1970: 100),
            fieldTypes: ["notes": .password], metadata: ["chain.app": .object(["folderID": .string(folder.id.uuidString)])], storagePolicy: .localOnly)
        var otp = try TOTPCredential(uri: "otpauth://totp/Synthetic:test?secret=JBSWY3DPEHPK3PXP").item(label: "Synthetic OTP")
        otp.summary.linkedLoginID = login.summary.id
        try store.insert(login); try store.insert(otp)
        let output = dir.appendingPathComponent("synthetic export.json")
        let receipt = try command(output).execute(access)
        let snapshot = try Codec.decode(VaultSnapshot.self, Data(contentsOf: output))
        XCTAssertTrue(receipt.exported); XCTAssertEqual(receipt.records, 2)
        XCTAssertEqual(snapshot.folders, [folder])
        XCTAssertEqual(try Codec.encode(snapshot.records.first { $0.item.summary.id == login.summary.id }!.item), try Codec.encode(login))
        XCTAssertEqual(try Codec.encode(snapshot.records.first { $0.item.summary.id == otp.summary.id }!.item), try Codec.encode(otp))
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: output.path)[.posixPermissions] as? NSNumber, NSNumber(value: 0o600))
        let text = String(decoding: try Codec.encode(receipt), as: UTF8.self)
        XCTAssertFalse(text.contains("synthetic")); XCTAssertFalse(text.contains("JBSWY"))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), [output.lastPathComponent])
        let original = try Data(contentsOf: output)
        XCTAssertThrowsError(try command(output).execute(access)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try Data(contentsOf: output), original)
    }
    func testPrivateDirectoryAndExistingDestinationAreRequired() throws {
        let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let file = dir.appendingPathComponent("export.json")
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
        XCTAssertThrowsError(try command(file).execute(access)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        let target = dir.appendingPathComponent("original")
        try Data("synthetic-original".utf8).write(to: target)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
        XCTAssertThrowsError(try command(file).execute(access)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try Data(contentsOf: target), Data("synthetic-original".utf8))
        let alias = dir.appendingPathComponent("directory-alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: dir)
        XCTAssertThrowsError(try command(alias.appendingPathComponent("other.json")).execute(access))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.appendingPathComponent("other.json").path))
    }
    func testACLDirectoryIsRejectedInsteadOfAssumingModeBitsArePrivate() throws {
        let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
        let chmod = Process(); chmod.executableURL = URL(fileURLWithPath: "/bin/chmod")
        chmod.arguments = ["+a", "everyone allow read,search", dir.path]
        try chmod.run(); chmod.waitUntilExit(); XCTAssertEqual(chmod.terminationStatus, 0)
        XCTAssertThrowsError(try command(dir.appendingPathComponent("export.json")).execute(AccessController(store: MemoryStore(), audit: MemoryAudit()))) {
            XCTAssertEqual($0 as? ChainError, .invalidInput)
        }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
    }
    func testFailedFinalAuditLeavesNoExportOrStagingFile() throws {
        final class FailAudit: AuditSink {
            let base = MemoryAudit()
            var count = 0
            func append(_ event: AuditEvent) throws {
                // Snapshot completes first; then fail the enclosing export receipt.
                if event.operation == .read && event.itemID == nil && event.outcome == .succeeded {
                    count += 1; if count == 2 { throw ChainError.auditFailure }
                }
                try base.append(event)
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
        let access = AccessController(store: MemoryStore(), audit: FailAudit())
        XCTAssertThrowsError(try command(dir.appendingPathComponent("export.json")).execute(access)) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
    }
    func testInvalidArgumentsNeverReachAuthenticationOrStorage() {
        for values in [["--json", "--reveal"], ["--json", "--output", "/synthetic"],
                       ["--json", "--reveal", "--output", ""], ["--json", "--reveal", "--output", "/tmp/"],
                       ["--json", "--reveal", "--output", "/synthetic", "--stdout"]] {
            var args = Arguments(values: values); XCTAssertThrowsError(try RecordExportCommand(&args))
        }
    }

    func testMutationOrBroadenedPermissionsDuringFinalAuditNeverPublish() throws {
        final class ChangingAudit: AuditSink {
            let base = MemoryAudit(); var count = 0; var change: (() throws -> Void)?
            func append(_ event: AuditEvent) throws {
                try base.append(event)
                if event.operation == .read && event.itemID == nil && event.outcome == .succeeded {
                    count += 1; if count == 2 { try change?() }
                }
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        for permissions in [false, true] {
            let dir = try directory(); defer { try? FileManager.default.removeItem(at: dir) }
            let store = MemoryStore(), audit = ChangingAudit()
            let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-private"])
            try store.insert(item)
            audit.change = {
                if permissions { try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path) }
                else { var changed = item; changed.summary.revision = UUID(); try store.update(changed) }
            }
            XCTAssertThrowsError(try command(dir.appendingPathComponent("export.json")).execute(AccessController(store: store, audit: audit))) {
                XCTAssertEqual($0 as? ChainError, permissions ? .invalidInput : .conflict)
            }
            XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
        }
    }
}
