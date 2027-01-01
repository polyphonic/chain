import XCTest
import Darwin
@testable import ChainCore
@testable import ChainApple
@testable import ChainCLI

final class RecoveryTests: XCTestCase {
    func testEncryptedRestorePreflightsCapacityAndConflictsAndResumesAfterCancellation() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("synthetic.aea")
        let password = UUID().uuidString
        let records = try ["First", "Second"].map {
            try SecretItem(label: $0, category: .login, fields: ["password": UUID().uuidString])
        }
        let bundle = try RecoveryBundle(items: records)
        try RecoveryArchive.encrypt(Codec.encode(bundle), to: file, password: password)
        let original = try Data(contentsOf: file)
        final class CancelAfterFirstWrite: AuditSink {
            let audit = MemoryAudit()
            let cancellation = Progress(totalUnitCount: 2)
            func append(_ event: AuditEvent) throws {
                try audit.append(event)
                if event.operation == .create && event.outcome == .succeeded { cancellation.cancel() }
            }
            func events() throws -> [AuditEvent] { try audit.events() }
        }
        let store = MemoryStore(), audit = CancelAfterFirstWrite()
        let access = AccessController(store: store, audit: audit, recovery: AppleRecoveryEngine())
        func restore(apply: Bool) throws -> RestorePlan {
            try access.restoreArchive(from: file, password: password, apply: apply, caller: .human)
        }

        // One slot left for a two-record archive: even the first insert must wait.
        for _ in 0..<9_999 {
            try store.insert(SecretItem(label: "Synthetic", category: .login, fields: ["password": "fixture"]))
        }
        for apply in [false, true] {
            XCTAssertThrowsError(try restore(apply: apply)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertEqual(try store.summaries().count, 9_999)
        }
        for row in try store.summaries() { try store.delete(row.id) }
        var conflict = records[1]
        conflict.fields["password"] = "synthetic-change"
        try store.insert(conflict)
        XCTAssertEqual(try restore(apply: false).conflicts, [conflict.summary.id])
        XCTAssertThrowsError(try restore(apply: true)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try store.summaries().map(\.id), [conflict.summary.id])
        XCTAssertTrue(try Codec.encode(store.read(conflict.summary.id)) == Codec.encode(conflict))
        try store.delete(conflict.summary.id)

        XCTAssertFalse(audit.cancellation.isCancelled)
        XCTAssertThrowsError(try access.withOperationCheckpoint({ [cancellation = audit.cancellation] in
            if cancellation.isCancelled { throw ChainError.cancelled }
        }) { try restore(apply: true) }) { error in
            let receipt = MachineError(error)
            XCTAssertEqual(receipt.code, "cancelled")
            XCTAssertTrue(receipt.mayHaveCommitted)
            XCTAssertEqual(receipt.restoreProgress?.attempts.first?.id, bundle.items[0].summary.id)
        }
        let retry = try restore(apply: false)
        XCTAssertEqual(retry.unchanged, [bundle.items[0].summary.id])
        XCTAssertEqual(retry.insert, [bundle.items[1].summary.id])
        XCTAssertEqual(try restore(apply: true).insert, retry.insert)
        XCTAssertEqual(try restore(apply: false).unchanged.count, 2)
        for item in records {
            XCTAssertTrue(try Codec.encode(store.read(item.summary.id)) == Codec.encode(item))
        }
        XCTAssertTrue(try store.grants().isEmpty)
        XCTAssertTrue(try Data(contentsOf: file) == original)
    }

    func testKeychainFileAndKeyImportsCheckSizeBeforeSaving() throws {
        let dir = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        for size in [8192, 8193, 16384, 16385, 1_048_576] {
            let source = dir.appending(path: "fixture.gpg")
            let data = Data([0xc5, 6, 4, 0, 0, 0, 0, 1]) + Data(count: size - 8)
            try PrivateFileExport.write(data, to: source)
            for key in [false, true] {
                if size > 16384 {
                    XCTAssertThrowsError(try RegularInputFile.keychainAttachment(source, privateOnly: key)) { error in
                        XCTAssertTrue(error is RegularInputFile.AttachmentTooLarge)
                        let text = String(decoding: RustCLI.errorLine(error) ?? Data(), as: UTF8.self)
                        XCTAssertTrue(text.contains("16 KiB") && text.contains("16 MiB"))
                        XCTAssertFalse(text.contains(source.path))
                    }
                    continue
                }
                let bytes = try RegularInputFile.keychainAttachment(source, privateOnly: key)
                let label = "\(size)-\(key)"
                let record = try key ? DeveloperKey.backup(label: label, source: source, data: bytes)
                    : OwnerFiles.fileRecord(source, data: bytes, label: label)
                let id = try access.createRecord(record, caller: .human).item.id
                let output = dir.appending(path: label)
                try AttachmentExport.save(id, field: "attachment", to: output, access: access)
                XCTAssertEqual(try Data(contentsOf: output), data)
            }
            XCTAssertEqual(try Data(contentsOf: source), data)
            try FileManager.default.removeItem(at: source)
        }
    }

    func testAuthenticatedContainerLengthRejectsTrailingDataWithoutChangingInput() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let password = "synthetic-archive-length-password"
        for (index, bytes) in [Data(), Data("synthetic-only".utf8), Data(repeating: 0x35, count: 1_048_577)].enumerated() {
            let file = dir.appendingPathComponent("synthetic-\(index).aea")
            try RecoveryArchive.encrypt(bytes, to: file, password: password)
            let encrypted = try Data(contentsOf: file)
            XCTAssertEqual(try RecoveryArchive.decrypt(file, password: password), bytes)
            for suffix in [Data([0]), Data("synthetic-trailing-data".utf8), encrypted] {
                let appended = encrypted + suffix
                try appended.write(to: file)
                XCTAssertThrowsError(try RecoveryArchive.decrypt(file, password: password)) {
                    XCTAssertEqual($0 as? ChainError, .invalidInput)
                }
                XCTAssertEqual(try Data(contentsOf: file), appended)
            }
        }
    }
    func testEncryptedUnsupportedBackupFieldsFailBeforeAnyRestoreWrite() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let item = try SecretItem(label: "Synthetic", category: .login, fields: ["password": "synthetic"])
        let bundle = try RecoveryBundle(items: [item])
        for level in 0..<3 {
            var root = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(bundle)) as? [String: Any])
            if level == 0 { root["grants"] = ["synthetic-unsupported"] }
            else {
                var record = try XCTUnwrap((root["items"] as? [[String: Any]])?.first)
                if level == 1 { record["passwordHistory"] = ["synthetic-unsupported"] }
                else {
                    var summary = try XCTUnwrap(record["summary"] as? [String: Any])
                    summary["deletedAt"] = "2026-01-01T00:00:00Z"; record["summary"] = summary
                }
                root["items"] = [record]
            }
            let file = dir.appendingPathComponent("synthetic-\(level).aea")
            try RecoveryArchive.encrypt(JSONSerialization.data(withJSONObject: root), to: file, password: "synthetic-backup-password")
            let original = try Data(contentsOf: file), store = MemoryStore(), audit = MemoryAudit()
            let access = AccessController(store: store, audit: audit, recovery: AppleRecoveryEngine())
            for apply in [false, true] {
                XCTAssertThrowsError(try access.restoreArchive(from: file, password: "synthetic-backup-password", apply: apply, caller: .human)) {
                    XCTAssertEqual($0 as? ChainError, .invalidInput)
                }
            }
            XCTAssertTrue(try store.summaries().isEmpty); XCTAssertTrue(try store.grants().isEmpty)
            XCTAssertFalse(try audit.events().contains { $0.operation == .create })
            XCTAssertEqual(try Data(contentsOf: file), original)
        }
    }
    func testWalletEncryptedArchivePreservesAllMaterialByteExactly() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".aea")
        defer { try? FileManager.default.removeItem(at: file) }
        let fields = ["recoveryPhrase": " synthetic  phrase\nwith exact spacing ",
                      "mnemonicPassphrase": " e\u{301} synthetic ", "privateKey": "synthetic opaque key\n",
                      "keyFormat": "opaque", "network": "Ethereum / Solana", "address": "synthetic-public-address",
                      "ens": "synthetic.eth", "sns": "synthetic.sol", "notes": "Storage only"]
        let source = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let id = try source.createRecord(CredentialRecord(label: "Synthetic wallet", category: .walletRecovery, fields: fields), caller: .human).item.id
        let original = try Codec.encode(source.recoveryBundle(caller: .human))
        try RecoveryArchive.encrypt(original, to: file, password: "synthetic-backup-password")
        let encrypted = try Data(contentsOf: file)
        for key in WalletCredential.protectedFields { XCTAssertNil(encrypted.range(of: Data(fields[key]!.utf8))) }
        let restored = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let decoded = try RecoveryArchive.decrypt(file, password: "synthetic-backup-password")
        XCTAssertEqual(decoded, original)
        _ = try restored.restore(Codec.decode(RecoveryBundle.self, decoded), caller: .human)
        let actual = try restored.record(id, caller: .human).item
        for (key, value) in fields { XCTAssertEqual(Array(actual.fields[key]!.utf8), Array(value.utf8)) }
    }
    func testNonregularAndUnsafeInputsAreRejectedBeforeReading() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let fifo = dir.appendingPathComponent("fifo"), regular = dir.appendingPathComponent("regular")
        XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
        try Data("synthetic".utf8).write(to: regular)
        XCTAssertEqual(chmod(regular.path, 0o600), 0)
        XCTAssertEqual(try ChainCLI.privateInputFile(regular, limit: 9), Data("synthetic".utf8))
        let symlink = dir.appendingPathComponent("symlink"), hardlink = dir.appendingPathComponent("hardlink")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: regular)
        for path in [fifo, dir, symlink, URL(fileURLWithPath: "/dev/null")] {
            let start = ContinuousClock.now
            XCTAssertThrowsError(try ChainCLI.privateInputFile(path, limit: 100))
            XCTAssertThrowsError(try RecoveryArchive.decrypt(path, password: "synthetic-recovery-password"))
            XCTAssertLessThan(ContinuousClock.now - start, .seconds(1))
        }
        XCTAssertThrowsError(try ChainCLI.privateInputFile(regular, limit: 8))
        XCTAssertEqual(chmod(regular.path, 0o644), 0)
        XCTAssertThrowsError(try ChainCLI.privateInputFile(regular, limit: 100))
        XCTAssertEqual(chmod(regular.path, 0o600), 0)
        try FileManager.default.linkItem(at: regular, to: hardlink)
        XCTAssertThrowsError(try ChainCLI.privateInputFile(regular, limit: 100))
        XCTAssertThrowsError(try RecoveryArchive.decrypt(hardlink, password: "synthetic-recovery-password"))
    }
    func testChangedOrTruncatedFileIsNotReturnedAsStableInput() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("synthetic".utf8).write(to: file)
        XCTAssertThrowsError(try RegularInputFile.withDescriptor(file, limit: 100) { _ in
            let writer = try FileHandle(forWritingTo: file)
            defer { try? writer.close() }
            try writer.truncate(atOffset: 2)
        }) { XCTAssertEqual($0 as? ChainError, .conflict) }
    }
    func testUnixSocketCannotBeUsedAsFileInput() throws {
        let path = "/tmp/chain-input-" + UUID().uuidString
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd); unlink(path) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        path.withCString { source in
            withUnsafeMutableBytes(of: &address.sun_path) { dest in
                dest.copyBytes(from: UnsafeRawBufferPointer(start: source, count: path.utf8.count + 1))
            }
        }
        let result = withUnsafePointer(to: &address) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        XCTAssertEqual(result, 0)
        let url = URL(fileURLWithPath: path)
        XCTAssertThrowsError(try ChainCLI.privateInputFile(url, limit: 100))
        XCTAssertThrowsError(try RecoveryArchive.decrypt(url, password: "synthetic-recovery-password"))
    }
    func testAppleEncryptedArchiveRoundTripWrongPasswordAndCorruption() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("backup.aea"), password = "synthetic-recovery-only"
        let bytes = Data("synthetic-secret-e\u{301}".utf8)
        try RecoveryArchive.encrypt(bytes, to: file, password: password)
        XCTAssertEqual(try RecoveryArchive.decrypt(file, password: password), bytes)
        let encrypted = try Data(contentsOf: file)
        XCTAssertNil(encrypted.range(of: bytes))
        XCTAssertThrowsError(try RecoveryArchive.encrypt(bytes, to: file, password: password))
        XCTAssertEqual(try Data(contentsOf: file), encrypted)
        XCTAssertThrowsError(try RecoveryArchive.decrypt(file, password: "synthetic-wrong-recovery"))
        var corrupted = encrypted; corrupted[corrupted.count - 1] ^= 1
        try corrupted.write(to: file)
        XCTAssertThrowsError(try RecoveryArchive.decrypt(file, password: password))
        try encrypted.prefix(encrypted.count / 2).write(to: file)
        XCTAssertThrowsError(try RecoveryArchive.decrypt(file, password: password))
    }

}
