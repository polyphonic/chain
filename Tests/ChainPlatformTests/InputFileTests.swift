import XCTest
import Darwin
@testable import ChainApple
@testable import ChainCore
@testable import ChainCLI

final class InputFileTests: XCTestCase {
    private func addACL(_ text: String, to file: URL) throws {
        let process = Process(); process.executableURL = URL(fileURLWithPath: "/bin/chmod")
        process.arguments = ["+a", text, file.path]
        try process.run(); process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
    }
    private func fixture(_ body: (URL) throws -> Void) throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("synthetic.txt")
        try Data(repeating: 65, count: 20_000).write(to: file)
        try body(file)
    }

    func testInterruptedReadsRetryWithoutLosingOrRepeatingBytes() throws {
        try fixture { file in
            var calls = 0, descriptor: Int32 = -1
            let result = try RegularInputFile.read(file, limit: 20_000, deadline: .now + .seconds(1)) { fd, bytes, count in
                descriptor = fd; calls += 1
                if calls % 2 == 1 { errno = EINTR; return -1 }
                return Darwin.read(fd, bytes, count)
            }
            XCTAssertEqual(result, try Data(contentsOf: file))
            XCTAssertGreaterThan(calls, 5)
            XCTAssertEqual(fcntl(descriptor, F_GETFD), -1)
            XCTAssertEqual(errno, EBADF)
        }
    }

    func testEndlessInterruptionsExpireAndCloseDescriptor() throws {
        try fixture { file in
            var calls = 0, descriptor: Int32 = -1
            let start = ContinuousClock.now
            XCTAssertThrowsError(try RegularInputFile.read(file, limit: 20_000, deadline: start + .milliseconds(30)) { fd, _, _ in
                descriptor = fd; calls += 1; errno = EINTR; return -1
            }) { XCTAssertEqual($0 as? ChainError, .expired) }
            XCTAssertGreaterThan(calls, 0)
            XCTAssertLessThan(ContinuousClock.now - start, .seconds(2))
            XCTAssertEqual(fcntl(descriptor, F_GETFD), -1)
        }
    }

    func testReadCompletingAfterDeadlineDoesNotReturnBytes() throws {
        try fixture { file in
            XCTAssertThrowsError(try RegularInputFile.read(file, limit: 20_000, deadline: .now + .milliseconds(20)) { fd, bytes, count in
                let result = Darwin.read(fd, bytes, count)
                Thread.sleep(forTimeInterval: 0.05)
                return result
            }) { XCTAssertEqual($0 as? ChainError, .expired) }
        }
    }

    func testGrowingTruncatedRewrittenAndRelinkedInputsFailWithoutReturningData() throws {
        for mutation in 0..<5 {
            try fixture { file in
                let writer = open(file.path, O_WRONLY | O_CLOEXEC)
                XCTAssertGreaterThanOrEqual(writer, 0)
                defer { close(writer) }
                var calls = 0
                XCTAssertThrowsError(try RegularInputFile.read(file, limit: 25_000, deadline: .now + .seconds(1)) { fd, bytes, count in
                    calls += 1
                    if calls == 2 {
                        switch mutation {
                        case 0: XCTAssertEqual(ftruncate(writer, 22_000), 0)
                        case 1: XCTAssertEqual(ftruncate(writer, 30_000), 0)
                        case 2: XCTAssertEqual(ftruncate(writer, 100), 0)
                        case 3:
                            var times = [timespec(tv_sec: 1, tv_nsec: 0), timespec(tv_sec: 1, tv_nsec: 0)]
                            XCTAssertEqual(futimens(writer, &times), 0)
                            let replacement = [UInt8](repeating: 66, count: 100)
                            XCTAssertEqual(pwrite(writer, replacement, replacement.count, 0), 100)
                        default: XCTAssertEqual(link(file.path, file.path + ".link"), 0)
                        }
                    }
                    return Darwin.read(fd, bytes, count)
                }) { XCTAssertTrue([ChainError.conflict, .invalidInput].contains($0 as? ChainError ?? .unsupported)) }
                XCTAssertLessThan(calls, 8)
            }
        }
    }

    func testCancelledTaskDoesNotOpenInput() async throws {
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            XCTAssertThrowsError(try RegularInputFile.read(URL(fileURLWithPath: "/no-such-synthetic-file"), limit: 1)) {
                XCTAssertEqual($0 as? ChainError, .cancelled)
            }
        }
        try await task.value
    }

    func testPrivateInputRejectsExtraACLAccessBeforeReadingWithoutRewritingPolicy() throws {
        try fixture { file in
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            let original = try Data(contentsOf: file)
            XCTAssertEqual(try ChainCLI.privateInputFile(file, limit: 20_000), original)
            try addACL("everyone allow read", to: file)
            XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o600)
            var read = false
            XCTAssertThrowsError(try RegularInputFile.withDescriptor(file, limit: 20_000, privateOnly: true) { _ in read = true }) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
            XCTAssertFalse(read)
            XCTAssertThrowsError(try ChainCLI.privateInputFile(file, limit: 20_000))
            // Ciphertext inputs can be shared; their separate contract is unchanged.
            XCTAssertEqual(try RegularInputFile.read(file, limit: 20_000), original)
            XCTAssertEqual(try Data(contentsOf: file), original)
            XCTAssertThrowsError(try ChainCLI.privateInputFile(file, limit: 20_000), "The input ACL must remain intact")
        }
    }

    func testNULPathNeverAliasesALiteralPercentEncodedFileName() throws {
        try fixture { file in
            let original = Data("synthetic-literal-percent-file".utf8)
            let literal = URL(fileURLWithPath: file.path + "%00synthetic-suffix")
            try original.write(to: literal)
            XCTAssertEqual(try RegularInputFile.read(literal, limit: 100), original)
            let invalid = URL(fileURLWithPath: file.path + "\0synthetic-suffix")
            var reached = false
            XCTAssertThrowsError(try RegularInputFile.withDescriptor(invalid, limit: 100) { _ in reached = true }) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
            XCTAssertFalse(reached)
            let root = file.deletingLastPathComponent()
            let literalDirectory = root.appendingPathComponent("audit%00suffix")
            try FileManager.default.createDirectory(at: literalDirectory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            XCTAssertNoThrow(try FileAudit(directory: literalDirectory))
            XCTAssertThrowsError(try FileAudit(directory: URL(fileURLWithPath: root.path + "/audit\0suffix"))) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
            XCTAssertThrowsError(try AttachmentExport.write(original, to: URL(fileURLWithPath: root.path + "/export\0.bin"))) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("export%00.bin").path))
            XCTAssertEqual(try Data(contentsOf: literal), original)
        }
    }

    func testPrivateInputRejectsACLAddedDuringReadBeforeReturningBytes() throws {
        try fixture { file in
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            var changed = false
            XCTAssertThrowsError(try RegularInputFile.read(file, limit: 20_000, privateOnly: true, deadline: .now + .seconds(5)) { fd, bytes, count in
                if !changed {
                    changed = true
                    do { try addACL("everyone allow read", to: file) }
                    catch { XCTFail("Could not add the synthetic ACL") }
                }
                return Darwin.read(fd, bytes, count)
            }) { XCTAssertEqual($0 as? ChainError, .conflict) }
            XCTAssertTrue(changed)
        }
    }

    func testAttachmentAndQRCodeExportRefuseInheritedACLBeforeWriting() throws {
        try fixture { file in
            let directory = file.deletingLastPathComponent(), destination = directory.appendingPathComponent("export.png")
            try addACL("everyone allow read,file_inherit", to: directory)
            XCTAssertThrowsError(try AttachmentExport.write(Data("synthetic-secret-payload".utf8), to: destination)) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), [file.lastPathComponent])
            XCTAssertEqual(try Data(contentsOf: file), Data(repeating: 65, count: 20_000))
        }
    }

}
