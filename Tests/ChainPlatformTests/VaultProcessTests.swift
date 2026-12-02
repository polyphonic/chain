import XCTest
import Darwin
@testable import ChainCore
@testable import ChainCLI

final class VaultProcessTests: XCTestCase {
    private func fixture(_ body: (URL, URL, URL) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("chain-vault-process-" + UUID().uuidString)
        let directory = root.appendingPathComponent("vault"), mount = root.appendingPathComponent("mount")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: mount, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        for name in ["vault.cryptomator", "masterkey.cryptomator"] {
            try Data("synthetic-unverified-marker".utf8).write(to: directory.appendingPathComponent(name))
        }
        try body(root, directory, mount)
    }
    private func engine(_ file: URL, script: String) throws {
        try Data(("#!/bin/sh\n" + script).utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
    }
    func testDecodedNULURLsCannotSelectLiteralPercentPaths() throws {
        try fixture { root, directory, mount in
            let literal = root.appendingPathComponent("engine%00suffix")
            try engine(literal, script: "exit 0\n")
            XCTAssertNoThrow(try Vaults.process(engine: literal, arguments: []))
            let invalid = URL(fileURLWithPath: root.path + "/engine\0suffix")
            XCTAssertThrowsError(try Vaults.process(engine: invalid, arguments: [])) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertThrowsError(try Vaults.inspect(URL(fileURLWithPath: directory.path + "\0suffix"))) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertThrowsError(try Vaults.unlock(directory: directory, mount: URL(fileURLWithPath: mount.path + "\0suffix"),
                engine: literal, mounter: "org.example.Test", password: "synthetic")) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertThrowsError(try Vaults.inspect(URL(string: "https://synthetic.invalid/vault")!)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        }
    }
    func testPasswordLineAndMounterBoundsRejectInputBeforeLaunchingEngine() throws {
        try fixture { root, directory, mount in
            let file = root.appendingPathComponent("engine")
            try engine(file, script: "touch \"$0.started\"\nexit 0\n")
            for password in ["line\r\nline", "line\n\u{301}line", "nul\0byte", String(repeating: "x", count: 16_385)] {
                XCTAssertThrowsError(try Vaults.unlock(directory: directory, mount: mount, engine: file,
                    mounter: "org.example.Test", password: password)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            }
            XCTAssertThrowsError(try Vaults.unlock(directory: directory, mount: mount, engine: file,
                mounter: String(repeating: "x", count: 257), password: "synthetic")) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertFalse(FileManager.default.fileExists(atPath: file.path + ".started"))
        }
    }
    func testMounterDiscoveryDeadlineStopsTheEngine() throws {
        let process = try Vaults.process(engine: URL(fileURLWithPath: "/bin/sleep"), arguments: ["30"])
        let start = ContinuousClock.now
        XCTAssertThrowsError(try Vaults.runDiscovery(process, timeout: 0.5)) { XCTAssertEqual($0 as? ChainError, .processFailed) }
        XCTAssertLessThan(start.duration(to: .now), .seconds(3))
        let pid = process.processIdentifier
        XCTAssertGreaterThan(pid, 0)
        guard pid > 0 else { return }
        XCTAssertFalse(process.isRunning)
        XCTAssertEqual(kill(pid, 0), -1); XCTAssertEqual(errno, ESRCH)
    }
    func testWebDAVFallbackOmitsUnsupportedMountPointAndUsesEphemeralPort() throws {
        try fixture { root, directory, mount in
            let file = root.appendingPathComponent("engine")
            try engine(file, script: """
            [ "$#" = 5 ] || exit 10
            [ "$1" = unlock ] || exit 11
            [ "$2" = --password:stdin ] || exit 12
            [ "$3" = --mounter=org.cryptomator.frontend.webdav.mount.FallbackMounter ] || exit 13
            [ "$4" = --loopbackPort=0 ] || exit 14
            [ -d "$5" ] || exit 15
            IFS= read -r password
            [ "$password" = synthetic ] || exit 16
            touch "$0.started"
            """)
            XCTAssertNoThrow(try Vaults.unlock(directory: directory, mount: nil, engine: file,
                mounter: Vaults.webDAVMounter, password: "synthetic"))
            XCTAssertTrue(FileManager.default.fileExists(atPath: file.path + ".started"))
            try FileManager.default.removeItem(atPath: file.path + ".started")
            XCTAssertThrowsError(try Vaults.unlock(directory: directory, mount: mount, engine: file,
                mounter: Vaults.webDAVMounter, password: "synthetic")) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertThrowsError(try Vaults.unlock(directory: directory, mount: nil, engine: file,
                mounter: "org.example.Filesystem", password: "synthetic")) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertFalse(FileManager.default.fileExists(atPath: file.path + ".started"))
        }
    }
    func testPasswordDeliveryRefusesClosedPipeWithoutSIGPIPEAndBoundsSlowReader() throws {
        let closed = Pipe()
        try closed.fileHandleForReading.close()
        defer { try? closed.fileHandleForWriting.close() }
        XCTAssertThrowsError(try Vaults.writePassword(Data("synthetic\n".utf8), to: closed.fileHandleForWriting)) { XCTAssertEqual($0 as? ChainError, .processFailed) }

        let slow = Pipe(), fd = slow.fileHandleForWriting.fileDescriptor
        defer { try? slow.fileHandleForReading.close(); try? slow.fileHandleForWriting.close() }
        XCTAssertGreaterThanOrEqual(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK), 0)
        var filled = 0
        let bytes = [UInt8](repeating: 120, count: 4096)
        try bytes.withUnsafeBytes { buffer in
            while true {
                let count = Darwin.write(fd, buffer.baseAddress!, buffer.count)
                if count < 0 { XCTAssertTrue([EAGAIN, EWOULDBLOCK].contains(errno)); break }
                filled += count
                guard filled <= 4 * 1024 * 1024 else { throw ChainError.invalidInput }
            }
        }
        let start = ContinuousClock.now
        XCTAssertThrowsError(try Vaults.writePassword(Data("synthetic\n".utf8), to: slow.fileHandleForWriting, timeout: 0.05)) { XCTAssertEqual($0 as? ChainError, .processFailed) }
        XCTAssertLessThan(start.duration(to: .now), .seconds(1))
    }
}
