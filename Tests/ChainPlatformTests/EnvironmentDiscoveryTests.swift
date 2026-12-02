import XCTest
import Darwin
import ChainCore
@testable import ChainCLI

final class EnvironmentDiscoveryTests: XCTestCase {
    private func fixture(_ body: (URL) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("chain-env-discovery-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        try body(root)
    }
    func testDecodedNULAndNonFileURLsCannotAliasLocalInputs() throws {
        try fixture { root in
            let project = root.appendingPathComponent("project%00suffix")
            try FileManager.default.createDirectory(at: project, withIntermediateDirectories: false)
            let ciphertext = Data("DOTENV_PUBLIC_KEY=synthetic\nHELLO=encrypted:synthetic\n".utf8)
            try ciphertext.write(to: project.appendingPathComponent(".env"))
            XCTAssertEqual(try EnvironmentFiles.candidates(root: project, recursive: false).count, 1)
            let invalid = URL(fileURLWithPath: root.path + "/project\0suffix")
            XCTAssertThrowsError(try EnvironmentFiles.candidates(root: invalid, recursive: false)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            var entered = false
            XCTAssertThrowsError(try EnvironmentFiles.locked(invalid) { entered = true }) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertFalse(entered)
            XCTAssertThrowsError(try EnvironmentFiles.candidates(root: URL(string: "https://synthetic.invalid" + project.path)!, recursive: false))
            let literal = root.appendingPathComponent(".env%00suffix")
            try ciphertext.write(to: literal)
            XCTAssertNoThrow(try EnvironmentFiles.requireNativeCiphertext(literal))
            XCTAssertThrowsError(try EnvironmentFiles.requireNativeCiphertext(URL(fileURLWithPath: root.path + "/.env\0suffix"))) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
            XCTAssertEqual(try Data(contentsOf: literal), ciphertext)
        }
    }
    func testDiscoveryBoundsAggregateInputBytes() throws {
        try fixture { root in
            let bytes = Data(repeating: 120, count: 1_048_576)
            for index in 0..<17 { try bytes.write(to: root.appendingPathComponent(".env.synthetic-\(index)")) }
            XCTAssertThrowsError(try EnvironmentFiles.candidates(root: root, recursive: false)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent(".env.synthetic-0")), bytes)
        }
    }
    func testDiscoveryBoundsVisitedEntriesEvenWithoutEnvironmentMatches() throws {
        try fixture { root in
            for index in 0..<10_001 { try Data().write(to: root.appendingPathComponent("synthetic-\(index)")) }
            XCTAssertThrowsError(try EnvironmentFiles.candidates(root: root, recursive: true)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        }
    }
    func testDiscoveryChecksDeadlineAndCancellationBeforeReturning() throws {
        try fixture { root in
            try Data("HELLO=synthetic\n".utf8).write(to: root.appendingPathComponent(".env"))
            XCTAssertThrowsError(try EnvironmentFiles.candidates(root: root, recursive: false, deadline: .now - .seconds(1))) {
                XCTAssertEqual($0 as? ChainError, .expired)
            }
            var checks = 0
            XCTAssertThrowsError(try EnvironmentFiles.candidates(root: root, recursive: false) {
                checks += 1
                if checks == 3 { throw ChainError.cancelled }
            }) { XCTAssertEqual($0 as? ChainError, .cancelled) }
            XCTAssertEqual(checks, 3)
            XCTAssertEqual(try EnvironmentFiles.candidates(root: root, recursive: false).count, 1)
        }
    }
    func testDiscoveryStillSkipsSpecialFilesAndExcludedSubtrees() throws {
        try fixture { root in
            let ignored = root.appendingPathComponent("node_modules")
            try FileManager.default.createDirectory(at: ignored, withIntermediateDirectories: false)
            try Data(repeating: 120, count: 1_048_577).write(to: ignored.appendingPathComponent(".env"))
            XCTAssertEqual(mkfifo(root.appendingPathComponent(".env.pipe").path, 0o600), 0)
            try FileManager.default.createSymbolicLink(at: root.appendingPathComponent(".env.link"), withDestinationURL: ignored.appendingPathComponent(".env"))
            let start = ContinuousClock.now
            XCTAssertTrue(try EnvironmentFiles.candidates(root: root, recursive: true).isEmpty)
            XCTAssertLessThan(start.duration(to: .now), .seconds(1))
        }
    }

}
