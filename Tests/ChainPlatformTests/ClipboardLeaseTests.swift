import XCTest
import AppKit

final class ClipboardLeaseTests: XCTestCase {
    @MainActor func testNativeGuardianExpiryEOFAndLaterCopyOwnership() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let binary = ProcessInfo.processInfo.environment["CHAIN_OWNER_FIXTURE_BINARY"] ?? FileManager.default.currentDirectoryPath + "/.build/debug/ChainOwnerFixture"
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: binary), "Build the owner fixture before running native checks")
        for mode in ["expiry", "standalone", "EOF", "laterCopy", "malformed", "expired"] {
            board.clearContents()
            let child = Process(), input = Pipe(), output = Pipe(), errors = Pipe()
            child.executableURL = URL(fileURLWithPath: binary); child.arguments = ["clipboard-lease", "--stdio"]
            child.environment = ProcessInfo.processInfo.environment.merging(["CHAIN_TEST_CLIPBOARD_BOARD": board.name.rawValue]) { _, new in new }
            child.standardInput = input; child.standardOutput = output; child.standardError = errors
            try child.run()
            defer { if child.isRunning { child.terminate() } }
            // A newly rebuilt native process may take longer than two seconds
            // to start. Test expiry with headroom, and stale input separately.
            let timed = mode == "expiry" || mode == "standalone"
            let lifetime: Double = mode == "expired" ? -1 : timed ? 8 : 20
            var request: [String: Any] = ["value": "synthetic-native-clipboard", "expiresAt": Date().timeIntervalSince1970 + lifetime]
            if mode == "standalone" { request["standalone"] = true }
            let payload = try JSONSerialization.data(withJSONObject: request)
            try input.fileHandleForWriting.write(contentsOf: payload + Data([10]))
            if mode == "expired" {
                let started = ContinuousClock.now
                while child.isRunning && started.duration(to: .now) < .seconds(5) { try await Task.sleep(for: .milliseconds(10)) }
                XCTAssertFalse(child.isRunning, mode)
                XCTAssertNil(board.string(forType: .string), mode)
                if !child.isRunning { XCTAssertEqual(child.terminationStatus, 1, mode) }
                continue
            }
            let started = ContinuousClock.now
            while board.string(forType: .string) != "synthetic-native-clipboard" && started.duration(to: .now) < .seconds(5) {
                try await Task.sleep(for: .milliseconds(10))
            }
            XCTAssertEqual(board.string(forType: .string), "synthetic-native-clipboard", mode)
            XCTAssertTrue(board.types?.contains(.init("org.nspasteboard.ConcealedType")) == true, mode)
            if mode == "laterCopy" { board.clearContents(); board.setString("synthetic-external-copy", forType: .string) }
            if mode == "malformed" { try input.fileHandleForWriting.write(contentsOf: Data("extra\n".utf8)) }
            else if mode != "expiry" { try input.fileHandleForWriting.close() }
            if mode == "standalone" {
                try await Task.sleep(for: .milliseconds(250))
                XCTAssertTrue(child.isRunning)
                XCTAssertEqual(board.string(forType: .string), "synthetic-native-clipboard")
            }
            let closing = ContinuousClock.now
            while child.isRunning && closing.duration(to: .now) < .seconds(timed ? 9 : 3) { try await Task.sleep(for: .milliseconds(10)) }
            XCTAssertFalse(child.isRunning, mode)
            XCTAssertEqual(board.string(forType: .string), mode == "laterCopy" ? "synthetic-external-copy" : nil, mode)
            if !child.isRunning { XCTAssertEqual(child.terminationStatus, mode == "malformed" ? 1 : 0, mode) }
        }
    }
}
