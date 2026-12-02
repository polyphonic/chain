import XCTest
import AppKit
@testable import ChainApple

final class ClipboardTests: XCTestCase {
    @MainActor func testExpiryClearsOwnedValueButPreservesLaterCopy() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let clipboard = SecretClipboard(pasteboard: board)
        defer { clipboard.clear() }
        try clipboard.copy("synthetic-first", lifetime: 0.05)
        XCTAssertEqual(board.string(forType: .string), "synthetic-first")
        XCTAssertTrue(board.types?.contains(.init("org.nspasteboard.ConcealedType")) == true)
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertNil(board.string(forType: .string))
        try clipboard.copy("synthetic-second", lifetime: 0.05)
        board.clearContents(); board.setString("synthetic-later-copy", forType: .string)
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(board.string(forType: .string), "synthetic-later-copy")
        clipboard.clear()
        XCTAssertEqual(board.string(forType: .string), "synthetic-later-copy")
    }
    @MainActor func testReplacementTimerCannotClearNewLeaseAndExplicitLockClearsIt() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let clipboard = SecretClipboard(pasteboard: board)
        try clipboard.copy("synthetic-first", lifetime: 0.03)
        try clipboard.copy("synthetic-second", lifetime: 1)
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(board.string(forType: .string), "synthetic-second")
        clipboard.clear()
        XCTAssertNil(board.string(forType: .string))
    }
}
