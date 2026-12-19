import XCTest
@testable import ChainApple

final class ChainDriveTests: XCTestCase {
    func testOneContainerForDiscoveryAndCreation() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appending(path: UUID().uuidString, directoryHint: .isDirectory)
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: root) }
        let expected = root.appending(path: "Documents", directoryHint: .isDirectory)
        let config = ["iCloud.chain": [:] as [String: Any]]
        func folder(_ create: Bool) throws -> URL {
            try ChainDrive.resolve(containers: config, create: create) { id in
                XCTAssertEqual(id, "iCloud.chain")
                return root
            }
        }
        for dict: [String: Any]? in [nil, [:], ["other": true], ["iCloud.chain": true, "other": true]] {
            XCTAssertThrowsError(try ChainDrive.resolve(containers: dict, create: true) { _ in XCTFail(); return root })
        }
        XCTAssertThrowsError(try ChainDrive.resolve(containers: config, create: true) { _ in nil })
        XCTAssertThrowsError(try folder(false))
        XCTAssertFalse(fm.fileExists(atPath: expected.path))
        XCTAssertEqual(try folder(true), expected)
        XCTAssertEqual(try folder(false), expected)
        try fm.removeItem(at: expected)
        try fm.createSymbolicLink(at: expected, withDestinationURL: root)
        XCTAssertThrowsError(try folder(false))
        XCTAssertThrowsError(try folder(true))
    }
}
