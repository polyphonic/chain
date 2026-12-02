import XCTest
import Darwin
@testable import ChainCore
@testable import ChainApple

final class AuditArchiveProofTests: XCTestCase {
    private func fixture(_ body: (URL) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("chain-audit-proof-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try body(root)
    }
    private func event(_ index: Int) -> AuditEvent {
        AuditEvent(id: UUID(uuidString: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA")!, time: Date(timeIntervalSince1970: Double(index)),
                   actor: "human", operation: .list, itemID: nil, outcome: .succeeded, requestID: UUID())
    }
    func testClosedArchiveByteChangesFailEvenWhenCanonicalEventsAndMetadataMatch() throws {
        try fixture { root in
            let audit = try FileAudit(directory: root)
            try audit.append(event(0)); _ = try audit.rotate()
            XCTAssertEqual(try audit.events().count, 1) // Establish verified closed history.
            let archive = root.appendingPathComponent("audit-00000000000000000001.jsonl")
            let original = try Data(contentsOf: archive)
            let timestamp = try FileManager.default.attributesOfItem(atPath: archive.path)[.modificationDate]!
            let changed = Data(String(decoding: original, as: UTF8.self).replacingOccurrences(of: "AAAAAAAA-", with: "aaaaaaaa-").utf8)
            XCTAssertNotEqual(changed, original); XCTAssertEqual(changed.count, original.count)
            try changed.write(to: archive)
            try FileManager.default.setAttributes([.modificationDate: timestamp], ofItemAtPath: archive.path)
            // UUID normalization means the canonical event/hash chain still verifies.
            XCTAssertEqual(try FileAudit(directory: root).events().count, 1)
            XCTAssertThrowsError(try audit.append(event(1))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertThrowsError(try audit.events()) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertEqual(try Data(contentsOf: archive), changed)
            XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent("audit.jsonl")).count, 0)
        }
    }
    func testActiveSegmentRemainsFullyVerifiedAfterArchivesAreWarmed() throws {
        try fixture { root in
            let audit = try FileAudit(directory: root)
            try audit.append(event(0)); _ = try audit.rotate(); try audit.append(event(1))
            _ = try audit.events()
            let active = root.appendingPathComponent("audit.jsonl")
            let changed = Data(String(decoding: try Data(contentsOf: active), as: UTF8.self).replacingOccurrences(of: "human", with: "robot").utf8)
            try changed.write(to: active)
            XCTAssertThrowsError(try audit.append(event(2))) { XCTAssertEqual($0 as? ChainError, .auditFailure) }
            XCTAssertEqual(try Data(contentsOf: active), changed)
        }
    }
    func testIndependentWritersCanExtendAndRotateVerifiedHistory() throws {
        try fixture { root in
            let first = try FileAudit(directory: root, rotationBytes: 1024)
            let second = try FileAudit(directory: root, rotationBytes: 1024)
            var expected: [AuditEvent] = []
            for index in 0..<40 {
                let row = event(index); expected.append(row)
                try (index.isMultiple(of: 2) ? first : second).append(row)
                if index.isMultiple(of: 7) { _ = try second.rotate() }
            }
            XCTAssertEqual(try first.events(), expected)
            XCTAssertEqual(try second.events(), expected)
            XCTAssertEqual(try FileAudit(directory: root).events(), expected)
        }
    }
}
