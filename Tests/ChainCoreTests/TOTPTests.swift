import XCTest
@testable import ChainCore

final class TOTPTests: XCTestCase {
    func testRFC6238SHA1Vectors() throws {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        for (seconds, expected) in [(59.0, "94287082"), (1111111109.0, "07081804"), (1111111111.0, "14050471"), (1234567890.0, "89005924"), (2000000000.0, "69279037"), (20000000000.0, "65353130")] {
            XCTAssertEqual(try TOTP.code(base32: secret, time: Date(timeIntervalSince1970: seconds), digits: 8), expected)
        }
        XCTAssertThrowsError(try TOTP.code(base32: "NOT-A-VALID-SEED"))
    }
    func testUpdatePreservesIDCategoryAndOtherFields() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let item = try SecretItem(label: "Before", category: .password, fields: ["password": "old", "username": "test"])
        try access.create(item, caller: .human)
        let updated = try access.update(item.summary.id, fields: ["password": "new"], label: "After", caller: .human)
        XCTAssertEqual(updated.id, item.summary.id)
        XCTAssertEqual(updated.category, .password)
        XCTAssertEqual(updated.label, "After")
        XCTAssertEqual(try access.read(item.summary.id, field: "username", caller: .human), "test")
        XCTAssertEqual(try access.read(item.summary.id, field: "password", caller: .human), "new")
        XCTAssertThrowsError(try access.update(item.summary.id, fields: ["value": "evil"], caller: .agent("agent")))
    }
}
