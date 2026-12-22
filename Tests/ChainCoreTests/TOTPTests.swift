import XCTest
@testable import ChainCore

final class TOTPTests: XCTestCase {
    func testOwnerCodesIncludeTypedLoginAndAuthenticatorOnly() throws {
        let store = MemoryStore()
        let access = AccessController(store: store, audit: MemoryAudit(), now: { Date(timeIntervalSince1970: 59) })
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let profile = try TOTPCredential(secret: seed, digits: 8, account: "synthetic")
        let login = try SecretItem(label: "Mail", category: .password,
            fields: ["password": "synthetic-password", "otp": profile.uri], fieldTypes: ["otp": .mfa])
        let standalone = try profile.item(label: "Standalone")
        let ordinary = try SecretItem(label: "Other", category: .password, fields: ["password": "synthetic-password"])
        for item in [login, standalone, ordinary] { try store.insert(item) }
        let rows = try access.codeItems(caller: .human)
        XCTAssertEqual(Set(rows.map(\.id)), [login.summary.id, standalone.summary.id])
        let output = String(decoding: try Codec.encode(rows), as: UTF8.self)
        XCTAssertFalse(output.contains(seed))
        XCTAssertFalse(output.contains("synthetic-password"))
        for row in rows {
            let receipt = try access.totp(row.id, caller: .human)
            XCTAssertEqual(receipt.code, "94287082")
            XCTAssertEqual(receipt.expiresAt.timeIntervalSince1970, 60)
        }
        XCTAssertThrowsError(try access.totp(ordinary.summary.id, caller: .human))
        XCTAssertThrowsError(try access.codeItems(caller: .agent("test")))
        let longer = try TOTPCredential(secret: seed, period: 60).item(label: "One minute")
        try store.insert(longer)
        let timers = try access.codeTimers(caller: .human)
        XCTAssertEqual(timers.map(\.period).sorted(), [30, 30, 60])
        XCTAssertEqual(timers.first { $0.period == 60 }?.summary.id, longer.summary.id)
        XCTAssertThrowsError(try access.codeTimers(caller: .agent("test")))
        XCTAssertThrowsError(try access.totp(login.summary.id, caller: .agent("test")))
    }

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
