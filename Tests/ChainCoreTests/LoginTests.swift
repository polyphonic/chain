import XCTest
@testable import ChainCore

final class LoginTests: XCTestCase {
    func testCredentialComparisonAndPersistencePreserveUnicodeBytes() throws {
        let composed = "synthetic-\u{00e9}"
        let decomposed = "synthetic-e\u{0301}"
        XCTAssertEqual(composed, decomposed) // Swift's canonical String comparison
        let first = try LoginCredential(username: "synthetic", password: composed)
        let second = try LoginCredential(username: "synthetic", password: decomposed)
        XCTAssertNotEqual(first, second)
        let item = try second.item(label: "Synthetic Unicode fixture")
        let decoded = try Codec.decode(SecretItem.self, Codec.encode(item))
        XCTAssertEqual(Array(decoded.fields["password"]!.utf8), Array(decomposed.utf8))
    }

    func testLoginIsOneVerifiedItemAndReceiptAndAuditExcludeValues() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let vault = OwnedVault(store: store, audit: audit)
        try vault.initialize(caller: .human)
        let login = try LoginCredential(username: "synthetic-gh-user", password: " synthetic ünicode password ", website: "https://github.com")
        let receipt = try vault.access.createLogin(login, label: "GitHub fixture", caller: .human)
        XCTAssertTrue(receipt.verified)
        XCTAssertEqual(receipt.fields, ["password", "url", "username"])
        XCTAssertEqual(try store.summaries().count, 1)
        XCTAssertTrue(try store.grants().isEmpty)
        XCTAssertEqual(try LoginCredential(item: store.read(receipt.item.id)), login)
        let reopened = OwnedVault(store: store, audit: audit)
        XCTAssertTrue(try reopened.access.verifyLogin(receipt.item.id, caller: .human).verified)
        let output = String(decoding: try Codec.encode(receipt), as: UTF8.self)
        let log = String(decoding: try Codec.encode(audit.events()), as: UTF8.self)
        for value in [login.username, login.password, login.website!] {
            XCTAssertFalse(output.contains(value)); XCTAssertFalse(log.contains(value))
        }
        XCTAssertEqual(String(describing: login), "LoginCredential(redacted)")
    }

    func testLoginFieldsRemainSeparatelyGrantedAndAgentsCannotVerifyOrCreate() throws {
        let store = MemoryStore(), vault = OwnedVault(store: store, audit: MemoryAudit())
        try vault.initialize(caller: .human)
        let login = try LoginCredential(username: "synthetic-user", password: "synthetic-pass")
        XCTAssertThrowsError(try vault.access.createLogin(login, label: "Fixture", caller: .agent("agent")))
        XCTAssertTrue(try store.summaries().isEmpty)
        let receipt = try vault.access.createLogin(login, label: "Fixture", caller: .human)
        let id = receipt.item.id
        XCTAssertThrowsError(try vault.access.read(id, field: "username", caller: .agent("agent")))
        try vault.access.grant(Grant(agent: "agent", itemIDs: [id], fields: ["username"], expiresAt: Date().addingTimeInterval(60)), caller: .human)
        XCTAssertEqual(try vault.access.read(id, field: "username", caller: .agent("agent")), login.username)
        XCTAssertThrowsError(try vault.access.read(id, field: "password", caller: .agent("agent")))
        XCTAssertThrowsError(try vault.access.verifyLogin(id, caller: .agent("agent")))
    }

    func testInvalidLoginInputDoesNotBecomeAStoredLogin() throws {
        for username in ["line\nline", String(repeating: "x", count: 257)] {
            XCTAssertThrowsError(try LoginCredential(username: username, password: "synthetic"))
        }
        for password in ["", "nul\0byte", "line\nline", String(repeating: "x", count: 4097)] {
            XCTAssertThrowsError(try LoginCredential(username: "synthetic", password: password))
        }
        for url in ["github.com", "ftp://github.com", "https://u:p@github.com", "https://"] {
            XCTAssertThrowsError(try LoginCredential(username: "synthetic", password: "synthetic", website: url))
        }
        let unrelated = try SecretItem(label: "Not a login", category: .apiKey, fields: ["username": "synthetic", "password": "synthetic"])
        XCTAssertThrowsError(try LoginCredential(item: unrelated))
    }

    func testReadbackAuditFailureDoesNotReturnSuccessOrDeleteSavedLogin() throws {
        final class LimitedAudit: AuditSink {
            var remaining = 3 // create start/end and read start; read completion fails
            func append(_ event: AuditEvent) throws {
                guard remaining > 0 else { throw ChainError.auditFailure }; remaining -= 1
            }
            func events() throws -> [AuditEvent] { [] }
        }
        let store = MemoryStore(), access = AccessController(store: store, audit: LimitedAudit())
        let login = try LoginCredential(username: "synthetic", password: "synthetic")
        XCTAssertThrowsError(try access.createLogin(login, label: "Fixture", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .auditFailure)
        }
        XCTAssertEqual(try store.summaries().count, 1)
    }
}
