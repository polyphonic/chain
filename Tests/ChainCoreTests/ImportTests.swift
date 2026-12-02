import XCTest
@testable import ChainCore

final class ImportTests: XCTestCase {
    let header = "Title,URL,Username,Password,Notes,OTPAuth\r\n"
    func testExchangeIdentityKeepsPasswordBytesAndFieldBoundaries() throws {
        func key(_ user: String, _ password: String, _ website: String = "example.test") throws -> Data? {
            try CredentialImport.exchangeLoginKey(website: website, username: user, password: password)
        }
        XCTAssertEqual(try key("É", "synthetic"), try key("e\u{301}", "synthetic", "https://www.example.test/login"))
        XCTAssertNotEqual(try key("owner", "é"), try key("owner", "e\u{301}"))
        XCTAssertNotEqual(try key("a\u{1f}b", "c"), try key("a", "b\u{1f}c"))
        XCTAssertNil(try key("owner", ""))
    }
    func testCSVQuotingNewlinesAndUnicodeArePreservedWithoutDisclosingInPreview() throws {
        let csv = header + "\"Synthetic, Site\",https://example.com,synthetic,\" e\u{301}\"\"password \",\"line1\r\nline2\",\r\n"
        let input = try CredentialImport(appleCSV: Data(csv.utf8))
        XCTAssertTrue(input.invalid.isEmpty)
        let record = try XCTUnwrap(input.records.first?.record)
        XCTAssertEqual(Array(record.fields["password"]!.utf8), Array(" e\u{301}\"password ".utf8))
        XCTAssertEqual(record.fields["notes"], "line1\r\nline2")
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let preview = try access.importCredentials(input, caller: .human)
        XCTAssertEqual(preview.map(\.status), ["insert"])
        XCTAssertTrue(try store.summaries().isEmpty)
        let previewJSON = String(decoding: try Codec.encode(preview), as: UTF8.self)
        for value in ["synthetic", "Synthetic, Site", "example.com", "line1"] { XCTAssertFalse(previewJSON.contains(value)) }
        _ = try access.importCredentials(input, apply: true, caller: .human)
        XCTAssertEqual(try access.importCredentials(input, caller: .human).map(\.status), ["unchanged"])
        XCTAssertEqual(try store.summaries().count, 1)
    }
    func testOTPSeedGetsSeparateNonDelegableRecord() throws {
        let csv = header + "Synthetic,https://example.com,synthetic,synthetic-pass,,otpauth://totp/Synthetic:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"
        let input = try CredentialImport(appleCSV: Data(csv.utf8))
        XCTAssertEqual(input.records.map { $0.record.category }, [.password, .totp])
        XCTAssertNil(input.records[0].record.fields["OTPAuth"])
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try access.importCredentials(input, apply: true, caller: .human)
        let totp = try XCTUnwrap(access.list(.human).first { $0.category == .totp })
        let login = try XCTUnwrap(access.list(.human).first { $0.category == .password })
        XCTAssertEqual(totp.linkedLoginID, login.id)
        XCTAssertEqual(try access.importCredentials(input, apply: true, caller: .human).map(\.status), ["unchanged", "unchanged"])
        XCTAssertEqual(try access.list(.human).count, 2)
        let grant = try Grant(agent: "a", itemIDs: [totp.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        XCTAssertThrowsError(try access.grant(grant, caller: .human))
    }
    func testImportRetryAfterLoginOnlyLinksOTPToExistingIdentity() throws {
        let csv = header + "Synthetic,https://example.com,synthetic,synthetic-pass,,otpauth://totp/Synthetic:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"
        let input = try CredentialImport(appleCSV: Data(csv.utf8))
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let login = try access.createRecord(input.records[0].record, caller: .human)
        XCTAssertEqual(try access.importCredentials(input, apply: true, caller: .human).map(\.status), ["unchanged", "insert"])
        XCTAssertEqual(try access.list(.human).first { $0.category == .totp }?.linkedLoginID, login.item.id)
        let otp = try XCTUnwrap(access.list(.human).first { $0.category == .totp })
        _ = try access.linkOTP(otp.id, loginID: nil, caller: .human)
        XCTAssertThrowsError(try access.importCredentials(input, apply: true, caller: .human))
        XCTAssertNil(try access.list(.human).first { $0.category == .totp }?.linkedLoginID)
    }
    func testDeletingImportedLoginUnlinksOTPAndRecoveryRestoresOriginalPair() throws {
        let csv = header + "Synthetic,https://example.com,synthetic,synthetic-pass,,otpauth://totp/Synthetic:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try access.importCredentials(CredentialImport(appleCSV: Data(csv.utf8)), apply: true, caller: .human)
        let bundle = try access.recoveryBundle(caller: .human)
        let login = try XCTUnwrap(access.list(.human).first { $0.category == .password })
        try access.delete(login.id, caller: .human)
        XCTAssertNil(try access.list(.human).first { $0.category == .totp }?.linkedLoginID)
        _ = try access.createRecord(CredentialRecord(label: "Different", category: .password, fields: ["password": "synthetic-other"]), id: login.id, caller: .human)
        XCTAssertNil(try access.list(.human).first { $0.category == .totp }?.linkedLoginID)
        let restored = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try restored.restore(bundle, caller: .human)
        XCTAssertEqual(try restored.list(.human).first { $0.category == .totp }?.linkedLoginID, login.id)
        XCTAssertTrue(try restored.restore(bundle, caller: .human).insert.isEmpty)
    }
    func testInvalidRowsOrConflictsPreventBatchWritesAndAgentsCannotImport() throws {
        let csv = header + "Synthetic,https://example.com,synthetic,synthetic-pass,,\nInvalid,ftp://example.com,synthetic,synthetic-pass,,\n"
        let input = try CredentialImport(appleCSV: Data(csv.utf8))
        XCTAssertEqual(input.invalid.map(\.row), [3])
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        XCTAssertThrowsError(try access.importCredentials(input, apply: true, caller: .human))
        XCTAssertThrowsError(try access.importCredentials(input, caller: .agent("a")))
        XCTAssertTrue(try store.summaries().isEmpty)
        let duplicate = try CredentialImport(appleCSV: Data((header + "Synthetic,https://example.com,synthetic,one,,\nSynthetic,https://example.com,synthetic,two,,\n").utf8))
        XCTAssertEqual(try access.importCredentials(duplicate, caller: .human).map(\.status), ["insert", "conflict"])
        XCTAssertThrowsError(try access.importCredentials(duplicate, apply: true, caller: .human))
    }
    func testMalformedCSVAndUnknownHeadersFailClosed() throws {
        for value in [header + "\"unterminated", header + "\"closed\"garbage,a,b,c,d,e", header + "a,b,c,d,e,f,g", "Unexpected,Header\n", "Title,Title,Username,Password\n"] {
            XCTAssertThrowsError(try CredentialImport(appleCSV: Data(value.utf8)))
        }
        XCTAssertThrowsError(try CredentialImport(appleCSV: Data([0xff])))
    }

}
