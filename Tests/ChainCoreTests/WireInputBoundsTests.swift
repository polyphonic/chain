import XCTest
@testable import ChainCore

final class WireInputBoundsTests: XCTestCase {
    func testAuditActorBoundsPrecedeLiteralComparison() throws {
        XCTAssertNoThrow(try AuditQuery(actor: "human"))
        XCTAssertNoThrow(try AuditQuery(actor: "agent:" + String(repeating: "a", count: 64)))
        let long = "x" + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        for actor in [long, "agent:" + long, "agent:" + String(repeating: "a", count: 65)] {
            XCTAssertThrowsError(try AuditQuery(actor: actor)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        }
    }
    func testRevisionChecksAndSelectedFieldLookupDoNotNormalizeUnboundedInput() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let record = try CredentialRecord(label: "Synthetic", category: .secureNote, fields: ["value": "synthetic-only"])
        let saved = try access.createRecord(record, caller: .human)
        let revision = try RecordRevision.token(saved.item)
        let long = revision + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        for action in [
            { _ = try access.copyableValue(saved.item.id, field: "value", expectedRevision: long, caller: .human) },
            { _ = try access.replaceRecord(saved.item.id, record: record, expectedRevision: long, caller: .human) },
            { _ = try access.delete(saved.item.id, expectedRevision: long, caller: .human) },
            { _ = try access.moveToTrash(saved.item.id, expectedRevision: long, caller: .human) },
        ] {
            XCTAssertThrowsError(try action()) { XCTAssertEqual($0 as? ChainError, .conflict) }
        }
        XCTAssertThrowsError(try access.copyableValue(saved.item.id, field: long, expectedRevision: revision, caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .invalidInput)
        }
        XCTAssertEqual(try access.record(saved.item.id, caller: .human).item.fields, record.fields)
        XCTAssertTrue(RecordRevision.matches("legacy-0123", expected: "legacy-0123"))
        XCTAssertFalse(RecordRevision.matches("legacy-0123", expected: "LEGACY-0123"))
    }

    func testWireEnumsBoundUnicodeBeforeLookupAndKeepTheirEncoding() throws {
        let long = "x" + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        let data = try Codec.encode(long)
        func check<Value: Codable & RawRepresentable & Equatable>(_ sample: Value) throws where Value.RawValue == String {
            XCTAssertEqual(try Codec.decode(Value.self, Codec.encode(sample)), sample)
            XCTAssertEqual(try Codec.decode(String.self, Codec.encode(sample)), sample.rawValue)
            XCTAssertThrowsError(try Codec.decode(Value.self, data)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
            XCTAssertThrowsError(try Codec.decode(Value.self, Codec.encode("synthetic-unknown")))
        }
        try check(ChainError.invalidInput); try check(Category.walletRecovery)
        try check(RecordStoragePolicy.localOnly); try check(GrantAudience.anyAgent)
        try check(GrantLifetime.untilRevoked); try check(GrantApproval.onUse)
        try check(CredentialFieldType.password); try check(CredentialImportFormat.genericCSV)
        try check(WalletKeyFormat.opaque); try check(WalletPhraseFormat.bip39English)
        try check(WalletPhraseAssessment.Status.valid); try check(AuditOperation.read)
        try check(AuditOutcome.failed); try check(TOTP.Algorithm.sha512)
        try check(WiFiCredential.Authentication.wpa); try check(PasswordConcern.reused)
        XCTAssertEqual(Data(try Codec.decode(String.self, data).utf8), Data(long.utf8))
    }

    func testStoredGrantNamesAreBoundedBeforeCanonicalHashingAndRecoveryMarkerUsesBytes() throws {
        let long = "x" + String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        let grant = try Grant(agent: "synthetic", itemIDs: [UUID()], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        var object = try XCTUnwrap(JSONValue.encoded(grant).object)
        object["fields"] = .array([.string(long)])
        XCTAssertThrowsError(try JSONValue.object(object).decoded(Grant.self)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        object["fields"] = .array([.string("value")]); object["agent"] = .string(long)
        XCTAssertThrowsError(try JSONValue.object(object).decoded(Grant.self)) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        // Historical invalid-but-bounded grants remain inspectable and denied.
        object["agent"] = .string("synthetic")
        object["fields"] = .array([.string(String(repeating: "f", count: 65))])
        XCTAssertFalse(try JSONValue.object(object).decoded(Grant.self).valid(at: Date()))
        let raw: JSONValue = .object(["format": .string(long), "version": .integer(1),
            "createdAt": .string("2026-01-01T00:00:00Z"), "items": .array([])])
        let bundle = try raw.decoded(RecoveryBundle.self)
        XCTAssertThrowsError(try bundle.validate()) { XCTAssertEqual($0 as? ChainError, .unsupported) }
    }
}
