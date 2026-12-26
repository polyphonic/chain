import XCTest
@testable import ChainCore

final class FieldTypeTests: XCTestCase {
    func testOwnerFieldReadReturnsCurrentCodeAndRequiresSeparateRecoveryConsumption() throws {
        let now = Date(timeIntervalSince1970: 59)
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { now })
        let otp = try SecretItem(label: "Synthetic OTP", category: .totp,
                                 fields: ["value": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "digits": "8"])
        try store.insert(otp)
        let field = try access.copyableValue(otp.summary.id, field: "value", caller: .human)
        XCTAssertEqual(field.value, "94287082")
        XCTAssertEqual(field.value, try access.totp(otp.summary.id, caller: .human).code)
        let recovery = try SecretItem(label: "Synthetic recovery", category: .recoveryCode,
                                      fields: ["value": "synthetic-code", "state": "available"])
        try store.insert(recovery)
        XCTAssertThrowsError(try access.copyableValue(recovery.summary.id, field: "value", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .unsupported)
        }
        XCTAssertEqual(try store.read(recovery.summary.id).fields["state"], "available")
        let id = recovery.summary.id
        let before = try RecordRevision.token(recovery.summary)
        XCTAssertThrowsError(try access.copyableValue(id, field: "value", expectedRevision: before, caller: .human))
        _ = try access.consumeRecoveryCode(id, expectedRevision: before, caller: .human)
        let after = try RecordRevision.token(store.read(id).summary)
        XCTAssertThrowsError(try access.copyableValue(id, field: "value", expectedRevision: before, caller: .human))
        XCTAssertThrowsError(try access.copyableValue(id, field: "value", caller: .human))
        XCTAssertEqual(try access.copyableValue(id, field: "value", expectedRevision: after, caller: .human).value, "synthetic-code")
    }

    func testClipboardSelectsOneFieldAndGeneratesOTPWithoutReturningItsSeed() throws {
        let now = Date(timeIntervalSince1970: 59)
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { now })
        let record = try CredentialRecord(label: "Synthetic", category: .password,
            fields: ["password": " synthetic e\u{301} ", "otp": "JBSWY3DPEHPK3PXP",
                     "file": CredentialAttachment(name: "synthetic.txt", data: Data("synthetic".utf8)).value()],
            fieldTypes: ["otp": .mfa, "file": .attachment])
        let id = try access.createRecord(record, caller: .human).item.id
        let value = try access.copyableValue(id, field: "password", caller: .human)
        XCTAssertEqual(Array(value.value!.utf8), Array(record.fields["password"]!.utf8))
        let otp = try access.copyableValue(id, field: "otp", caller: .human)
        XCTAssertEqual(otp.value, try TOTPCredential(secret: record.fields["otp"]!).code(time: now))
        XCTAssertEqual(otp.expiresAt, Date(timeIntervalSince1970: 60))
        XCTAssertThrowsError(try access.copyableValue(id, field: "file", caller: .human))
        XCTAssertThrowsError(try access.copyableValue(id, field: "missing", caller: .human))
        let grant = try Grant(agent: "synthetic", itemIDs: [id], fields: ["password"], expiresAt: now.addingTimeInterval(60), now: now)
        try access.grant(grant, caller: .human)
        XCTAssertThrowsError(try access.copyableValue(id, field: "password", caller: .agent("synthetic")))
    }
    func testVersionedRoundTripPresentationAndRecovery() throws {
        let attachment = try CredentialAttachment(name: "codes.txt", data: Data("synthetic file".utf8))
        let record = try CredentialRecord(label: "Typed login", category: .password,
            fields: ["username": "visible-user", "password": "hidden-password", "backup": "hidden-backup",
                     "otp": "JBSWY3DPEHPK3PXP", "count": "12", "file": attachment.value()],
            fieldTypes: ["username": .plaintext, "password": .password, "backup": .password,
                         "otp": .mfa, "count": .number, "file": .attachment])
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let receipt = try access.createRecord(Codec.decode(CredentialRecord.self, Codec.encode(record)), caller: .human)
        XCTAssertEqual(receipt.fieldTypes["otp"], .mfa)
        let masked = try access.presentation(receipt.item.id, caller: .human)
        XCTAssertEqual(masked.fields.first { $0.key == "username" }?.value, "visible-user")
        for key in ["password", "backup", "otp"] { XCTAssertNil(masked.fields.first { $0.key == key }?.value) }
        let shown = try access.presentation(receipt.item.id, reveal: true, caller: .human)
        XCTAssertEqual(shown.fields.first { $0.key == "backup" }?.value, "hidden-backup")
        let otp = try XCTUnwrap(shown.fields.first { $0.key == "otp" })
        XCTAssertEqual(otp.value?.count, 6); XCTAssertNotNil(otp.expiresAt)
        XCTAssertFalse(String(decoding: try Codec.encode(shown), as: UTF8.self).contains("JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(shown.fields.first { $0.key == "file" }?.value, "codes.txt · 14 bytes")
        XCTAssertThrowsError(try access.presentation(receipt.item.id, reveal: true, caller: .agent("test")))
        let bundle = try access.recoveryBundle(caller: .human)
        let destination = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try destination.restore(Codec.decode(RecoveryBundle.self, Codec.encode(bundle)), caller: .human)
        let restored = try destination.editableRecord(receipt.item.id, caller: .human)
        XCTAssertEqual(restored.fieldTypes, record.fieldTypes)
        XCTAssertEqual(try CredentialAttachment(value: restored.fields["file"]!).data, attachment.data)
        XCTAssertEqual(restored.schemaVersion, 2)
        let legacy = try LoginCredential(username: "legacy", password: "secret").item(label: "Old record")
        XCTAssertEqual(try Codec.decode(SecretItem.self, Codec.encode(legacy)).schemaVersion, 1)
        XCTAssertFalse(String(decoding: try Codec.encode(legacy), as: UTF8.self).contains("fieldTypes"))
    }
    func testTypesDoNotExpandAgentAuthorityOrDowngradeCredentialFields() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let record = try CredentialRecord(label: "Typed", category: .apiKey,
            fields: ["value": "secret", "otp": "JBSWY3DPEHPK3PXP", "custom": "visible"],
            fieldTypes: ["value": .password, "otp": .mfa, "custom": .plaintext])
        let id = try access.createRecord(record, caller: .human).item.id
        func grant(_ field: String) throws -> Grant { try Grant(agent: "test", itemIDs: [id], fields: [field], expiresAt: Date().addingTimeInterval(60)) }
        XCTAssertThrowsError(try access.grant(grant("otp"), caller: .human))
        // Recheck at read time even if a stale/malicious grant exists in storage.
        try store.insertGrant(grant("otp"))
        XCTAssertThrowsError(try access.read(id, field: "otp", caller: .agent("test")))
        try access.grant(grant("custom"), caller: .human)
        XCTAssertEqual(try access.read(id, field: "custom", caller: .agent("test")), "visible")
        let changed = try CredentialRecord(label: "Typed", category: .apiKey, fields: record.fields,
            fieldTypes: ["value": .password, "otp": .mfa, "custom": .password])
        XCTAssertThrowsError(try access.replaceRecord(id, record: changed, caller: .human))
        XCTAssertThrowsError(try CredentialRecord(label: "Bad", category: .apiKey, fields: ["value": "secret"], fieldTypes: ["value": .plaintext]))
        XCTAssertThrowsError(try CredentialRecord(label: "Bad", category: .secureNote, fields: ["value": "text", "counter": "twelve"], fieldTypes: ["counter": .number]))
        XCTAssertThrowsError(try CredentialAttachment(name: "../bad", data: Data()))
        for size in [0, 8192, 8193, 16384] {
            let bytes = Data(repeating: 255, count: size)
            let file = try CredentialAttachment(name: "synthetic.bin", data: bytes)
            let item = try SecretItem(label: "Test", category: .secureNote,
                                      fields: ["value": file.name, "file": file.value()], fieldTypes: ["file": .attachment])
            let restored = try Codec.decode(SecretItem.self, Codec.encode(item))
            XCTAssertEqual(try CredentialAttachment(value: XCTUnwrap(restored.fields["file"])).data, bytes)
        }
        XCTAssertThrowsError(try CredentialAttachment(name: "large", data: Data(repeating: 0, count: 16385)))
    }
}
