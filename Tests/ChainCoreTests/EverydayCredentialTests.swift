import XCTest
@testable import ChainCore

final class EverydayCredentialTests: XCTestCase {
    func testWiFiValidationEscapingAndExactAgentFields() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let access = AccessController(store: store, audit: audit)
        let record = try CredentialRecord(label: "Synthetic Wi-Fi", category: .wifi,
            fields: ["ssid": "Café;\\,\":", "authentication": "WPA", "password": "synthetic;\\\":,", "hidden": "true"])
        let item = try record.item(); try access.create(item, caller: .human)
        let wifi = try access.wifi(item.summary.id, caller: .human)
        XCTAssertEqual(try access.searchMetadata("Café", caller: .human).map(\.id), [item.summary.id])
        XCTAssertEqual(wifi.qrPayload, "WIFI:T:WPA;S:Café\\;\\\\\\,\\\"\\:;P:synthetic\\;\\\\\\\"\\:\\,;H:true;;")
        XCTAssertEqual(wifi.description, "WiFiCredential(redacted)")
        let display = try access.presentation(item.summary.id, caller: .human)
        XCTAssertNil(display.fields.first { $0.key == "password" }?.value)
        XCTAssertThrowsError(try access.read(item.summary.id, field: "password", caller: .agent("synthetic")))
        try access.grant(Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["ssid"], expiresAt: Date().addingTimeInterval(60)), caller: .human)
        XCTAssertEqual(try access.read(item.summary.id, field: "ssid", caller: .agent("synthetic")), wifi.ssid)
        XCTAssertThrowsError(try access.read(item.summary.id, field: "password", caller: .agent("synthetic")))
        XCTAssertThrowsError(try access.wifi(item.summary.id, caller: .agent("synthetic")))
        XCTAssertFalse(String(decoding: try Codec.encode(audit.events()), as: UTF8.self).contains("synthetic;"))
        for fields in [
            ["ssid": "Synthetic", "authentication": "WPA", "password": "short"],
            ["ssid": String(repeating: "é", count: 17), "authentication": "nopass"],
            ["ssid": "Synthetic", "authentication": "WPA2-EAP"],
            ["ssid": "Synthetic", "authentication": "nopass", "password": "secret"],
            ["ssid": "Synthetic", "authentication": "nopass", "hidden": "yes"],
            ["ssid": "Synthetic\nNetwork", "authentication": "nopass"]
        ] { XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .wifi, fields: fields)) }
        let open = try CredentialRecord(label: "Synthetic", category: .wifi, fields: ["ssid": "ABCD", "authentication": "nopass"])
        XCTAssertEqual(try WiFiCredential(item: open.item()).qrPayload, "WIFI:T:nopass;S:\"ABCD\";H:false;;")
        for password in ["abcde", "0123456789", "synthetic-wep", String(repeating: "a", count: 26)] {
            XCTAssertNoThrow(try CredentialRecord(label: "Synthetic", category: .wifi, fields: ["ssid": "Network", "authentication": "WEP", "password": password]))
        }
        XCTAssertThrowsError(try CredentialRecord(label: "Synthetic", category: .wifi,
            fields: ["ssid": "Network", "authentication": "WPA", "password": "synthetic-password"], fieldTypes: ["password": .plaintext]))
    }

    func testRecoveryCodeConsumptionIsExplicitAndCannotBeResetByEditing() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let item = try CredentialRecord(label: "Synthetic code", category: .recoveryCode,
            fields: ["value": "synthetic-code-001", "service": "Example", "state": "available"]).item()
        try access.create(item, caller: .human)
        XCTAssertNil(try access.presentation(item.summary.id, caller: .human).fields.first { $0.key == "value" }?.value)
        XCTAssertThrowsError(try access.grant(Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60)), caller: .human))
        XCTAssertThrowsError(try access.consumeRecoveryCode(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .agent("synthetic")))
        XCTAssertThrowsError(try access.update(item.summary.id, fields: ["state": "used"], caller: .human))
        let revision = try RecordRevision.token(item.summary)
        XCTAssertEqual(try access.consumeRecoveryCode(item.summary.id, expectedRevision: revision, caller: .human), "synthetic-code-001")
        XCTAssertThrowsError(try access.consumeRecoveryCode(item.summary.id, expectedRevision: revision, caller: .human))
        let used = try access.editableRecord(item.summary.id, caller: .human)
        XCTAssertEqual(used.fields["state"], "used")
        XCTAssertThrowsError(try access.consumeRecoveryCode(item.summary.id, expectedRevision: RecordRevision.token(used.summary), caller: .human))
        XCTAssertThrowsError(try access.update(item.summary.id, fields: ["state": "available"], caller: .human))
        XCTAssertThrowsError(try access.update(item.summary.id, fields: ["value": "replacement-code"], caller: .human))
        XCTAssertThrowsError(try access.replaceRecord(item.summary.id,
            record: CredentialRecord(label: "Synthetic", category: .recoveryCode, fields: ["value": "synthetic-code-001"]), caller: .human))
        let target = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try target.restore(Codec.decode(RecoveryBundle.self, Codec.encode(access.recoveryBundle(caller: .human))), caller: .human)
        XCTAssertEqual(try target.editableRecord(item.summary.id, caller: .human).fields["state"], "used")
        XCTAssertThrowsError(try target.consumeRecoveryCode(item.summary.id, expectedRevision: RecordRevision.token(used.summary), caller: .human))
    }

    func testUsedRecoveryCodePreservesBytesDespiteUnicodeEquivalence() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let original = "synthetic-caf\u{00e9}", normalized = "synthetic-cafe\u{0301}"
        XCTAssertEqual(original, normalized)
        XCTAssertNotEqual(Array(original.utf8), Array(normalized.utf8))
        let item = try SecretItem(label: "Synthetic code", category: .recoveryCode, fields: ["value": original])
        try access.create(item, caller: .human)
        _ = try access.consumeRecoveryCode(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        XCTAssertThrowsError(try access.update(item.summary.id, fields: ["value": normalized], caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertThrowsError(try access.replaceRecord(item.summary.id, record: CredentialRecord(label: "Synthetic code", category: .recoveryCode,
            fields: ["value": normalized, "state": "used"]), caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertNoThrow(try access.update(item.summary.id, fields: ["notes": "Synthetic note"], caller: .human))
        XCTAssertEqual(Array(try access.editableRecord(item.summary.id, caller: .human).fields["value"]!.utf8), Array(original.utf8))
    }

    func testConcurrentConsumptionOnlyOneWriterReturnsTheCode() throws {
        final class RacingStore: ConditionalSecretStore {
            let base = MemoryStore()
            var beforeReplace: (() throws -> Void)?
            func summaries() throws -> [ItemSummary] { try base.summaries() }
            func read(_ id: UUID) throws -> SecretItem { try base.read(id) }
            func insert(_ item: SecretItem) throws { try base.insert(item) }
            func update(_ item: SecretItem) throws { try base.update(item) }
            func delete(_ id: UUID) throws { try base.delete(id) }
            func grants() throws -> [Grant] { try base.grants() }
            func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
            func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
            func replace(_ item: SecretItem, matching expected: SecretItem) throws {
                let callback = beforeReplace; beforeReplace = nil; try callback?()
                try base.replace(item, matching: expected)
            }
            func delete(_ id: UUID, matching expected: SecretItem) throws { try base.delete(id, matching: expected) }
        }
        let store = RacingStore(), access = AccessController(store: store, audit: MemoryAudit())
        let other = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic code", category: .recoveryCode, fields: ["value": "synthetic-one-use"])
        try access.create(item, caller: .human)
        let revision = try RecordRevision.token(item.summary)
        var disclosures = 0
        store.beforeReplace = {
            XCTAssertEqual(try other.consumeRecoveryCode(item.summary.id, expectedRevision: revision, caller: .human), "synthetic-one-use")
            disclosures += 1
        }
        XCTAssertThrowsError(try access.consumeRecoveryCode(item.summary.id, expectedRevision: revision, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(disclosures, 1)
    }

    func testArchiveKeepsIdentityLinksAndCustodyWithoutRevivingAccess() throws {
        var time = Date()
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit(), now: { time })
        let item = try CredentialRecord(label: "Synthetic login", category: .login, fields: ["password": "synthetic"],
                                        tags: ["work"], storagePolicy: .localOnly).item()
        let id = item.summary.id
        try access.create(item, caller: .human)
        let otp = try access.importOTP(uri: "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP", label: "Synthetic OTP",
                                       loginID: id, storagePolicy: .localOnly, caller: .human)
        try access.grant(Grant(agent: "synthetic", itemIDs: [id], fields: ["password"], expiresAt: time.addingTimeInterval(60)), caller: .human)
        let rev = try RecordRevision.token(item.summary)
        XCTAssertThrowsError(try access.changeArchive(id, expectedRevision: rev, restoring: false, caller: .agent("synthetic")))
        let archived = try access.changeArchive(id, expectedRevision: rev, restoring: false, caller: .human)
        XCTAssertTrue(try access.snapshot(caller: .human).records.isEmpty)
        XCTAssertTrue(try access.list(.human).isEmpty)
        XCTAssertTrue(try access.searchMetadata("Synthetic", caller: .human).isEmpty)
        XCTAssertTrue(try access.recentlyDeleted(caller: .human).isEmpty)
        XCTAssertTrue(try access.grants(caller: .human).isEmpty)
        XCTAssertThrowsError(try access.archivedSummaries(caller: .agent("synthetic")))
        let token = try RecordRevision.token(archived.item)
        XCTAssertThrowsError(try access.inspectArchive(id, expectedRevision: token, caller: .agent("synthetic")))
        XCTAssertThrowsError(try access.inspectArchive(id, expectedRevision: rev, caller: .human))
        let details = try access.inspectArchive(id, expectedRevision: token, caller: .human)
        XCTAssertEqual(details.category, .login)
        XCTAssertEqual(details.tags, ["work"])
        XCTAssertThrowsError(try access.read(id, field: "password", caller: .human))
        XCTAssertThrowsError(try access.totp(otp.item.summary.id, caller: .human))
        XCTAssertThrowsError(try access.changeArchive(id, expectedRevision: rev, restoring: true, caller: .human))
        time = time.addingTimeInterval(365 * 86400)
        XCTAssertEqual(try access.archivedSummaries(caller: .human).map(\.id), [id])
        try access.changeArchive(id, expectedRevision: RecordRevision.token(archived.item), restoring: true, caller: .human)
        let restored = try access.editableRecord(id, caller: .human)
        XCTAssertEqual(restored.tags, item.tags)
        XCTAssertEqual(restored.fields, item.fields)
        XCTAssertEqual(restored.storagePolicy, .localOnly)
        XCTAssertEqual(try access.editableRecord(otp.item.summary.id, caller: .human).summary.linkedLoginID, id)
        XCTAssertTrue(try access.grants(caller: .human).isEmpty)
        XCTAssertTrue(try access.archivedSummaries(caller: .human).isEmpty)
    }

    func testInterruptedArchiveOffersOnlyStandaloneCodeRecovery() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let login = try CredentialRecord(label: "Fixture", category: .login, fields: ["password": "synthetic"]).item()
        try access.create(login, caller: .human)
        let id = login.summary.id
        let otp = try access.importOTP(uri: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP", label: "Code",
                                       loginID: id, storagePolicy: .iCloud, caller: .human)
        let code = try store.read(otp.item.summary.id)
        // Simulate interruption after the conditional code write, before the login write.
        let hidden = try RustRecord.transition("archive", code, expected: RecordRevision.token(code.summary), now: Date())
        try store.replace(hidden, matching: code)
        XCTAssertThrowsError(try access.totp(code.summary.id, caller: .human))
        let rows = try access.archivedSummaries(caller: .human)
        XCTAssertEqual(rows.map(\.id), [code.summary.id])
        let row = try XCTUnwrap(rows.first)
        XCTAssertNil(row.linkedLoginID)
        try access.changeArchive(row.id, expectedRevision: RecordRevision.token(row), restoring: true, caller: .human)
        XCTAssertNil(try access.editableRecord(row.id, caller: .human).summary.linkedLoginID)
        XCTAssertEqual(try access.editableRecord(row.id, caller: .human).fields, code.fields)
        XCTAssertTrue(try access.archivedSummaries(caller: .human).isEmpty)
    }

    func testRetentionTravelsWithDeletionAndControlsRestore() throws {
        for option in TrashRetention.allCases {
            var time = Date()
            let access = AccessController(store: MemoryStore(), audit: MemoryAudit(), now: { time })
            let item = try CredentialRecord(label: "Synthetic", category: .login, fields: ["password": "synthetic"]).item()
            try access.create(item, caller: .human)
            let id = item.summary.id
            let removed = try access.moveToTrash(id, expectedRevision: RecordRevision.token(item.summary), retention: option, caller: .human)
            if option == .never {
                time = time.addingTimeInterval(100 * 365 * 86400)
                XCTAssertTrue(try access.inspectDeleted(id, expectedRevision: removed.revision, caller: .human).canRestore)
                try access.restoreDeleted(id, expectedRevision: removed.revision, caller: .human)
            } else {
                XCTAssertEqual(removed.expiresAt.timeIntervalSince(removed.deletedAt), Double(option.rawValue) * 86400)
                time = removed.expiresAt.addingTimeInterval(-1)
                XCTAssertTrue(try access.inspectDeleted(id, expectedRevision: removed.revision, caller: .human).canRestore)
                time = removed.expiresAt
                XCTAssertThrowsError(try access.restoreDeleted(id, expectedRevision: removed.revision, caller: .human))
                try access.purgeDeleted(id, expectedRevision: removed.revision, caller: .human)
            }
        }
    }

    func testTrashRestorePreservesFieldsAndNeverRestoresGrantsOrOTPLinks() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try CredentialRecord(label: "Synthetic login", category: .login, fields: ["password": "synthetic-password"], tags: ["test"], metadata: ["custom": .string("retained")], storagePolicy: .localOnly).item()
        try access.create(item, caller: .human)
        let otp = try access.importOTP(uri: "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP", label: "Synthetic OTP",
                                       loginID: item.summary.id, storagePolicy: .localOnly, caller: .human)
        try access.grant(Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60)), caller: .human)
        let deleted = try access.moveToTrash(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        XCTAssertTrue(deleted.canRestore)
        XCTAssertFalse(try access.list(.human).contains { $0.id == item.summary.id })
        XCTAssertTrue(try access.searchMetadata("Synthetic login", caller: .human).isEmpty)
        XCTAssertTrue(try access.list(.agent("synthetic")).isEmpty)
        XCTAssertTrue(try access.grants(caller: .human).isEmpty)
        XCTAssertNil(try access.editableRecord(otp.item.summary.id, caller: .human).summary.linkedLoginID)
        XCTAssertEqual(try access.recentlyDeleted(caller: .human).map(\.item.id), [item.summary.id])
        XCTAssertThrowsError(try access.read(item.summary.id, field: "password", caller: .human))
        XCTAssertThrowsError(try access.record(item.summary.id, caller: .human))
        XCTAssertThrowsError(try access.presentation(item.summary.id, reveal: true, caller: .human))
        XCTAssertThrowsError(try access.copyableValue(item.summary.id, field: "password", caller: .human))
        XCTAssertThrowsError(try access.replaceRecord(item.summary.id, record: CredentialRecord(label: "Override", category: .login, fields: ["password": "other"]), caller: .human))
        let bundle = try Codec.decode(RecoveryBundle.self, Codec.encode(access.recoveryBundle(caller: .human)))
        let recovered = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try recovered.restore(bundle, caller: .human)
        XCTAssertEqual(try recovered.recentlyDeleted(caller: .human).map(\.revision), [deleted.revision])
        XCTAssertThrowsError(try access.restoreDeleted(item.summary.id, expectedRevision: "stale", caller: .human))
        _ = try access.restoreDeleted(item.summary.id, expectedRevision: deleted.revision, caller: .human)
        let restored = try access.editableRecord(item.summary.id, caller: .human)
        XCTAssertEqual(restored.fields, item.fields); XCTAssertEqual(restored.tags, item.tags)
        XCTAssertEqual(restored.metadata, item.metadata); XCTAssertEqual(restored.storagePolicy, .localOnly)
        XCTAssertEqual(restored.fieldType("password"), .password)
        XCTAssertTrue(try access.grants(caller: .human).isEmpty)
        XCTAssertTrue(try access.recentlyDeleted(caller: .human).isEmpty)
        XCTAssertThrowsError(try access.read(item.summary.id, field: "password", caller: .agent("synthetic")))
    }

    func testExpiredTrashRemainsExplicitlyPurgeableAndCannotBeForged() throws {
        var time = Date(timeIntervalSince1970: 1_800_000_000)
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { time })
        let item = try SecretItem(label: "Synthetic", category: .secureNote, fields: ["value": "synthetic-note"], now: time)
        try access.create(item, caller: .human)
        let deleted = try access.moveToTrash(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        time = deleted.expiresAt
        XCTAssertFalse(try access.recentlyDeleted(caller: .human)[0].canRestore)
        XCTAssertThrowsError(try access.restoreDeleted(item.summary.id, expectedRevision: deleted.revision, caller: .human)) { XCTAssertEqual($0 as? ChainError, .expired) }
        XCTAssertThrowsError(try access.purgeDeleted(item.summary.id, expectedRevision: "stale", caller: .human))
        XCTAssertThrowsError(try access.recentlyDeleted(caller: .agent("synthetic")))
        let tombstone = try store.read(item.summary.id)
        XCTAssertThrowsError(try access.create(tombstone, caller: .human))
        var forged = tombstone; forged.metadata[TrashRecord.key] = .object(["version": .integer(1)])
        XCTAssertThrowsError(try access.restorePlan(RecoveryBundle(items: [forged]), caller: .human))
        try access.purgeDeleted(item.summary.id, expectedRevision: deleted.revision, caller: .human)
        XCTAssertTrue(try access.recentlyDeleted(caller: .human).isEmpty)
        XCTAssertThrowsError(try store.read(item.summary.id))
    }
}
