import XCTest
@testable import ChainCore

final class BackendTests: XCTestCase {
    func testMetadataVersionsAndOldRecordsRoundTripWithoutValuesInReceipts() throws {
        let metadata: [String: JSONValue] = ["chain.app": .object(["favorite": .bool(true), "folderID": .string("synthetic-folder"), "provider": .string("synthetic-provider")])]
        let record = try CredentialRecord(label: "Synthetic", category: .secureNote, fields: ["value": "# Markdown", "notes": "Separate notes"], metadata: metadata)
        XCTAssertEqual(record.version, 3)
        let item = try record.item()
        XCTAssertEqual(item.schemaVersion, 3)
        let decoded = try Codec.decode(SecretItem.self, Codec.encode(item))
        XCTAssertEqual(decoded.metadata, metadata)
        XCTAssertEqual(try Codec.encode(decoded), try Codec.encode(item))
        let receipt = String(decoding: try Codec.encode(RecordReceipt(item)), as: UTF8.self)
        XCTAssertFalse(receipt.contains("synthetic-provider")); XCTAssertFalse(receipt.contains("Separate notes"))
        let legacy = try SecretItem(label: "Old", category: .apiKey, fields: ["value": "synthetic"])
        var raw = try XCTUnwrap(try JSONValue.encoded(legacy).object)
        var summary = try XCTUnwrap(raw["summary"]?.object); summary.removeValue(forKey: "revision"); raw["summary"] = .object(summary)
        let old = try JSONValue.object(raw).decoded(SecretItem.self)
        XCTAssertEqual(old.schemaVersion, 1); XCTAssertNil(old.summary.revision)
        XCTAssertTrue(try RecordRevision.token(old.summary).hasPrefix("legacy-"))
        XCTAssertThrowsError(try CredentialRecord(label: "Big", category: .secureNote, fields: ["value": "x"], metadata: ["blob": .string(String(repeating: "x", count: 16_384))]))
        var deep = JSONValue.null
        for _ in 0..<10 { deep = .array([deep]) }
        XCTAssertThrowsError(try RecordMetadata.validate(["nested": deep]))
    }
    func testConditionalEditsRotateRevisionAndPreserveIDAcrossCategoryChange() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let id = UUID()
        _ = try access.createRecord(CredentialRecord(label: "PIN", category: .password, fields: ["password": "123456"]), id: id, caller: .human)
        let before = try access.record(id, caller: .human)
        let token = try access.changeToken(caller: .human)
        let note = try CredentialRecord(label: "Note", category: .secureNote, fields: ["value": "synthetic"])
        XCTAssertThrowsError(try access.replaceRecord(id, record: note, expectedRevision: before.revision, caller: .human))
        _ = try access.replaceRecord(id, record: note, expectedRevision: before.revision, allowCategoryChange: true, caller: .human)
        let after = try access.record(id, caller: .human)
        XCTAssertEqual(after.item.summary.id, id); XCTAssertEqual(after.item.summary.category, .secureNote)
        XCTAssertNotEqual(before.revision, after.revision); XCTAssertNotEqual(try access.changeToken(caller: .human), token)
        XCTAssertThrowsError(try access.replaceRecord(id, record: note, expectedRevision: before.revision, caller: .human))
        XCTAssertThrowsError(try access.delete(id, expectedRevision: before.revision, caller: .human))
        try access.delete(id, expectedRevision: after.revision, caller: .human)
        XCTAssertTrue(try access.list(.human).isEmpty)
    }
    func testAtomicStoreRejectsAWriterThatWonAfterTheRead() throws {
        let store = MemoryStore()
        let original = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "one"])
        try store.insert(original)
        let next = try SecretItem(id: original.summary.id, label: "Synthetic", category: .apiKey, fields: ["value": "two"])
        try store.replace(next, matching: original)
        XCTAssertThrowsError(try store.replace(original, matching: original))
        XCTAssertThrowsError(try store.delete(original.summary.id, matching: original))
        XCTAssertEqual(try store.read(original.summary.id).fields["value"], "two")
    }
    func testWholeVaultAndMetadataRemainUnavailableToAgentsEvenWithFieldGrant() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let receipt = try access.createRecord(CredentialRecord(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"], metadata: ["secret-context": .string("synthetic")]), caller: .human)
        try access.grant(Grant(agent: "a", itemIDs: [receipt.item.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60)), caller: .human)
        XCTAssertEqual(try access.read(receipt.item.id, field: "value", caller: .agent("a")), "synthetic")
        XCTAssertThrowsError(try access.record(receipt.item.id, caller: .agent("a")))
        XCTAssertThrowsError(try access.snapshot(caller: .agent("a")))
        XCTAssertThrowsError(try access.changeToken(caller: .agent("a")))
        let note = try CredentialRecord(label: "Synthetic", category: .secureNote, fields: ["value": "synthetic"])
        XCTAssertThrowsError(try access.replaceRecord(receipt.item.id, record: note, expectedRevision: RecordRevision.token(receipt.item), allowCategoryChange: true, caller: .human))
    }
    func testOptionalUsernameURLsAutoFillAndSecureNoteNotes() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let url = "http://router.local/login?next=%2Fadmin#login"
        let created = try access.createRecord(CredentialRecord(label: "Router", category: .password, fields: ["password": "123456", "url": url]), caller: .human)
        let reader = AutoFillReader(access: access)
        let identity = try XCTUnwrap(reader.identities().first)
        XCTAssertEqual(identity.username, ""); XCTAssertEqual(identity.website, "http://router.local")
        let credential = try reader.credential(created.item.id)
        XCTAssertEqual(credential.password, "123456"); XCTAssertEqual(credential.website, url)
    }
    func testBrowserAndGenericImportsPreserveValuesAndRejectUnknownColumns() throws {
        let chrome = try CredentialImport(data: Data("name,url,username,password,note\nSynthetic,http://example.test/?next=login,,synthetic,notes\n".utf8), format: .chromeCSV)
        XCTAssertTrue(chrome.invalid.isEmpty); XCTAssertEqual(chrome.records[0].record.fields["username"], "")
        let firefox = try CredentialImport(data: Data("url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://example.test/login,,synthetic,,,guid,0,0,0\n".utf8), format: .firefoxCSV)
        XCTAssertEqual(firefox.records[0].record.label, "example.test")
        let generic = try CredentialImport(data: Data("title,password\nPIN,1234\n".utf8), format: .genericCSV)
        XCTAssertTrue(generic.invalid.isEmpty)
        XCTAssertThrowsError(try CredentialImport(data: Data("title,password,unknown\nPIN,1234,x\n".utf8), format: .genericCSV))
    }
    func testGeneratorsHonorClassesAndWordlistWithoutChangingSecrets() throws {
        for _ in 0..<20 {
            let value = try PasswordGenerator.generate(length: 8, symbols: false, digits: false)
            XCTAssertEqual(value.count, 8); XCTAssertTrue(value.allSatisfy(\.isLetter))
            let pin = try PasswordGenerator.pin(length: 4)
            XCTAssertEqual(pin.count, 4); XCTAssertTrue(pin.allSatisfy(\.isNumber))
        }
        let phrase = try PasswordGenerator.passphrase(separator: " ").split(separator: " ")
        XCTAssertEqual(phrase.count, 6)
        XCTAssertThrowsError(try PasswordGenerator.pin(length: 3))
        XCTAssertThrowsError(try PasswordGenerator.passphrase(words: 5))
        XCTAssertThrowsError(try PasswordGenerator.passphrase(separator: "\n"))
    }
}

extension BackendTests {
    func testSnapshotAndChangeTokenRejectMutationDuringFinalAudit() throws {
        final class ChangingAudit: AuditSink {
            let base = MemoryAudit()
            var operation: AuditOperation = .read
            var change: (() throws -> Void)?
            func append(_ event: AuditEvent) throws {
                try base.append(event)
                if event.operation == operation && event.itemID == nil && event.outcome == .succeeded { try change?() }
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        for operation: AuditOperation in [.read, .list] {
            let store = MemoryStore(), audit = ChangingAudit()
            let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-private"])
            try store.insert(item); audit.operation = operation
            audit.change = { var changed = item; changed.summary.revision = UUID(); try store.update(changed) }
            let access = AccessController(store: store, audit: audit)
            if operation == .read {
                XCTAssertThrowsError(try access.snapshot(caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
            } else {
                XCTAssertThrowsError(try access.changeToken(caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
            }
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
        }
    }
}
