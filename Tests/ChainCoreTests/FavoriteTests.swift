import XCTest
@testable import ChainCore

final class FavoriteTests: XCTestCase {
    func testOwnerKeyHintsNeverSendAttachmentNamesOrContents() throws {
        for (name, expected) in [("id_ed25519", "keyFile"), ("test.P8", "keyFile"),
                                 ("test.pub", "keyFile"), ("test.gpg", "keyFile"), ("backup.asc", "keyFile"),
                                 (".env.work.gpg", "environment"), ("slides.key", "file"),
                                 ("test.pub.txt", "file"), ("credentials", "file")] {
            let file = try CredentialAttachment(name: name, data: Data("private-fixture".utf8))
            let item = try CredentialRecord(label: "Fixture", category: .secureNote,
                fields: ["value": "fixture", "attachment": file.value()],
                fieldTypes: ["attachment": .attachment]).item()
            let row = try LibraryRow(item)
            XCTAssertEqual(row.collection, expected)
            let json = String(decoding: try Codec.encode(row), as: UTF8.self)
            XCTAssertFalse(json.contains(name))
            XCTAssertFalse(json.contains("private-fixture"))
        }
    }

    func testOwnerKeyFileListSeparatesBackupsFromLinksAndRejectsAgentAccess() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let data = Data("-----BEGIN ENCRYPTED PRIVATE KEY-----\nsynthetic".utf8)
        var ids = Set<UUID>()
        for (name, policy) in [("fixture.key", RecordStoragePolicy.iCloud), ("fixture.asc", .localOnly)] {
            let file = try CredentialAttachment(name: name, data: data)
            let item = try SecretItem(label: "Backup", category: .secureNote,
                fields: ["value": name, "attachment": file.value()], fieldTypes: ["attachment": .attachment],
                metadata: ["chain": .object(["kind": .string("file")])], storagePolicy: policy)
            try store.insert(item)
            ids.insert(item.summary.id)
            XCTAssertEqual(try LibraryRow(item).collection, "keyFile")
        }
        let link = try SecretItem(label: "OpenPGP: fixture", category: .secureNote,
            fields: ["value": "synthetic"], metadata: ["openPGPSignerV1": .object([:])], storagePolicy: .localOnly)
        try store.insert(link)
        XCTAssertEqual(try LibraryRow(link).collection, "signingLink")
        let rows = try access.keyFiles(caller: .human)
        XCTAssertEqual(Set(rows.map(\.id)), ids)
        XCTAssertEqual(Set(rows.map(\.storagePolicy)), [.iCloud, .localOnly])
        let output = String(decoding: try Codec.encode(rows), as: UTF8.self)
        for value in ["fixture", "synthetic", "attachment", data.base64EncodedString()] {
            XCTAssertFalse(output.contains(value))
        }
        XCTAssertThrowsError(try access.keyFiles(caller: .agent("synthetic")))
    }

    func testFavoriteMutationPreservesPayloadCustodyLinksAndUnrelatedMetadata() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let created = Date(timeIntervalSince1970: 100)
        var item = try SecretItem(label: "Synthetic OTP", category: .totp,
            fields: ["value": "JBSWY3DPEHPK3PXP", "account": "synthetic"], tags: ["test"], now: created,
            fieldTypes: ["value": .mfa], metadata: ["chain": .object(["website": .string("synthetic.example"), "favorite": .bool(false)]), "other": .string("preserve")], storagePolicy: .localOnly)
        item.summary.linkedLoginID = UUID()
        try store.insert(item)
        let receipt = try access.setFavorite(true, for: item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        let saved = try store.read(item.summary.id)
        XCTAssertTrue(receipt.favorite); XCTAssertNotEqual(receipt.revision, try RecordRevision.token(item.summary))
        XCTAssertEqual(saved.fields, item.fields); XCTAssertEqual(saved.fieldTypes, item.fieldTypes)
        XCTAssertEqual(saved.tags, item.tags); XCTAssertEqual(saved.summary.createdAt, created)
        XCTAssertEqual(saved.storagePolicy, .localOnly); XCTAssertEqual(saved.summary.linkedLoginID, item.summary.linkedLoginID)
        XCTAssertEqual(saved.metadata["other"], item.metadata["other"])
        XCTAssertEqual(saved.metadata["chain"]?.object?["website"], .string("synthetic.example"))
        XCTAssertEqual(try access.favorites(caller: .human).map(\.item.id), [item.summary.id])
        XCTAssertFalse(String(decoding: try Codec.encode(receipt), as: UTF8.self).contains("JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(try access.setFavorite(true, for: item.summary.id, expectedRevision: receipt.revision, caller: .human).revision, receipt.revision)
        XCTAssertFalse(try access.setFavorite(false, for: item.summary.id, expectedRevision: receipt.revision, caller: .human).favorite)
        XCTAssertTrue(try access.favorites(caller: .human).isEmpty)
    }
    func testStaleEditsAndAgentCallsCannotChangeFavoritesOrGrants() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-secret"])
        try access.create(item, caller: .human)
        let grant = try Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        try access.grant(grant, caller: .human)
        let before = try store.grants()
        let receipt = try access.setFavorite(true, for: item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        XCTAssertThrowsError(try access.setFavorite(false, for: item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human))
        XCTAssertThrowsError(try access.setFavorite(false, for: item.summary.id, expectedRevision: receipt.revision, caller: .agent("synthetic")))
        XCTAssertThrowsError(try access.favorites(caller: .agent("synthetic")))
        XCTAssertThrowsError(try access.favorite(item.summary.id, caller: .agent("synthetic")))
        XCTAssertEqual(try store.grants(), before)
        XCTAssertTrue(try access.favorite(item.summary.id, caller: .human).favorite)
    }
    func testMalformedMetadataIsNotSilentlyOverwrittenAndLegacyRecordsUpgrade() throws {
        for value: JSONValue in [.string("unknown-format"), .object(["favorite": .string("yes")])] {
            let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
            let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"], metadata: ["chain": value])
            try store.insert(item)
            XCTAssertThrowsError(try access.setFavorite(true, for: item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human))
            XCTAssertThrowsError(try access.favorites(caller: .human))
            XCTAssertEqual(try store.read(item.summary.id), item)
        }
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        var legacy = try SecretItem(label: "Legacy", category: .password, fields: ["value": "synthetic-old-password"])
        legacy.summary.revision = nil; try store.insert(legacy)
        let token = try RecordRevision.token(legacy.summary)
        XCTAssertTrue(token.hasPrefix("legacy-"))
        let changed = try access.setFavorite(true, for: legacy.summary.id, expectedRevision: token, caller: .human)
        XCTAssertEqual(try store.read(legacy.summary.id).fields, legacy.fields)
        XCTAssertNotEqual(changed.revision, token)
    }
    func testDeletedAndSystemRecordsAreNotFavorites() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"], metadata: ["chain": .object(["favorite": .bool(true)])])
        try store.insert(item)
        _ = try access.moveToTrash(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        XCTAssertTrue(try access.favorites(caller: .human).isEmpty)
        XCTAssertThrowsError(try access.favorite(item.summary.id, caller: .human))
        XCTAssertThrowsError(try access.setFavorite(false, for: item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human))
        _ = try access.replaceFolders([VaultFolder(name: "Synthetic")], expectedRevision: nil, caller: .human)
        XCTAssertThrowsError(try access.favorite(FolderCatalog.recordID, caller: .human))
        XCTAssertTrue(try access.favorites(caller: .human).isEmpty)
    }
    func testCompletionAuditMutationCannotReturnAStaleFavoriteResult() throws {
        final class ChangingAudit: AuditSink {
            let base = MemoryAudit()
            var change: (() throws -> Void)?
            func append(_ event: AuditEvent) throws {
                try base.append(event)
                if event.operation == .list && event.outcome == .succeeded { try change?() }
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        let store = MemoryStore(), audit = ChangingAudit(), item = try SecretItem(label: "Synthetic", category: .apiKey,
            fields: ["value": "synthetic"], metadata: ["chain": .object(["favorite": .bool(true)])])
        try store.insert(item)
        audit.change = { var changed = item; changed.summary.revision = UUID(); try store.update(changed) }
        let access = AccessController(store: store, audit: audit)
        XCTAssertThrowsError(try access.favorites(caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try audit.events().last?.outcome, .failed)
    }
}
