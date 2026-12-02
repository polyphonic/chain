import XCTest
@testable import ChainCore

final class OrganizationConsistencyTests: XCTestCase {
    private final class Store: ConditionalSecretStore, @unchecked Sendable {
        let base = MemoryStore()
        var ambiguous = false, serialize = false
        func wire(_ item: SecretItem) throws -> SecretItem { serialize ? try Codec.decode(SecretItem.self, Codec.encode(item)) : item }
        func summaries() throws -> [ItemSummary] {
            let rows = try base.summaries()
            return ambiguous ? rows + rows : rows
        }
        func read(_ id: UUID) throws -> SecretItem { try base.read(id) }
        func insert(_ item: SecretItem) throws { try base.insert(wire(item)) }
        func update(_ item: SecretItem) throws { try base.update(wire(item)) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func replace(_ item: SecretItem, matching previous: SecretItem) throws { try base.replace(wire(item), matching: previous) }
        func delete(_ id: UUID, matching previous: SecretItem) throws { try base.delete(id, matching: previous) }
        func grants() throws -> [Grant] { try base.grants() }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    }
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var onCompletion: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws {
            try base.append(event)
            if event.outcome == .succeeded { try onCompletion?(event) }
        }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func folderItem() throws -> SecretItem {
        let body = String(decoding: try Codec.encode(FolderCatalog.Payload(version: 1, folders: [VaultFolder(name: "Synthetic")])), as: UTF8.self)
        return try SecretItem(id: FolderCatalog.recordID, label: "Chain folders", category: .secureNote,
            fields: ["value": body], metadata: ["chain.system": .string("folders")])
    }
    private func tombstone() throws -> SecretItem {
        let time = Date(timeIntervalSince1970: 1_800_000_000)
        return try SecretItem(label: "Synthetic deleted", category: .deleted, fields: ["value": "synthetic-retained"], now: time,
            metadata: [TrashRecord.key: .object(["version": .integer(1), "category": .string("secure-note"), "deletedAt": try .encoded(time), "expiresAt": try .encoded(time.addingTimeInterval(30 * 86400))])])
    }
    func testFavoriteWritesAcceptNativeSerializedDatePrecision() throws {
        let store = Store(); store.serialize = true
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try store.insert(item)
        let access = AccessController(store: store, audit: MemoryAudit(), now: { Date(timeIntervalSince1970: 1_900_000_000.125) })
        let changed = try access.setFavorite(true, for: item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human)
        XCTAssertTrue(changed.favorite)
        XCTAssertEqual(try access.favorite(item.summary.id, caller: .human).revision, changed.revision)
        XCTAssertEqual(try access.favorites(caller: .human).map(\.revision), [changed.revision])
        XCTAssertFalse(try access.setFavorite(false, for: item.summary.id, expectedRevision: changed.revision, caller: .human).favorite)
    }
    func testFolderReadAndWritesRejectChangesDuringTheirCompletionReceipt() throws {
        for route in ["read", "missing", "create", "replace", "remove"] {
            for mutation in ["changed", "ambiguous"] {
                let store = Store(), audit = Audit(), item = try folderItem()
                if !["missing", "create"].contains(route) { try store.insert(item) }
                let access = AccessController(store: store, audit: audit)
                audit.onCompletion = { event in
                    guard event.itemID == FolderCatalog.recordID,
                          event.operation == (["read", "missing"].contains(route) ? .read : .update) else { return }
                    var replacement = item; replacement.summary.revision = UUID()
                    if (try? store.base.read(FolderCatalog.recordID)) == nil { try store.base.insert(replacement) }
                    else if mutation == "changed" { try store.base.update(replacement) }
                    if mutation == "ambiguous" { store.ambiguous = true }
                }
                XCTAssertThrowsError(try {
                    if ["read", "missing"].contains(route) { _ = try access.folders(caller: .human) }
                    else {
                        _ = try access.replaceFolders(route == "remove" ? [] : [VaultFolder(name: "Synthetic new")],
                            expectedRevision: route == "create" ? nil : RecordRevision.token(item.summary), caller: .human)
                    }
                }()) { XCTAssertEqual($0 as? ChainError, .conflict, "\(route) / \(mutation)") }
                XCTAssertEqual(try audit.events().last?.outcome, .failed)
            }
        }
    }
    func testFavoriteAndSelectedTrashRejectAmbiguousFinalMetadata() throws {
        for route in ["favorite", "favorite-write", "trash"] {
            let store = Store(), audit = Audit()
            let item = try route == "trash" ? tombstone() : SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
            try store.insert(item)
            let access = AccessController(store: store, audit: audit)
            audit.onCompletion = { _ in store.ambiguous = true }
            XCTAssertThrowsError(try {
                if route == "trash" { _ = try access.inspectDeleted(item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human) }
                else if route == "favorite-write" { _ = try access.setFavorite(true, for: item.summary.id, expectedRevision: RecordRevision.token(item.summary), caller: .human) }
                else { _ = try access.favorite(item.summary.id, caller: .human) }
            }()) { XCTAssertEqual($0 as? ChainError, .conflict, route) }
        }
    }
    func testTrashMetadataListRejectsReplacementAndDeletionAtCompletion() throws {
        for deleted in [false, true] {
            let store = Store(), audit = Audit(), item = try tombstone()
            try store.insert(item)
            audit.onCompletion = { event in
                guard event.operation == .list else { return }
                if deleted { try store.base.delete(item.summary.id) }
                else { var replacement = item; replacement.summary.revision = UUID(); try store.base.update(replacement) }
            }
            XCTAssertThrowsError(try AccessController(store: store, audit: audit).recentlyDeletedSummaries(caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .conflict)
            }
        }
    }
}
