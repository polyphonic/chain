import XCTest
@testable import ChainCore

final class RecoveryTests: XCTestCase {
    func testCloudBundleSkipsDeviceOnlyReadsAndLeavesManualBackupIntact() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let access = AccessController(store: store, audit: audit)
        let local = try SecretItem(label: "Synthetic local", category: .secureNote, fields: ["value": "fixture"], storagePolicy: .localOnly)
        let cached: JSONValue = .object(["allowedAgents": .array([.string("fixture-agent")]), "isEnabled": .bool(true),
                                         "variableName": .string("FIXTURE_TOKEN")])
        let synced = try SecretItem(label: "Synthetic eligible", category: .secureNote, fields: ["value": "fixture"],
                                    metadata: ["chain.app": .object(["kind": .string("note"), "agentAccess": cached])])
        try store.insert(local)
        try store.insert(synced)
        XCTAssertThrowsError(try access.cloudRecoveryBundle(caller: .agent("fixture")))
        let copy = try access.cloudRecoveryBundle(caller: .human)
        XCTAssertEqual(copy.items.map(\.summary.id), [synced.summary.id])
        XCTAssertEqual(copy.items.first?.metadata["chain.app"]?.object?["agentAccess"], .object(["variableName": .string("FIXTURE_TOKEN")]))
        XCTAssertFalse(try audit.events().contains { $0.itemID == local.summary.id })
        XCTAssertEqual(try access.recoveryBundle(caller: .human).items.count, 2)
        XCTAssertEqual(try store.read(synced.summary.id).metadata["chain.app"]?.object?["agentAccess"], cached)
        let destination = MemoryStore(), restore = AccessController(store: destination, audit: MemoryAudit())
        let wire = try Codec.decode(RecoveryBundle.self, Codec.encode(copy))
        XCTAssertEqual(try restore.restoreCloudCopy(wire, caller: .human).insert, [synced.summary.id])
        XCTAssertEqual(try restore.restoreCloudCopy(wire, caller: .human).unchanged, [synced.summary.id])
        XCTAssertThrowsError(try restore.restoreCloudCopy(access.recoveryBundle(caller: .human), caller: .human))
        XCTAssertTrue(try destination.grants().isEmpty)
    }
    func testBackupRejectsRecordChangesDuringCollection() throws {
        final class RacingStore: SecretStore {
            let base = MemoryStore()
            var readCount = 0
            var onRead: (() throws -> Void)?
            func summaries() throws -> [ItemSummary] { try base.summaries() }
            func read(_ id: UUID) throws -> SecretItem {
                readCount += 1
                let item = try base.read(id), action = onRead; onRead = nil
                try action?(); return item
            }
            func insert(_ item: SecretItem) throws { try base.insert(item) }
            func update(_ item: SecretItem) throws { try base.update(item) }
            func delete(_ id: UUID) throws { try base.delete(id) }
            func grants() throws -> [Grant] { try base.grants() }
            func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
            func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
        }
        for mutation in 0..<3 {
            let store = RacingStore(), access = AccessController(store: store, audit: MemoryAudit())
            let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic"])
            try store.insert(item)
            store.onRead = {
                switch mutation {
                case 0: try store.insert(SecretItem(label: "New synthetic", category: .apiKey, fields: ["value": "synthetic"]))
                case 1: try store.delete(item.summary.id)
                default:
                    var changed = item; changed.summary.label = "Changed synthetic"
                    try store.update(changed)
                }
            }
            XCTAssertThrowsError(try access.recoveryBundle(caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .conflict)
            }
            XCTAssertNoThrow(try access.recoveryBundle(caller: .human))
        }
        let large = RacingStore()
        let fields = Dictionary(uniqueKeysWithValues: (0..<32).map { ("field\($0)", String(repeating: "x", count: 16_384)) })
        for number in 0..<100 {
            try large.insert(SecretItem(label: "Synthetic \(number)", category: .secureNote, fields: fields))
        }
        XCTAssertThrowsError(try AccessController(store: large, audit: MemoryAudit()).recoveryBundle(caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .invalidInput)
        }
        XCTAssertLessThan(large.readCount, 34, "Stop collecting at the archive budget, before reading the whole vault")
    }
    func testRestoreIsPreviewedIdempotentByteExactAndExcludesGrants() throws {
        let source = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["username": "synthetic", "password": "e\u{301}"], tags: ["work"])
        try source.create(item, caller: .human)
        let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
        try source.grant(grant, caller: .human)
        let bundle = try Codec.decode(RecoveryBundle.self, Codec.encode(source.recoveryBundle(caller: .human)))
        let store = MemoryStore(), target = AccessController(store: store, audit: MemoryAudit())
        XCTAssertEqual(try target.restorePlan(bundle, caller: .human).insert, [item.summary.id])
        XCTAssertTrue(try store.summaries().isEmpty)
        _ = try target.restore(bundle, caller: .human)
        XCTAssertTrue(try target.restorePlan(bundle, caller: .human).insert.isEmpty)
        XCTAssertEqual(try target.restorePlan(bundle, caller: .human).unchanged, [item.summary.id])
        XCTAssertTrue(try store.grants().isEmpty)
        XCTAssertThrowsError(try target.read(item.summary.id, field: "password", caller: .agent("a")))
        XCTAssertEqual(Array(try store.read(item.summary.id).fields["password"]!.utf8), Array("e\u{301}".utf8))
        _ = try target.update(item.summary.id, fields: ["password": "\u{e9}"], caller: .human)
        XCTAssertEqual(try target.restorePlan(bundle, caller: .human).conflicts, [item.summary.id])
        XCTAssertThrowsError(try target.restore(bundle, caller: .human))
        XCTAssertThrowsError(try source.recoveryBundle(caller: .agent("a")))
        XCTAssertThrowsError(try source.restore(bundle, caller: .agent("a")))
    }
    func testRestoreRefusesExistingGrantsAndDuplicateOrUnknownSchemas() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try store.insert(item)
        let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        try store.insertGrant(grant)
        let bundle = try RecoveryBundle(items: [item])
        XCTAssertFalse(try access.restorePlan(bundle, caller: .human).canApply)
        XCTAssertThrowsError(try access.restore(bundle, caller: .human))
        XCTAssertThrowsError(try RecoveryBundle(items: [item, item]))
        var row = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(bundle)) as? [String: Any])
        row["version"] = 2
        let unknown = try Codec.decode(RecoveryBundle.self, JSONSerialization.data(withJSONObject: row))
        XCTAssertThrowsError(try access.restorePlan(unknown, caller: .human))
    }
}
