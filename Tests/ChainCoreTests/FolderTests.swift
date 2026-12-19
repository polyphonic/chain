import XCTest
@testable import ChainCore
final class FolderTests: XCTestCase {
    func testCatalogSnapshotConditionalReplaceAndAssignment() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let folder = try VaultFolder(name: "Synthetic work")
        XCTAssertEqual(folder.color, "graphite")
        let first = try access.replaceFolders([folder], expectedRevision: nil, caller: .human)
        XCTAssertThrowsError(try access.replaceFolders([folder], expectedRevision: nil, caller: .human))
        let item = try access.createRecord(CredentialRecord(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"]), caller: .human)
        let before = try access.record(item.item.id, caller: .human)
        let moved = try access.assignFolder(folder.id, to: item.item.id, expectedRevision: before.revision, caller: .human)
        XCTAssertEqual(moved.item.metadata[FolderCatalog.itemMetadataKey]?.string, folder.id.uuidString.lowercased())
        XCTAssertThrowsError(try access.assignFolder(nil, to: item.item.id, expectedRevision: before.revision, caller: .human))
        let snapshot = try access.snapshot(caller: .human)
        XCTAssertEqual(snapshot.records.count, 1); XCTAssertEqual(snapshot.folders, [folder])
        XCTAssertEqual(snapshot.folderRevision, first.revision)
        _ = try access.replaceFolders([], expectedRevision: first.revision, caller: .human)
        XCTAssertTrue(try access.folders(caller: .human).folders.isEmpty)
        XCTAssertEqual(try access.record(item.item.id, caller: .human).item.fields["value"], "synthetic")
        XCTAssertThrowsError(try access.assignFolder(folder.id, to: item.item.id, expectedRevision: moved.revision, caller: .human))
        XCTAssertThrowsError(try access.folders(caller: .agent("a")))
    }
    func testCatalogNeverOverwritesUnrelatedRecordOrInvalidCatalog() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let collision = try SecretItem(id: FolderCatalog.recordID, label: "Synthetic collision", category: .secureNote, fields: ["value": "synthetic"])
        try store.insert(collision)
        XCTAssertThrowsError(try access.replaceFolders([], expectedRevision: RecordRevision.token(collision.summary), caller: .human))
        XCTAssertEqual(try store.read(collision.summary.id), collision)
        let folder = try VaultFolder(name: "Synthetic")
        XCTAssertThrowsError(try FolderCatalog.validate([folder, folder]))
        let recoveredID = UUID()
        XCTAssertThrowsError(try access.repairFolders(expectedRevision: "stale", preserveAs: recoveredID, caller: .human))
        XCTAssertThrowsError(try access.repairFolders(expectedRevision: RecordRevision.token(collision.summary), preserveAs: recoveredID, caller: .agent("a")))
        let recovered = try access.repairFolders(expectedRevision: RecordRevision.token(collision.summary), preserveAs: recoveredID, caller: .human)
        XCTAssertEqual(recovered.item.id, recoveredID)
        XCTAssertEqual(try store.read(recoveredID).fields, collision.fields)
        XCTAssertThrowsError(try store.read(FolderCatalog.recordID))
        XCTAssertEqual(try access.snapshot(caller: .human).records.map(\.item.summary.id), [recoveredID])
    }
}
