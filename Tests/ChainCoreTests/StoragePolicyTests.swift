import XCTest
@testable import ChainCore

final class StoragePolicyTests: XCTestCase {
    func testLocalOnlyIsExplicitVersionedAndPreservedAcrossEditsAndRecovery() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let record = try CredentialRecord(label: "Synthetic local", category: .password, fields: ["password": "synthetic"], storagePolicy: .localOnly)
        XCTAssertEqual(record.version, 4)
        let id = try access.createRecord(record, caller: .human).item.id
        var original = try access.record(id, caller: .human)
        XCTAssertEqual(original.item.storagePolicy, .localOnly)
        XCTAssertEqual(try Codec.decode(SecretItem.self, Codec.encode(original.item)).schemaVersion, 4)
        _ = try access.update(id, fields: ["password": "synthetic-2"], caller: .human)
        original = try access.record(id, caller: .human)
        XCTAssertEqual(original.item.storagePolicy, .localOnly)
        let sync = try CredentialRecord(label: "Synthetic synced", category: .password, fields: ["password": "synthetic-2"])
        XCTAssertThrowsError(try access.replaceRecord(id, record: sync, caller: .human))
        _ = try access.replaceRecord(id, record: sync, expectedRevision: original.revision, allowStoragePolicyChange: true, caller: .human)
        XCTAssertEqual(try access.record(id, caller: .human).item.storagePolicy, .iCloud)
        XCTAssertThrowsError(try access.replaceRecord(id, record: record, expectedRevision: original.revision, caller: .human))
    }
    func testMetadataCannotChooseStorageAndDowngradedSchemaRejectsLocalOnly() throws {
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"], metadata: ["syncWithiCloud": .bool(false)])
        XCTAssertEqual(item.storagePolicy, .iCloud)
        let local = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"], storagePolicy: .localOnly)
        var row = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(local)) as? [String: Any])
        row["schemaVersion"] = 1
        XCTAssertThrowsError(try Codec.decode(SecretItem.self, JSONSerialization.data(withJSONObject: row)))
        XCTAssertThrowsError(try Codec.decode(CredentialRecord.self, Data(#"{"version":1,"label":"Synthetic","category":"api-key","fields":{"value":"synthetic"},"storagePolicy":"localOnly"}"#.utf8)))
    }
}
