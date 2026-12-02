import XCTest
@testable import ChainCore

final class SchemaBoundaryTests: XCTestCase {
    private func object<T: Encodable>(_ value: T) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(value)) as? [String: Any])
    }
    private func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
    func testUnknownGrantConstraintsCannotBecomeActivePermissions() throws {
        let epoch = Date(timeIntervalSince1970: 1_800_000_000)
        let grant = try Grant(agent: "synthetic", itemIDs: [UUID()], fields: ["value"], expiresAt: epoch.addingTimeInterval(60), now: epoch)
        for key in ["requiresOwnerApproval", "operations", "vaultID", "clientIdentity", "approva\u{006c}\u{200b}"] {
            var row = try object(grant); row[key] = "synthetic-unsupported-policy"
            XCTAssertThrowsError(try Codec.decode(Grant.self, data(row)), "Ignored constraint: \(key)") {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
                XCTAssertFalse(MachineError($0).message.contains("synthetic-unsupported-policy"))
            }
        }
    }
    func testUnknownBackupRecordAndSummaryFieldsAreNotSilentlyDiscarded() throws {
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic"])
        let bundle = try RecoveryBundle(items: [item])
        var root = try object(bundle); root["grants"] = ["synthetic-unsupported-authority"]
        XCTAssertThrowsError(try Codec.decode(RecoveryBundle.self, data(root)))
        var record = try object(item); record["passwordHistory"] = ["synthetic-history"]
        XCTAssertThrowsError(try Codec.decode(SecretItem.self, data(record)))
        var summary = try object(item.summary); summary["deletedAt"] = "2026-01-01T00:00:00Z"
        XCTAssertThrowsError(try Codec.decode(ItemSummary.self, data(summary)))
        record = try object(item); record["summary"] = summary
        root = try object(bundle); root["items"] = [record]
        XCTAssertThrowsError(try Codec.decode(RecoveryBundle.self, data(root)))
    }
    func testAmbiguousGrantScopeAndIssuanceKeysAreRejected() throws {
        let epoch = Date(timeIntervalSince1970: 1_800_000_000)
        let grant = try Grant(agent: "synthetic", itemIDs: [UUID()], fields: ["value"], expiresAt: epoch.addingTimeInterval(60), now: epoch)
        for key in ["itemIDs", "fields"] {
            var row = try object(grant)
            let values = try XCTUnwrap(row[key] as? [String]); row[key] = values + values
            XCTAssertThrowsError(try Codec.decode(Grant.self, data(row)))
        }
        var mixed = try object(grant); mixed["authorizedAt"] = mixed["issuedAt"]
        XCTAssertThrowsError(try Codec.decode(Grant.self, data(mixed)))
    }
    func testSupportedStoredSchemasAndOpaqueMetadataRemainLossless() throws {
        let epoch = Date(timeIntervalSince1970: 1_800_000_000)
        let metadata: [String: JSONValue] = ["app.extension": .object(["unknown-to-core": .string("synthetic"), "requiresOwnerApproval": .bool(true)])]
        let items = try [
            SecretItem(label: "Synthetic v1", category: .password, fields: ["password": " e\u{301} synthetic "], now: epoch),
            SecretItem(label: "Synthetic v2", category: .password, fields: ["password": "synthetic", "username": "hidden"], now: epoch, fieldTypes: ["username": .password]),
            SecretItem(label: "Synthetic v3", category: .password, fields: ["password": "synthetic"], now: epoch, metadata: metadata),
            SecretItem(label: "Synthetic v4", category: .password, fields: ["password": "synthetic"], now: epoch, metadata: metadata, storagePolicy: .localOnly),
        ]
        XCTAssertEqual(items.map(\.schemaVersion), [1, 2, 3, 4])
        let bundle = try RecoveryBundle(items: items, now: epoch), bytes = try Codec.encode(bundle)
        XCTAssertEqual(try Codec.encode(Codec.decode(RecoveryBundle.self, bytes)), bytes)
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        _ = try access.restore(Codec.decode(RecoveryBundle.self, bytes), caller: .human)
        for item in items { XCTAssertEqual(try Codec.encode(access.record(item.summary.id, caller: .human).item), try Codec.encode(item)) }
        XCTAssertTrue(try access.grants(caller: .human).isEmpty, "Opaque app metadata never creates permissions")
        var legacy = try object(items[0]); legacy.removeValue(forKey: "schemaVersion")
        var summary = try XCTUnwrap(legacy["summary"] as? [String: Any]); summary.removeValue(forKey: "revision")
        legacy["summary"] = summary
        let decoded = try Codec.decode(SecretItem.self, data(legacy))
        XCTAssertEqual(decoded.schemaVersion, 1); XCTAssertNil(decoded.summary.revision)
        XCTAssertEqual(Array(decoded.fields["password"]!.utf8), Array(items[0].fields["password"]!.utf8))
    }
    func testLegacyAndCurrentGrantSchemasRemainReadableButUnknownVersionsStayInactive() throws {
        let epoch = Date(timeIntervalSince1970: 1_800_000_000)
        let basic = try Grant(agent: "synthetic", itemIDs: [UUID()], fields: ["value"], expiresAt: epoch.addingTimeInterval(60), now: epoch)
        let standing = try Grant(agent: nil, audience: .anyAgent, lifetime: .untilRevoked, approval: .onUse,
            itemIDs: [UUID()], fields: ["value"], expiresAt: nil, now: epoch)
        for grant in [basic, standing] { XCTAssertEqual(try Codec.decode(Grant.self, Codec.encode(grant)), grant) }
        var legacy = try object(basic)
        for key in ["version", "audience", "lifetime", "approval", "issuedAt"] { legacy.removeValue(forKey: key) }
        XCTAssertFalse(try Codec.decode(Grant.self, data(legacy)).valid(at: epoch))
        var future = try object(standing); future["version"] = 999
        XCTAssertFalse(try Codec.decode(Grant.self, data(future)).valid(at: epoch))
        for (key, count) in [("itemIDs", 101), ("fields", 33)] {
            var row = try object(basic)
            row[key] = (0..<count).map { key == "itemIDs" ? UUID().uuidString : "field\($0)" }
            XCTAssertThrowsError(try Codec.decode(Grant.self, data(row)))
        }
    }
}
