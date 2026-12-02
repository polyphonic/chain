import XCTest
@testable import ChainCore

final class VaultTests: XCTestCase {
    func testSetupIsRequiredAndAdoptsExistingRecordsWithoutReplacingIdentity() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let legacy = try SecretItem(label: "Synthetic prior item", category: .apiKey, fields: ["value": "synthetic-old"])
        try store.insert(legacy)
        let vault = OwnedVault(store: store, audit: audit)
        XCTAssertFalse(try vault.status(caller: .human).initialized)
        XCTAssertThrowsError(try vault.access.read(legacy.summary.id, field: "value", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .vaultNotInitialized)
        }
        XCTAssertThrowsError(try vault.initialize(caller: .agent("test"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        let descriptor = try vault.initialize(name: "Synthetic vault", caller: .human)
        XCTAssertEqual(try vault.initialize(name: "Different name", caller: .human), descriptor)
        let reopened = OwnedVault(store: store, audit: audit)
        XCTAssertEqual(try reopened.status(caller: .human).descriptor, descriptor)
        XCTAssertEqual(try reopened.status(caller: .human).itemCount, 1)
        XCTAssertEqual(try reopened.access.read(legacy.summary.id, field: "value", caller: .human), "synthetic-old")
        XCTAssertThrowsError(try reopened.access.read(legacy.summary.id, field: "value", caller: .agent("test")))
        XCTAssertThrowsError(try reopened.status(caller: .agent("test")))
        let receipts = String(decoding: try Codec.encode(audit.events()), as: UTF8.self)
        XCTAssertFalse(receipts.contains("synthetic-old")); XCTAssertFalse(receipts.contains("Synthetic vault"))
    }

    func testUnknownSchemaAndAuditFailureFailClosed() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let descriptor = try VaultDescriptor(name: "Synthetic")
        let data = try Codec.encode(descriptor)
        let future = Data(String(decoding: data, as: UTF8.self).replacingOccurrences(of: "\"schemaVersion\":1", with: "\"schemaVersion\":99").utf8)
        try store.insertVaultDescriptor(Codec.decode(VaultDescriptor.self, future))
        let vault = OwnedVault(store: store, audit: audit)
        XCTAssertThrowsError(try vault.initialize(caller: .human)) { XCTAssertEqual($0 as? ChainError, .unsupported) }
        XCTAssertThrowsError(try vault.access.list(.human)) { XCTAssertEqual($0 as? ChainError, .unsupported) }
        final class Unwritable: AuditSink {
            func append(_ event: AuditEvent) throws { throw ChainError.auditFailure }
            func events() throws -> [AuditEvent] { [] }
        }
        let fresh = MemoryStore(), blocked = OwnedVault(store: fresh, audit: Unwritable())
        XCTAssertThrowsError(try blocked.initialize(caller: .human))
        XCTAssertThrowsError(try fresh.vaultDescriptor()) { XCTAssertEqual($0 as? ChainError, .notFound) }
    }

    func testCryptomatorReferencesAreHumanOnlyAndRejectUnrelatedItems() throws {
        let vault = OwnedVault(store: MemoryStore(), audit: MemoryAudit())
        try vault.initialize(caller: .human)
        let ref = try CryptomatorVault(directory: URL(fileURLWithPath: "/tmp/synthetic vault"), password: "synthetic-passphrase")
        let summary = try vault.access.create(ref.item(label: "Synthetic files"), caller: .human)
        XCTAssertEqual(try vault.access.cryptomatorVault(summary.id, caller: .human).directory, ref.directory)
        XCTAssertThrowsError(try vault.access.cryptomatorVault(summary.id, caller: .agent("test")))
        let grant = try Grant(agent: "test", itemIDs: [summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        XCTAssertThrowsError(try vault.access.grant(grant, caller: .human))
        let unrelated = try SecretItem(label: "Unrelated", category: .apiKey, fields: ["value": "synthetic"])
        try vault.access.create(unrelated, caller: .human)
        XCTAssertThrowsError(try vault.access.cryptomatorVault(unrelated.summary.id, caller: .human))
        for value in ["", "line\nline", "line\rline", "line\r\nline", "line\n\u{301}line", "nul\0byte"] {
            XCTAssertThrowsError(try CryptomatorVault(directory: ref.directory, password: value))
        }
        XCTAssertThrowsError(try CryptomatorVault(directory: URL(fileURLWithPath: "/tmp/synthetic\0suffix"), password: "synthetic"))
        XCTAssertNoThrow(try CryptomatorVault(directory: URL(fileURLWithPath: "/tmp/synthetic%00suffix"), password: "synthetic"))
    }


}
