import XCTest
import Security
import ChainCore
import ChainApple

final class KeychainIntegrationTests: XCTestCase {
    func testKeychainIntegrationWhenRequested() throws {
        guard ProcessInfo.processInfo.environment["CHAIN_KEYCHAIN_INTEGRATION"] == "1" else {
            throw XCTSkip("Set CHAIN_KEYCHAIN_INTEGRATION=1 on an unlocked macOS test account")
        }
        let namespace = "com.polyphonic.chain.test." + UUID().uuidString
        let store = KeychainStore(namespace: namespace, storage: .legacy)
        defer {
            // Delete only this test's descriptor, never any user vault.
            SecItemDelete([kSecClass as String: kSecClassGenericPassword,
                           kSecAttrService as String: namespace + ".vault"] as CFDictionary)
        }
        let vault = OwnedVault(store: store, audit: MemoryAudit())
        let identity = try vault.initialize(name: "Synthetic CI vault", caller: .human)
        let item = try SecretItem(label: "Chain synthetic integration test", category: .apiKey, fields: ["value": "synthetic-noncredential"])
        do { try store.insert(item) }
        catch {
            XCTFail("Native Keychain integration failed with OSStatus \(store.lastStatus); no fallback store was used")
            return
        }
        defer { try? store.delete(item.summary.id) }
        XCTAssertEqual(try store.read(item.summary.id).fields, item.fields)
        XCTAssertEqual(try store.summaries().map(\.id), [item.summary.id])
        let grant = try Grant(agent: "test", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        try store.insertGrant(grant)
        defer { try? store.revokeGrant(grant.id) }
        XCTAssertEqual(try store.grants().map(\.id), [grant.id])
        let second = try Grant(agent: "another", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        try store.insertGrant(second)
        defer { try? store.revokeGrant(second.id) }
        let reopened = OwnedVault(store: KeychainStore(namespace: namespace, storage: .legacy), audit: MemoryAudit())
        XCTAssertEqual(try reopened.status(caller: .human).descriptor?.id, identity.id)
        XCTAssertEqual(Set(try reopened.grants().map(\.id)), [grant.id, second.id])
        XCTAssertEqual(try reopened.access.read(item.summary.id, field: "value", caller: .agent("test")), "synthetic-noncredential")
        try reopened.access.revoke(grant.id, caller: .human)
        XCTAssertThrowsError(try reopened.access.read(item.summary.id, field: "value", caller: .agent("test"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        let review = try RecordRevision.token(reopened.access.inspectRecord(item.summary.id, caller: .human).item)
        _ = try reopened.access.update(item.summary.id, fields: ["value": "synthetic-updated"], expectedRevision: review, caller: .human)
        XCTAssertThrowsError(try vault.access.update(item.summary.id, fields: ["value": "stale"], expectedRevision: review, caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        XCTAssertEqual(try store.read(item.summary.id).fields["value"], "synthetic-updated")
        let expected = try store.read(item.summary.id)
        let replacement = try SecretItem(id: item.summary.id, label: "CAS fixture", category: .apiKey, fields: ["value": "synthetic-cas"])
        try store.replace(replacement, matching: expected)
        XCTAssertThrowsError(try store.replace(expected, matching: expected)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertThrowsError(try store.delete(item.summary.id, matching: expected)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try store.read(item.summary.id).fields["value"], "synthetic-cas")
        let login = try LoginCredential(username: "synthetic-user", password: "synthetic-login-password", website: "https://example.com")
        let receipt = try reopened.access.createLogin(login, label: "Synthetic login", caller: .human)
        defer { try? store.delete(receipt.item.id) }
        XCTAssertTrue(receipt.verified)
        XCTAssertTrue(try vault.access.verifyLogin(receipt.item.id, caller: .human).verified)
        XCTAssertEqual(try reopened.access.copyableValue(receipt.item.id, field: "password", caller: .human).value, login.password)
        XCTAssertEqual(try reopened.access.passwordHealth(caller: .human).checked, 1)
        XCTAssertEqual(try vault.access.read(receipt.item.id, field: "username", caller: .human), login.username)
        XCTAssertEqual(try vault.access.read(receipt.item.id, field: "password", caller: .human), login.password)
        let fixtureURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures/password-edit.json")
        struct Contract: Decodable { let original, replacement: String; let invalid: [String] }
        let contract = try JSONDecoder().decode(Contract.self, from: Data(contentsOf: fixtureURL))
        let before = try store.read(receipt.item.id)
        let revision = try RecordRevision.token(before.summary)
        for invalid in contract.invalid {
            XCTAssertThrowsError(try reopened.access.editPassword(receipt.item.id, password: invalid, expectedRevision: revision, caller: .human)) {
                XCTAssertEqual($0 as? ChainError, .invalidInput)
            }
        }
        XCTAssertThrowsError(try reopened.access.editPassword(receipt.item.id, password: contract.original, expectedRevision: revision, caller: .agent("test"))) {
            XCTAssertEqual($0 as? ChainError, .denied)
        }
        let saved = try reopened.access.editPassword(receipt.item.id, password: contract.replacement, expectedRevision: revision, caller: .human)
        XCTAssertNotEqual(try RecordRevision.token(saved), revision)
        XCTAssertThrowsError(try reopened.access.editPassword(receipt.item.id, password: contract.original, expectedRevision: revision, caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
        let after = try KeychainStore(namespace: namespace, storage: .legacy).read(receipt.item.id)
        XCTAssertEqual(try Codec.encode(after.summary), try Codec.encode(saved))
        XCTAssertEqual(after.fields.mapValues { Array($0.utf8) }, before.fields.merging(["password": contract.replacement]) { _, new in new }.mapValues { Array($0.utf8) })
    }
}
