import XCTest
@testable import ChainCore

final class AutoFillProjectionTests: XCTestCase {
    private final class Store: SecretStore {
        let base = MemoryStore()
        var readCount = 0
        var summariesOverride: [ItemSummary]?
        var afterRead: (() throws -> Void)?
        func summaries() throws -> [ItemSummary] { try summariesOverride ?? base.summaries() }
        func read(_ id: UUID) throws -> SecretItem {
            readCount += 1; let item = try base.read(id)
            let callback = afterRead; afterRead = nil; try callback?()
            return item
        }
        func insert(_ item: SecretItem) throws { try base.insert(item) }
        func update(_ item: SecretItem) throws { try base.update(item) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func grants() throws -> [Grant] { try base.grants() }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    }
    func testChangedRecordsCannotProduceAStaleSuggestionSet() throws {
        let store = Store()
        var item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic", "username": "public-user"])
        try store.insert(item)
        store.afterRead = {
            item.summary.revision = UUID(); item.fields["username"] = "changed-user"
            try store.base.update(item)
        }
        let reader = AutoFillReader(access: AccessController(store: store, audit: MemoryAudit()))
        XCTAssertThrowsError(try reader.identities()) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try reader.identities().first?.username, "changed-user")
    }
    func testOversizedCollectionStopsBeforeReadingCredentials() throws {
        let store = Store(), item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic"])
        try store.insert(item)
        store.summariesOverride = Array(repeating: item.summary, count: 10_001)
        let reader = AutoFillReader(access: AccessController(store: store, audit: MemoryAudit()))
        XCTAssertThrowsError(try reader.identities()) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        XCTAssertEqual(store.readCount, 0)
    }
    func testAggregatePayloadBudgetStopsBeforeReadingWholeCollection() throws {
        let store = Store(), notes = String(repeating: "x", count: 16_384)
        for index in 0..<1024 {
            try store.insert(SecretItem(label: "Synthetic \(index)", category: .password, fields: ["password": "synthetic", "notes": notes]))
        }
        let reader = AutoFillReader(access: AccessController(store: store, audit: MemoryAudit()))
        XCTAssertThrowsError(try reader.identities()) { XCTAssertEqual($0 as? ChainError, .invalidInput) }
        XCTAssertLessThan(store.readCount, 1024)
    }
    func testOriginsPreserveSchemeHostAndPortWithoutChangingSavedURL() throws {
        for (url, origin) in [("http://[::1]:8080/private?token=synthetic#fragment", "http://[::1]:8080"),
                              ("https://example.test/%2F?redirect=https://other.test/#fragment", "https://example.test")] {
            let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
            let id = try access.createRecord(CredentialRecord(label: "Synthetic", category: .password, fields: ["password": "synthetic", "url": url]), caller: .human).item.id
            let reader = AutoFillReader(access: access)
            XCTAssertEqual(try reader.identities().first?.website, origin)
            XCTAssertEqual(try reader.credential(id).website, url)
        }
    }
    func testSuggestionMetadataOmitsProtectedFieldsAndURLSecrets() throws {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let url = "https://example.test:8443/private/synthetic-path?token=synthetic-query#synthetic-fragment"
        let privateRecord = try CredentialRecord(label: "Synthetic private", category: .password,
            fields: ["username": "synthetic-private-user", "password": "synthetic-password", "url": url],
            fieldTypes: ["username": .password, "url": .password])
        let privateID = try access.createRecord(privateRecord, caller: .human).item.id
        let regularID = try access.createRecord(CredentialRecord(label: "Synthetic public", category: .password,
            fields: ["username": "public-user", "password": "synthetic-password", "url": url]), caller: .human).item.id
        let reader = AutoFillReader(access: access), identities = try reader.identities()
        let concealed = try XCTUnwrap(identities.first { $0.id == privateID })
        XCTAssertEqual(concealed.username, ""); XCTAssertNil(concealed.website)
        let regular = try XCTUnwrap(identities.first { $0.id == regularID })
        XCTAssertEqual(regular.username, "public-user"); XCTAssertEqual(regular.website, "https://example.test:8443")
        let output = String(decoding: try Codec.encode(identities), as: UTF8.self)
        for value in ["synthetic-private-user", "synthetic-password", "synthetic-path", "synthetic-query", "synthetic-fragment"] {
            XCTAssertFalse(output.contains(value), "Suggestion metadata disclosed protected bytes")
        }
        // Explicit authenticated credential selection still preserves original bytes.
        XCTAssertEqual(try reader.credential(privateID).username, "synthetic-private-user")
        XCTAssertEqual(try reader.credential(privateID).website, url)
        XCTAssertEqual(try reader.credential(regularID).website, url)
    }
}
