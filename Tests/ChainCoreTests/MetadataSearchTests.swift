import XCTest
@testable import ChainCore

final class MetadataSearchTests: XCTestCase {
    func testOwnerFindsUsernameDomainAndTagsButNotProtectedOrURLQueryContent() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic account", category: .password,
            fields: ["password": "synthetic-hidden-password", "username": "synthetic-person", "url": "https://login.example.com/hidden-path?token=hidden-query", "notes": "synthetic-hidden-note"], tags: ["Shared work"])
        try store.insert(item)
        for query in ["synthetic account", "PERSON", "login.example", "shared work"] {
            XCTAssertEqual(try access.searchMetadata(query, caller: .human).map(\.id), [item.summary.id])
        }
        for query in ["hidden-password", "hidden-path", "hidden-query", "hidden-note", "\u{0301}"] {
            XCTAssertTrue(try access.searchMetadata(query, caller: .human).isEmpty)
        }
        let encoded = try Codec.encode(access.searchMetadata("person", caller: .human))
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("synthetic-person"))
        XCTAssertThrowsError(try access.searchMetadata("person", caller: .agent("a")))
        XCTAssertTrue(try access.searchMetadata("person", category: .apiKey, caller: .human).isEmpty)
    }
    func testConcealedUsernameAndWalletFieldsAreNeverSearchCandidates() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        try store.insert(SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic", "username": "hidden-username"], fieldTypes: ["username": .password]))
        try store.insert(SecretItem(label: "Synthetic wallet", category: .walletRecovery, fields: ["value": "hidden-wallet", "username": "hidden-wallet-name"]))
        for query in ["hidden-username", "hidden-wallet", "hidden-wallet-name"] {
            XCTAssertTrue(try access.searchMetadata(query, caller: .human).isEmpty)
        }
        for query in ["", "\n", String(repeating: "a", count: 257)] {
            XCTAssertThrowsError(try access.searchMetadata(query, caller: .human))
        }
    }
    func testSearchCannotReturnAfterAFieldBecomesConcealedDuringCompletionAudit() throws {
        final class ChangingAudit: AuditSink {
            let base = MemoryAudit()
            var completed: (() throws -> Void)?
            func append(_ event: AuditEvent) throws {
                try base.append(event)
                if event.operation == .list && event.outcome == .succeeded { try completed?() }
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        let store = MemoryStore(), audit = ChangingAudit()
        let item = try SecretItem(label: "Synthetic account", category: .password,
            fields: ["password": "synthetic-password", "username": "synthetic-searchable"])
        try store.insert(item)
        audit.completed = {
            var concealed = item; concealed.fieldTypes["username"] = .password
            concealed.summary.revision = UUID(); try store.update(concealed)
        }
        let access = AccessController(store: store, audit: audit)
        XCTAssertThrowsError(try access.searchMetadata("synthetic-searchable", caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try audit.events().last?.outcome, .failed)
        audit.completed = nil
        XCTAssertTrue(try access.searchMetadata("synthetic-searchable", caller: .human).isEmpty)
    }
    func testExplicitSearchCheckpointCancelsBeforeReadAndAfterCompletionAudit() throws {
        final class CancellingAudit: AuditSink {
            let base = MemoryAudit()
            var cancelled = false
            var cancelOnSuccess = false
            func append(_ event: AuditEvent) throws {
                try base.append(event)
                if cancelOnSuccess && event.outcome == .succeeded { cancelled = true }
            }
            func events() throws -> [AuditEvent] { try base.events() }
        }
        let store = MemoryStore(), audit = CancellingAudit()
        try store.insert(SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-hidden"]))
        let access = AccessController(store: store, audit: audit)
        audit.cancelled = true
        let checkpoint = { if audit.cancelled { throw ChainError.cancelled } }
        XCTAssertThrowsError(try access.searchMetadata("Synthetic", caller: .human, checkpoint: checkpoint)) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        audit.cancelled = false; audit.cancelOnSuccess = true
        XCTAssertThrowsError(try access.searchMetadata("Synthetic", caller: .human, checkpoint: checkpoint)) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        XCTAssertEqual(try audit.events().last?.outcome, .failed)
    }
    func testChangedMetadataAbortsSearchRatherThanReturningAStaleResult() throws {
        final class ChangingStore: SecretStore {
            let base = MemoryStore()
            var reads = 0
            func summaries() throws -> [ItemSummary] {
                reads += 1
                if reads == 2 { try base.insert(SecretItem(label: "Concurrent", category: .apiKey, fields: ["value": "synthetic"])) }
                return try base.summaries()
            }
            func read(_ id: UUID) throws -> SecretItem { try base.read(id) }
            func insert(_ item: SecretItem) throws { try base.insert(item) }
            func update(_ item: SecretItem) throws { try base.update(item) }
            func delete(_ id: UUID) throws { try base.delete(id) }
            func grants() throws -> [Grant] { try base.grants() }
            func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
            func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
        }
        let store = ChangingStore()
        try store.insert(SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-hidden"]))
        XCTAssertThrowsError(try AccessController(store: store, audit: MemoryAudit()).searchMetadata("Synthetic", caller: .human)) {
            XCTAssertEqual($0 as? ChainError, .conflict)
        }
    }
}
