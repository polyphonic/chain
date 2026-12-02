import XCTest
@testable import ChainCore

final class HardeningTests: XCTestCase {
    private let epoch = Date(timeIntervalSince1970: 1_800_000_000)
    func testClockRollbackDoesNotReactivateExpiredGrantInProcess() throws {
        var wall = epoch, uptime = 100.0
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { wall }, uptime: { uptime })
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try access.create(item, caller: .human)
        let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"], expiresAt: wall.addingTimeInterval(10), now: wall)
        try access.grant(grant, caller: .human)
        wall = wall.addingTimeInterval(-3600); uptime += 11
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("a")))
        // A restarted process also rejects grants whose issuance is in its future.
        let restarted = AccessController(store: store, audit: MemoryAudit(), now: { wall })
        XCTAssertThrowsError(try restarted.read(item.summary.id, field: "value", caller: .agent("a")))
    }
    func testMalformedAndLegacyGrantsNeverAuthorize() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit(), now: { self.epoch })
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try store.insert(item)
        let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["value"], expiresAt: epoch.addingTimeInterval(30), now: epoch)
        for key in ["issuedAt", "expiresAt", "fields"] {
            var row = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(grant)) as? [String: Any])
            if key == "issuedAt" { row.removeValue(forKey: key) }
            if key == "expiresAt" { row[key] = "2099-01-01T00:00:00Z" }
            if key == "fields" { row[key] = ["*"] }
            let decoded = try Codec.decode(Grant.self, JSONSerialization.data(withJSONObject: row))
            try store.insertGrant(decoded)
            XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("a")))
            try store.revokeGrant(decoded.id)
        }
    }
    func testRevocationDuringStorageReadPreventsDisclosure() throws {
        final class RacingStore: SecretStore {
            let base = MemoryStore()
            var onRead: (() throws -> Void)?
            func summaries() throws -> [ItemSummary] { try base.summaries() }
            func read(_ id: UUID) throws -> SecretItem { let item = try base.read(id); try onRead?(); return item }
            func insert(_ item: SecretItem) throws { try base.insert(item) }
            func update(_ item: SecretItem) throws { try base.update(item) }
            func delete(_ id: UUID) throws { try base.delete(id) }
            func grants() throws -> [Grant] { try base.grants() }
            func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
            func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
        }
        let store = RacingStore(), audit = MemoryAudit(), access = AccessController(store: store, audit: audit)
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["password": "synthetic-never-output"])
        try access.create(item, caller: .human)
        let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["password"], expiresAt: Date().addingTimeInterval(60))
        try access.grant(grant, caller: .human)
        store.onRead = { try store.revokeGrant(grant.id) }
        XCTAssertThrowsError(try access.read(item.summary.id, field: "password", caller: .agent("a"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        XCTAssertEqual(try audit.events().last?.outcome, .denied)
    }
    func testStoredRecordDecoderValidatesVersionsAndBounds() throws {
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        var row = try XCTUnwrap(JSONSerialization.jsonObject(with: Codec.encode(item)) as? [String: Any])
        row.removeValue(forKey: "schemaVersion")
        XCTAssertEqual(try Codec.decode(SecretItem.self, JSONSerialization.data(withJSONObject: row)).schemaVersion, 1)
        row["schemaVersion"] = 999
        XCTAssertThrowsError(try Codec.decode(SecretItem.self, JSONSerialization.data(withJSONObject: row)))
        row["schemaVersion"] = 1; row["fields"] = ["value": String(repeating: "x", count: 16_385)]
        XCTAssertThrowsError(try Codec.decode(SecretItem.self, JSONSerialization.data(withJSONObject: row)))
    }
    @MainActor func testAuthenticationFailureAndCompletionFailureAreAuditedAndClosed() async throws {
        let audit = MemoryAudit(), access = AccessController(store: MemoryStore(), audit: audit)
        do { try await HumanAuthentication.authorize(access, evaluate: { throw ChainError.authenticationRequired }); XCTFail() }
        catch { XCTAssertEqual(error as? ChainError, .authenticationRequired) }
        XCTAssertEqual(try audit.events().map(\.outcome), [.started, .denied])
        XCTAssertTrue(try audit.events().allSatisfy { $0.operation == .authentication })
        final class FailingCompletion: AuditSink {
            var count = 0
            func append(_ event: AuditEvent) throws { count += 1; if count == 2 { throw ChainError.auditFailure } }
            func events() throws -> [AuditEvent] { [] }
        }
        do { try await HumanAuthentication.authorize(AccessController(store: MemoryStore(), audit: FailingCompletion()), evaluate: {}); XCTFail() }
        catch { XCTAssertEqual(error as? ChainError, .auditFailure) }
    }
    func testAuditQueriesCannotBroadenAgentVisibility() throws {
        let audit = MemoryAudit(), access = AccessController(store: MemoryStore(), audit: audit)
        _ = try access.list(.human); _ = try access.list(.agent("a")); _ = try access.list(.agent("b"))
        let query = try AuditQuery(actor: "human", limit: 1000)
        XCTAssertTrue(try access.events(caller: .agent("a"), query: query).isEmpty)
        XCTAssertThrowsError(try AuditQuery(limit: 10_001))
        XCTAssertThrowsError(try AuditQuery(since: epoch, until: epoch.addingTimeInterval(-1)))
    }
    func testGrantPreviewIsNonMutatingAndRejectsAbsentFields() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["username": "synthetic", "password": "synthetic-secret"])
        try access.create(item, caller: .human)
        let grant = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["username"], expiresAt: Date().addingTimeInterval(60))
        let preview = try access.grantPreview(grant, caller: .human)
        XCTAssertEqual(preview.fields, ["username"]); XCTAssertTrue(try store.grants().isEmpty)
        XCTAssertFalse(String(decoding: try Codec.encode(preview), as: UTF8.self).contains("synthetic-secret"))
        let absent = try Grant(agent: "a", itemIDs: [item.summary.id], fields: ["future-field"], expiresAt: Date().addingTimeInterval(60))
        XCTAssertThrowsError(try access.grant(absent, caller: .human))
        XCTAssertThrowsError(try access.grantPreview(grant, caller: .agent("a")))
    }
    func testAuditReportFindsInterruptedOperationsWithoutReportingItself() throws {
        let audit = MemoryAudit(), access = AccessController(store: MemoryStore(), audit: audit)
        let interrupted = UUID()
        try access.record(.human, .create, .started, item: UUID(), request: interrupted)
        _ = try access.list(.human)
        let report = try access.auditReport(caller: .human)
        XCTAssertEqual(report.incomplete.map(\.requestID), [interrupted])
        XCTAssertEqual(report.eventCount, 3)
        XCTAssertThrowsError(try access.auditReport(caller: .agent("a")))
    }
    func testStructuredRecordsAndDuplicatePolicyPreserveBytes() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let record = try CredentialRecord(label: "Synthetic GitHub", category: .password,
            fields: ["username": "synthetic", "password": "e\u{301}-synthetic"], tags: ["work"])
        let receipt = try access.createRecord(record, caller: .human)
        XCTAssertThrowsError(try access.createRecord(record, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        let next = try CredentialRecord(label: "Renamed", category: .password, fields: ["username": "synthetic", "password": "replacement"], tags: ["new"])
        XCTAssertEqual(try access.replaceRecord(receipt.item.id, record: next, caller: .human).tags, ["new"])
        XCTAssertEqual(try store.read(receipt.item.id).fields["password"], "replacement")
        XCTAssertThrowsError(try access.replaceRecord(receipt.item.id, record: next, caller: .agent("a")))
        XCTAssertThrowsError(try CredentialRecord(label: "Card", category: .creditCard, fields: ["number": "invalid"]))
        XCTAssertThrowsError(try CredentialRecord(label: "Key", category: .apiKey, fields: ["value": "synthetic", "typo": "x"]))
    }
    func testPasswordGenerationUsesBoundedASCIIAlphabet() throws {
        let a = try PasswordGenerator.generate(), b = try PasswordGenerator.generate()
        XCTAssertEqual(a.utf8.count, 24); XCTAssertNotEqual(a, b)
        XCTAssertTrue(a.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") })
        XCTAssertThrowsError(try PasswordGenerator.generate(length: 3))
        XCTAssertThrowsError(try PasswordGenerator.generate(length: 129))
    }
    func testTOTPProfilesAndStrictURIImport() throws {
        let key256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
        let key512 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA"
        let times = [59.0, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]
        for (algorithm, seed, expected) in [
            (TOTP.Algorithm.sha256, key256, ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
            (.sha512, key512, ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"])] {
            for (time, code) in zip(times, expected) {
                XCTAssertEqual(try TOTP.code(base32: seed, time: Date(timeIntervalSince1970: time), digits: 8, algorithm: algorithm), code)
            }
        }
        let uri = "otpauth://totp/Synthetic:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Synthetic&algorithm=SHA1&digits=8&period=30"
        let credential = try TOTPCredential(uri: uri)
        XCTAssertEqual(try credential.code(time: Date(timeIntervalSince1970: 59)), "94287082")
        XCTAssertEqual(credential.issuer, "Synthetic")
        for invalid in [uri + "&secret=OTHER", uri + "&unknown=x", uri.replacingOccurrences(of: "issuer=Synthetic", with: "issuer=Mismatch"), uri.replacingOccurrences(of: "totp/", with: "hotp/")] {
            XCTAssertThrowsError(try TOTPCredential(uri: invalid))
        }
        XCTAssertThrowsError(try TOTP.code(base32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ="))
    }
}
