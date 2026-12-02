import XCTest
@testable import ChainCore

final class DisclosureBoundaryTests: XCTestCase {
    private final class Store: SecretStore {
        let base = MemoryStore()
        var listed: (() throws -> Void)?
        var readItem: (() throws -> Void)?
        var queriedGrants: (() throws -> Void)?
        func summaries() throws -> [ItemSummary] { let rows = try base.summaries(); try listed?(); return rows }
        func read(_ id: UUID) throws -> SecretItem { let item = try base.read(id); try readItem?(); return item }
        func insert(_ item: SecretItem) throws { try base.insert(item) }
        func update(_ item: SecretItem) throws { try base.update(item) }
        func delete(_ id: UUID) throws { try base.delete(id) }
        func grants() throws -> [Grant] { let grants = try base.grants(); try queriedGrants?(); return grants }
        func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
        func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
    }
    private final class Audit: AuditSink {
        let base = MemoryAudit()
        var completed: ((AuditEvent) throws -> Void)?
        func append(_ event: AuditEvent) throws { try base.append(event); if event.outcome == .succeeded { try completed?(event) } }
        func events() throws -> [AuditEvent] { try base.events() }
    }
    private func seed(_ store: Store, onUse: Bool = false) throws -> (SecretItem, Grant) {
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic-disclosure"])
        let grant = try Grant(agent: "test", audience: .exact, lifetime: .untilRevoked,
                              approval: onUse ? .onUse : .automatic, itemIDs: [item.summary.id], fields: ["value"], expiresAt: nil)
        try store.insert(item); try store.insertGrant(grant)
        return (item, grant)
    }
    func testHumanDisclosuresRejectChangesBeforeReadDuringReadAndDuringAudit() throws {
        for operation in ["copy", "presentation", "wifi", "totp"] {
            for phase in ["before", "read", "audit", "delete"] {
                let store = Store(), audit = Audit()
                let category: ChainCore.Category = operation == "wifi" ? .wifi : operation == "totp" ? .totp : .apiKey
                let fields = operation == "wifi" ? ["ssid": "Synthetic", "authentication": "WPA", "password": "synthetic-password"] :
                    operation == "totp" ? ["value": "JBSWY3DPEHPK3PXP"] : ["value": "synthetic-original"]
                let item = try SecretItem(label: "Synthetic", category: category, fields: fields)
                try store.insert(item)
                let selected = try RecordRevision.token(item.summary)
                var replacement = item; replacement.summary.revision = UUID()
                replacement.summary.label = "Changed synthetic account"
                var changed = false
                func change() throws {
                    guard !changed else { return }; changed = true
                    if phase == "delete" { try store.delete(item.summary.id) }
                    else { try store.update(replacement) }
                }
                if phase == "before" { try change() }
                if phase == "read" { store.readItem = { try change() } }
                if phase == "audit" || phase == "delete" { audit.completed = { _ in try change() } }
                let access = AccessController(store: store, audit: audit)
                func disclose(_ revision: String?) throws {
                    switch operation {
                    case "copy": _ = try access.copyableValue(item.summary.id, field: "value", expectedRevision: revision, caller: .human)
                    case "presentation": _ = try access.presentation(item.summary.id, reveal: true, expectedRevision: revision, caller: .human)
                    case "wifi": _ = try access.wifi(item.summary.id, expectedRevision: revision, caller: .human)
                    default: _ = try access.totp(item.summary.id, expectedRevision: revision, caller: .human)
                    }
                }
                XCTAssertThrowsError(try disclose(selected)) { XCTAssertEqual($0 as? ChainError, .conflict, "\(operation) / \(phase)") }
                XCTAssertEqual(try audit.events().last?.outcome, .failed)
                if phase != "delete" {
                    // A fresh selection succeeds, including the source-compatible unbound API.
                    XCTAssertNoThrow(try disclose(RecordRevision.token(replacement.summary)))
                    XCTAssertNoThrow(try disclose(nil))
                }
            }
        }
    }
    func testHumanCopyDoesNotReturnAfterCancellationDuringFinalMetadataRead() throws {
        let store = Store(), audit = Audit(), gate = OwnerOperationGate(timeout: 60)
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try store.insert(item)
        store.listed = { gate.invalidate() }
        let access = AccessController(store: store, audit: audit)
        XCTAssertThrowsError(try access.withOperationCheckpoint({ try gate.check() }) {
            try access.copyableValue(item.summary.id, field: "value", expectedRevision: RecordRevision.token(item.summary), caller: .human)
        }) { XCTAssertEqual($0 as? ChainError, .authenticationRequired) }
        XCTAssertEqual(try audit.events().last?.outcome, .failed)
    }
    func testLegacySelectionTokensAndHumanOnlyDisclosureRemainEnforced() throws {
        let store = Store(), audit = Audit()
        var item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        item.summary.revision = nil
        try store.insert(item)
        let access = AccessController(store: store, audit: audit)
        let selected = try RecordRevision.token(item.summary)
        XCTAssertEqual(try access.copyableValue(item.summary.id, field: "value", expectedRevision: selected, caller: .human).value, "synthetic")
        item.summary.label = "Renamed synthetic"; try store.update(item)
        XCTAssertThrowsError(try access.copyableValue(item.summary.id, field: "value", expectedRevision: selected, caller: .human)) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertThrowsError(try access.presentation(item.summary.id, reveal: true, caller: .agent("test"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        XCTAssertThrowsError(try access.copyableValue(item.summary.id, field: "value", caller: .agent("test"))) { XCTAssertEqual($0 as? ChainError, .denied) }
    }
    func testMetadataRevocationDuringStorageCannotBeRescuedByReplacement() throws {
        let store = Store(), audit = Audit(), (_, grant) = try seed(store)
        let replacement = try Grant(agent: "test", audience: .exact, lifetime: .untilRevoked,
                                    itemIDs: grant.itemIDs, fields: grant.fields, expiresAt: nil)
        store.listed = { try store.revokeGrant(grant.id); try store.insertGrant(replacement) }
        let access = AccessController(store: store, audit: audit)
        XCTAssertThrowsError(try access.list(.agent("test"))) { XCTAssertEqual($0 as? ChainError, .denied) }
        XCTAssertEqual(try audit.events().last?.outcome, .denied)
    }
    func testRevocationDuringCompletionReceiptPreventsReadAndListReturn() throws {
        for operation in [AuditOperation.read, .list] {
            let store = Store(), audit = Audit(), (item, grant) = try seed(store)
            audit.completed = { event in if event.operation == operation { try store.revokeGrant(grant.id) } }
            let access = AccessController(store: store, audit: audit)
            XCTAssertThrowsError(try operation == .read
                ? access.read(item.summary.id, field: "value", caller: .agent("test"))
                : String(access.list(.agent("test")).count)) { XCTAssertEqual($0 as? ChainError, .denied) }
            XCTAssertEqual(try audit.events().last?.outcome, .denied)
        }
    }
    func testCancellationBeforeApprovalAndAfterStorageNeverReturnsValue() throws {
        let store = Store(), audit = Audit(), (item, _) = try seed(store, onUse: true)
        var approvals = 0, cancelled = true
        let access = AccessController(store: store, audit: audit, approveAgentAccess: { _ in approvals += 1 })
        let checkpoint = { if cancelled { throw ChainError.cancelled } }
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("test"), checkpoint: checkpoint))
        XCTAssertEqual(approvals, 0)
        cancelled = false; store.readItem = { cancelled = true }
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("test"), checkpoint: checkpoint))
        XCTAssertEqual(approvals, 1)
        XCTAssertFalse(try audit.events().contains { $0.operation == .read && $0.outcome == .succeeded })
    }
    func testApprovalBudgetCountsFailedPromptsAndCannotResetWithClockRollback() throws {
        let store = Store(), (item, _) = try seed(store, onUse: true)
        var time = 100.0, calls = 0
        let access = AccessController(store: store, audit: Audit(), uptime: { time }, approveAgentAccess: { _ in
            calls += 1; throw ChainError.cancelled
        })
        for _ in 0..<5 { XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("test"))) }
        time = 90
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("test"))) { XCTAssertEqual($0 as? ChainError, .rateLimited) }
        XCTAssertEqual(calls, 5)
        time = 161
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("test"))) { XCTAssertEqual($0 as? ChainError, .cancelled) }
        XCTAssertEqual(calls, 6)
    }
    private func call(_ server: MCPServer, _ method: String, _ params: [String: Any] = [:], id: Any? = 1) throws -> [String: Any]? {
        var object: [String: Any] = ["jsonrpc": "2.0", "method": method, "params": params]
        object["id"] = id
        return server.handle(try JSONSerialization.data(withJSONObject: object))
    }
    private func initialize(_ server: MCPServer) throws {
        _ = try call(server, "initialize", ["protocolVersion": "2025-11-25", "clientInfo": ["name": "test", "version": "1"], "capabilities": [:]])
        _ = try call(server, "notifications/initialized", id: nil)
    }
    func testPendingMCPResponseRechecksPermissionAndToolBudgetDoesNotAppendAudit() throws {
        let store = Store(), audit = Audit(), (item, grant) = try seed(store)
        var time = 100.0
        let server = try MCPServer(access: AccessController(store: store, audit: audit), agent: "test", uptime: { time })
        try initialize(server)
        let response = try call(server, "tools/call", ["name": "chain_read", "arguments": ["id": item.summary.id.uuidString, "field": "value"]])
        XCTAssertNil((response?["result"] as? [String: Any])?["isError"])
        try server.validatePendingResponse()
        try store.revokeGrant(grant.id)
        XCTAssertThrowsError(try server.validatePendingResponse()) { XCTAssertEqual($0 as? ChainError, .denied) }
        for _ in 0..<19 { _ = try call(server, "tools/call", ["name": "chain_list"]) }
        let count = try audit.events().count
        time = 90
        let limited = try call(server, "tools/call", ["name": "chain_list"])
        XCTAssertTrue(String(decoding: try JSONSerialization.data(withJSONObject: limited!), as: UTF8.self).contains("rateLimited"))
        XCTAssertEqual(try audit.events().count, count)
        time = 101
        XCTAssertNil((try call(server, "tools/call", ["name": "chain_list"])?["result"] as? [String: Any])?["isError"])
    }
    func testPendingReadRechecksTheOriginalRevisionAndNewRequestsRequireFreshApproval() throws {
        for onUse in [false, true] {
            for mutation in ["replace", "delete"] {
                let store = Store(), audit = Audit(), (item, _) = try seed(store, onUse: onUse)
                var approvals = 0
                let access = AccessController(store: store, audit: audit, approveAgentAccess: { _ in approvals += 1 })
                let server = try MCPServer(access: access, agent: "test")
                try initialize(server)
                let arguments: [String: Any] = ["name": "chain_read", "arguments": ["id": item.summary.id.uuidString, "field": "value"]]
                let response = try call(server, "tools/call", arguments)
                XCTAssertNil((response?["result"] as? [String: Any])?["isError"])
                try server.validatePendingResponse()
                let receipts = try audit.events().count
                if mutation == "delete" { try store.delete(item.summary.id) }
                else {
                    var changed = item; changed.summary.revision = UUID(); changed.fields["value"] = "synthetic-replacement"
                    try store.update(changed)
                }
                XCTAssertThrowsError(try server.validatePendingResponse()) { XCTAssertEqual($0 as? ChainError, .conflict) }
                XCTAssertEqual(try audit.events().count, receipts)
                _ = try call(server, "ping")
                XCTAssertNoThrow(try server.validatePendingResponse())
                if mutation == "replace" {
                    let fresh = try call(server, "tools/call", arguments)
                    XCTAssertNil((fresh?["result"] as? [String: Any])?["isError"])
                    try server.validatePendingResponse()
                    XCTAssertEqual(approvals, onUse ? 2 : 0)
                }
            }
        }
    }
    func testPendingReadChecksPermissionsAfterTheMetadataRead() throws {
        let store = Store(), audit = Audit(), (item, grant) = try seed(store)
        let server = try MCPServer(access: AccessController(store: store, audit: audit), agent: "test")
        try initialize(server)
        _ = try call(server, "tools/call", ["name": "chain_read", "arguments": ["id": item.summary.id.uuidString, "field": "value"]])
        store.listed = { store.listed = nil; try store.revokeGrant(grant.id) }
        XCTAssertThrowsError(try server.validatePendingResponse()) { XCTAssertEqual($0 as? ChainError, .denied) }
    }
    func testRequestIDsAreTypedAndBounded() {
        XCTAssertNotEqual(MCPRequestID(json: "1"), MCPRequestID(json: 1))
        for value: Any in [true, NSNull(), 1.5, 9_007_199_254_740_992 as Int64, String(repeating: "x", count: 257)] {
            XCTAssertNil(MCPRequestID(json: value))
        }
        XCTAssertNotNil(MCPRequestID(json: -9_007_199_254_740_991 as Int64))
        XCTAssertNotNil(MCPRequestID(json: String(repeating: "x", count: 256)))
    }
    func testPagedMetadataIsStableScopedAndRechecksRevocationWithoutReadingSecrets() throws {
        let store = Store(), audit = Audit(), access = AccessController(store: store, audit: audit)
        let ids = ["AAAAAAAA-0000-0000-0000-000000000003", "AAAAAAAA-0000-0000-0000-000000000001", "AAAAAAAA-0000-0000-0000-000000000002"].map { UUID(uuidString: $0)! }
        for id in ids { try store.insert(SecretItem(id: id, label: "Synthetic Café", category: .apiKey, fields: ["value": "synthetic-never-list"])) }
        try store.insert(SecretItem(label: "ungranted-private-label", category: .apiKey, fields: ["value": "synthetic-other-secret"]))
        let grant = try Grant(agent: "test", audience: .exact, lifetime: .untilRevoked, approval: .automatic, itemIDs: Set(ids), fields: ["value"], expiresAt: nil)
        try store.insertGrant(grant)
        var reads = 0; store.readItem = { reads += 1 }
        let server = try MCPServer(access: access, agent: "test"); try initialize(server)
        func page(_ args: [String: Any]) throws -> [String: Any] {
            let result = try XCTUnwrap(try call(server, "tools/call", ["name": "chain_list", "arguments": args])?["result"] as? [String: Any])
            XCTAssertNil(result["isError"])
            let text = try XCTUnwrap((result["content"] as? [[String: Any]])?.first?["text"] as? String)
            XCTAssertFalse(text.contains("synthetic-never-list")); XCTAssertFalse(text.contains("ungranted-private-label"))
            return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        }
        let first = try page(["limit": 2, "search": "café", "category": "api-key"])
        let next = try XCTUnwrap(first["nextCursor"] as? String)
        XCTAssertEqual(next, ids[2].uuidString.lowercased())
        XCTAssertEqual((first["items"] as? [[String: Any]])?.compactMap { $0["id"] as? String }, [ids[1], ids[2]].map(\.uuidString))
        // Deleting the previous last row does not make its public position token invalid.
        try store.delete(ids[2])
        let second = try page(["limit": 2, "cursor": next.uppercased(), "category": "api-key"])
        XCTAssertEqual((second["items"] as? [[String: Any]])?.compactMap { $0["id"] as? String }, [ids[0].uuidString])
        XCTAssertTrue(second["nextCursor"] is NSNull)
        try store.revokeGrant(grant.id)
        XCTAssertThrowsError(try server.validatePendingResponse()) { XCTAssertEqual($0 as? ChainError, .denied) }
        let revoked = try page(["limit": 2, "cursor": next])
        XCTAssertEqual((revoked["items"] as? [Any])?.count, 0)
        XCTAssertEqual(reads, 0)
    }
    func testFieldDiscoveryUsesOnlyActiveGrantScopesWithoutReadingRecordsOrPrompting() throws {
        let store = Store(), audit = Audit()
        var now = Date(timeIntervalSince1970: 1_800_000_000), reads = 0, approvals = 0
        let item = try SecretItem(label: "Synthetic", category: .password, fields: ["value": "synthetic-secret", "username": "synthetic-private-name", "café": "synthetic-other-value"])
        try store.insert(item)
        let onUse = try Grant(agent: "test", audience: .exact, approval: .onUse, itemIDs: [item.summary.id], fields: ["value", "cafe\u{0301}"], expiresAt: now.addingTimeInterval(60), now: now)
        let automatic = try Grant(agent: "test", itemIDs: [item.summary.id], fields: ["value"], expiresAt: now.addingTimeInterval(30), now: now)
        let unrelated = try Grant(agent: "other", itemIDs: [item.summary.id], fields: ["username"], expiresAt: now.addingTimeInterval(60), now: now)
        let expired = try Grant(agent: "test", itemIDs: [item.summary.id], fields: ["expired-private-field"], expiresAt: now.addingTimeInterval(-1), now: now.addingTimeInterval(-60))
        for grant in [onUse, automatic, unrelated, expired] { try store.insertGrant(grant) }
        store.readItem = { reads += 1 }
        let access = AccessController(store: store, audit: audit, now: { now }, uptime: { 0 }, approveAgentAccess: { _ in approvals += 1 })
        let server = try MCPServer(access: access, agent: "test"); try initialize(server)
        func page() throws -> [[String: Any]] {
            let result = try XCTUnwrap(try call(server, "tools/call", ["name": "chain_list", "arguments": ["limit": 1, "includeFields": true]])?["result"] as? [String: Any])
            XCTAssertNil(result["isError"])
            let text = try XCTUnwrap((result["content"] as? [[String: Any]])?.first?["text"] as? String)
            for denied in ["synthetic-secret", "username", "expired-private-field", "synthetic-other-value"] { XCTAssertFalse(text.contains(denied)) }
            let page = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
            return try XCTUnwrap(page["items"] as? [[String: Any]])
        }
        let scopes = try XCTUnwrap(try page().first?["fieldScopes"] as? [[String: Any]])
        XCTAssertEqual(scopes.compactMap { $0["name"] as? String }, ["café", "value"])
        XCTAssertEqual(scopes.compactMap { $0["valueType"] as? String }, ["string", "string"])
        XCTAssertEqual(scopes.compactMap { $0["approval"] as? String }, ["onUse", "automatic"])
        XCTAssertEqual(scopes[1]["expiresAt"] as? String, ISO8601DateFormatter().string(from: now.addingTimeInterval(30)))
        XCTAssertEqual(reads, 0); XCTAssertEqual(approvals, 0)
        now = now.addingTimeInterval(31)
        XCTAssertThrowsError(try server.validatePendingResponse()) { XCTAssertEqual($0 as? ChainError, .denied) }
        let refreshed = try XCTUnwrap(try page().first?["fieldScopes"] as? [[String: Any]])
        XCTAssertEqual(refreshed.compactMap { $0["approval"] as? String }, ["onUse", "onUse"])
        // A descriptor describes the grant's wire scope, never bypasses a changed field type.
        let changed = try SecretItem(id: item.summary.id, label: "Synthetic", category: .password,
                                     fields: ["value": "JBSWY3DPEHPK3PXP"], fieldTypes: ["value": .mfa])
        try store.update(changed)
        let denied = try XCTUnwrap(try call(server, "tools/call", ["name": "chain_read", "arguments": ["id": item.summary.id.uuidString, "field": "value"]])?["result"] as? [String: Any])
        XCTAssertEqual(denied["isError"] as? Bool, true)
        XCTAssertEqual(((denied["structuredContent"] as? [String: Any])?["error"] as? [String: Any])?["retry"] as? String, "ownerReview")
        now = now.addingTimeInterval(30)
        XCTAssertTrue(try page().isEmpty)
        XCTAssertEqual(reads, 1); XCTAssertEqual(approvals, 1)
    }
    func testFieldDiscoveryPreservesReadableSpellingWhenNormalizationWouldExpandIt() throws {
        let name = String(repeating: "\u{0344}", count: 32)
        XCTAssertEqual(name.utf8.count, 64)
        XCTAssertGreaterThan(name.precomposedStringWithCanonicalMapping.utf8.count, 64)
        let store = Store(), item = try SecretItem(label: "Synthetic", category: .apiKey, fields: [name: "synthetic-value"])
        try store.insert(item)
        try store.insertGrant(Grant(agent: "test", audience: .exact, lifetime: .untilRevoked, itemIDs: [item.summary.id], fields: [name], expiresAt: nil))
        let server = try MCPServer(access: AccessController(store: store, audit: Audit()), agent: "test"); try initialize(server)
        let result = try XCTUnwrap(try call(server, "tools/call", ["name": "chain_list", "arguments": ["limit": 1, "includeFields": true]])?["result"] as? [String: Any])
        let text = try XCTUnwrap((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        let page = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let scopes = try XCTUnwrap((page["items"] as? [[String: Any]])?.first?["fieldScopes"] as? [[String: Any]])
        let discovered = try XCTUnwrap(scopes.first?["name"] as? String)
        XCTAssertEqual(Array(discovered.utf8), Array(name.utf8))
        let read = try call(server, "tools/call", ["name": "chain_read", "arguments": ["id": item.summary.id.uuidString, "field": discovered]])
        XCTAssertNil((read?["result"] as? [String: Any])?["isError"])
    }
    func testFieldDiscoveryRefusesOversizedScopeWithoutDisclosingPartialNames() throws {
        let store = Store(), (item, _) = try seed(store)
        try store.insertGrant(Grant(agent: "test", audience: .exact, lifetime: .untilRevoked,
            itemIDs: [item.summary.id], fields: Set((0..<32).map { "synthetic-scope-\($0)" }), expiresAt: nil))
        var reads = 0; store.readItem = { reads += 1 }
        let server = try MCPServer(access: AccessController(store: store, audit: Audit()), agent: "test"); try initialize(server)
        let result = try XCTUnwrap(try call(server, "tools/call", ["name": "chain_list", "arguments": ["limit": 1, "includeFields": true]])?["result"] as? [String: Any])
        XCTAssertEqual(result["isError"] as? Bool, true)
        XCTAssertFalse(String(decoding: try JSONSerialization.data(withJSONObject: result), as: UTF8.self).contains("synthetic-scope"))
        XCTAssertEqual(reads, 0)
    }
    func testRequestIDsKeepCanonicalUnicodeSpellingsDistinct() throws {
        let composed = try XCTUnwrap(MCPRequestID(json: "request-é"))
        let decomposed = try XCTUnwrap(MCPRequestID(json: "request-e\u{0301}"))
        XCTAssertNotEqual(composed, decomposed)
        XCTAssertEqual(composed, MCPRequestID(json: "request-é"))
        XCTAssertEqual(Set([composed, decomposed, .number(1), .text("1")]).count, 4)
        var pending = [composed: "first", decomposed: "second"]
        XCTAssertEqual(pending.removeValue(forKey: decomposed), "second")
        XCTAssertEqual(pending[composed], "first")
        let escaped = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(#"{"id":"request-\u00e9"}"#.utf8)) as? [String: Any])
        XCTAssertEqual(composed, MCPRequestID(json: try XCTUnwrap(escaped["id"])))
    }
    func testExpiryDuringPermissionLookupIsCheckedUsingTheReturnTime() throws {
        let store = Store()
        var wall = Date()
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "synthetic"])
        try store.insert(item)
        try store.insertGrant(Grant(agent: "test", itemIDs: [item.summary.id], fields: ["value"], expiresAt: wall.addingTimeInterval(1), now: wall))
        let access = AccessController(store: store, audit: MemoryAudit(), now: { wall })
        store.queriedGrants = { wall = wall.addingTimeInterval(2) }
        XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("test"))) { XCTAssertEqual($0 as? ChainError, .denied) }
    }
    func testOnUseApprovalRejectsRecordChangesDuringPromptStorageAndCompletion() throws {
        for phase in ["approval", "read", "audit"] {
            let store = Store(), audit = Audit(), (item, _) = try seed(store, onUse: true)
            let replacement = try SecretItem(id: item.summary.id, label: "Different synthetic account", category: .apiKey,
                fields: ["value": "synthetic-replacement"], now: item.summary.createdAt)
            var changed = false, approvals = 0
            func change() throws { if !changed { changed = true; try store.update(replacement) } }
            if phase == "read" { store.readItem = { try change() } }
            if phase == "audit" { audit.completed = { if $0.operation == .read { try change() } } }
            let access = AccessController(store: store, audit: audit, approveAgentAccess: { request in
                approvals += 1
                XCTAssertEqual(request.item.label, approvals == 1 ? item.summary.label : replacement.summary.label)
                if phase == "approval" { try change() }
            })
            XCTAssertThrowsError(try access.read(item.summary.id, field: "value", caller: .agent("test"))) {
                XCTAssertEqual($0 as? ChainError, .conflict, phase)
            }
            XCTAssertEqual(try audit.events().last?.outcome, .failed)
            XCTAssertEqual(try access.read(item.summary.id, field: "value", caller: .agent("test")), "synthetic-replacement")
            XCTAssertEqual(approvals, 2)
        }
    }
}
