import XCTest
@testable import ChainCore
@testable import ChainClient
@testable import ChainCLI

final class ChainpassTests: XCTestCase {
    private let login = UUID(), vault = UUID()
    @MainActor func testProjectAdoptionIsSyncedDestinationBoundAndRedacted() async throws {
        for op in Chainpass.Operation.allCases {
            let request = try Chainpass(operation: op, target: op == .basic ? "demo.example.org" : "123456",
                                        vault: vault, item: login, agent: "owner")
            guard [.vercel, .neon, .google].contains(op) else {
                XCTAssertThrowsError(try request.projectRecord(token: "synthetic-private"))
                continue
            }
            for invalid in ["", "a b", "a\nb", "a=b", "{}", String(repeating: "a", count: 4097)] {
                XCTAssertThrowsError(try request.projectRecord(token: invalid))
            }
            let store = MemoryStore(), audit = MemoryAudit()
            let access = AccessController(store: store, audit: audit)
            do {
                _ = try await ChainCLI.adoptProject(request, token: "synthetic-private", access: access) { reason in
                    XCTAssertTrue(reason.contains(request.destination))
                    XCTAssertTrue(reason.contains("iCloud Keychain"))
                    XCTAssertTrue(reason.contains(request.vault.uuidString))
                    XCTAssertFalse(reason.contains("synthetic-private"))
                    throw ChainError.denied
                }
                XCTFail("Denial must prevent saving")
            } catch ChainError.denied {}
            XCTAssertTrue(try store.summaries().isEmpty)
            XCTAssertEqual(try audit.events().map(\.outcome), [.started, .denied])
            let receipt = try await ChainCLI.adoptProject(request, token: "synthetic-private", access: access) { _ in
                XCTAssertTrue(try store.summaries().isEmpty)
            }
            XCTAssertEqual(try store.read(receipt.item.id).storagePolicy, .iCloud)
            XCTAssertTrue(try store.grants().isEmpty)
            XCTAssertFalse(String(decoding: try Codec.encode(receipt), as: UTF8.self).contains("synthetic-private"))
            let item = try store.read(login)
            XCTAssertEqual(item.fields["url"], request.destination)
            XCTAssertEqual(item.fieldType("value"), .password)
            XCTAssertThrowsError(try ChainpassProvider.perform(request, item, check: {}) { task, _ in
                XCTAssertTrue(task.arguments?.contains(request.destination) == true)
                XCTAssertFalse(task.arguments?.joined().contains("synthetic-private") == true)
                return Data("\n401".utf8)
            })
        }
    }

    func testCapacityIncreaseUsesRustStoreAndLeavesBothReceipts() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let db = try RustAuditStore(directory: dir, vaultID: vault, key: Data(repeating: 17, count: 32), create: true)
        XCTAssertEqual(try db.capacity()["limitMiB"], 512)
        try db.increaseCapacity(to: 1024)
        XCTAssertEqual(try db.capacity()["limitMiB"], 1024)
        XCTAssertThrowsError(try db.increaseCapacity(to: 512))
        let receipts = try db.recentReceipts()
        XCTAssertEqual(receipts.count, 2)
        XCTAssertTrue(receipts.allSatisfy { $0.event.operation == .auditRotate && $0.fields == ["capacityMiB:512:1024"] })
    }
    private var request: Chainpass {
        get throws { try Chainpass(operation: .basic, target: "staging.example.org", vault: vault, item: login, agent: "fixture") }
    }
    private func record(_ host: String = "staging.example.org") throws -> SecretItem {
        try LoginCredential(username: "test", password: "synthetic-private", website: "https://\(host)/")
            .item(label: "Staging", id: login)
    }
    private func start(_ server: MCPServer) {
        let hello = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}}"#
        XCTAssertNotNil(server.handle(Data(hello.utf8))?["result"])
        XCTAssertNil(server.handle(Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8)))
    }
    private func call(_ server: MCPServer, _ id: Int = 2) throws -> String {
        let input = #"{"jsonrpc":"2.0","id":\#(id),"method":"tools/call","params":{"name":"chainpass_https_basic","arguments":{}}}"#
        let reply = try XCTUnwrap(server.handle(Data(input.utf8)))
        let result = try XCTUnwrap(reply["result"] as? [String: Any])
        let content = try XCTUnwrap(result["content"] as? [[String: String]])
        return try XCTUnwrap(content.first?["text"])
    }
    func testOneTimeApprovalAndEncryptedReceiptDetails() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let db = try RustAuditStore(directory: dir, vaultID: vault, key: Data(repeating: 17, count: 32), create: true)
        let store = MemoryStore()
        try store.insert(record())
        var prompts = 0, uses = 0, enabled = true
        let access = AccessController(store: store, audit: db)
        let server = try request.server(access: access, policy: {
            if !enabled { throw ChainError.denied }
        }, approve: { review, _ in
            prompts += 1
            XCTAssertTrue(review.contains("https://staging.example.org/"))
            XCTAssertTrue(review.contains("Unverified launcher: fixture"))
            XCTAssertFalse(review.contains("synthetic-private"))
            if prompts == 1 { throw ChainError.authenticationRequired }
        }, execute: { _, _, _ in uses += 1; return .verified })
        start(server)
        XCTAssertEqual(try call(server), "denied")
        XCTAssertEqual(uses, 0)
        XCTAssertEqual(try call(server, 3), #"{"verified":true}"#)
        enabled = false
        XCTAssertThrowsError(try server.validatePendingResponse())
        XCTAssertEqual(try call(server, 4), "denied")
        enabled = true
        XCTAssertEqual(try call(server, 3), "denied")
        XCTAssertEqual(try call(server, 5), #"{"verified":true}"#)
        XCTAssertEqual(try call(server, 6), "rateLimited")
        XCTAssertEqual(prompts, 3)
        XCTAssertEqual(uses, 2)
        XCTAssertTrue(try store.grants().isEmpty)
        let rows = try db.recentReceipts()
        XCTAssertEqual(rows.count, 8)
        XCTAssertEqual(Set(rows.map(\.event.requestID)).count, 4)
        XCTAssertEqual(rows.filter { $0.event.outcome == .denied }.count, 2)
        XCTAssertTrue(rows.allSatisfy { $0.fields == ["chainpass_https_basic"] && $0.event.itemID == login
            && $0.event.actor == "agent:fixture" && $0.event.operation == .authentication && $0.grantID == nil })
        XCTAssertEqual(try access.events(caller: .human, query: AuditQuery(actor: "agent:fixture", limit: 3)).count, 3)
        XCTAssertThrowsError(try access.agentReceipts("fixture", limit: 3, caller: .agent("fixture")))
        XCTAssertThrowsError(try access.agentReceipts("fixture", limit: 101, caller: .human))
        XCTAssertTrue(try access.agentReceipts("other", limit: 3, caller: .human).isEmpty)
        let details = try access.agentReceipts("fixture", limit: 3, caller: .human)
        XCTAssertEqual(details.map(\.id), rows.prefix(3).reversed().map(\.id))
        let json = String(decoding: try Codec.encode(details), as: UTF8.self)
        XCTAssertTrue(json.contains("chainpass_https_basic"))
        XCTAssertFalse(json.contains("synthetic-private"))
        XCTAssertFalse(json.contains("staging.example.org"))
    }
    func testRevocationReplacementAndGrantRaces() throws {
        for race in ["pause", "replace", "grant", "existing", "after"] {
            let store = MemoryStore(), audit = MemoryAudit()
            try store.insert(record())
            var enabled = true, prompts = 0, uses = 0
            let grant = try Grant(agent: "other", itemIDs: [login], fields: ["password"], expiresAt: Date().addingTimeInterval(300))
            if race == "existing" { try store.insertGrant(grant) }
            let server = try request.server(access: AccessController(store: store, audit: audit), policy: {
                if !enabled { throw ChainError.denied }
            }, approve: { _, _ in
                prompts += 1
                if race == "pause" { enabled = false }
                if race == "replace" { try store.update(self.record()) }
                if race == "grant" { try store.insertGrant(grant) }
            }, execute: { _, _, _ in
                uses += 1
                if race == "after" { enabled = false }
                return .verified
            })
            start(server)
            XCTAssertNotEqual(try call(server), #"{"verified":true}"#)
            XCTAssertEqual(prompts, race == "existing" ? 0 : 1)
            XCTAssertEqual(uses, race == "after" ? 1 : 0)
            XCTAssertNotEqual(try audit.events().last?.outcome, .succeeded)
        }
    }
    func testAuditFailureStopsDispatchOrWithholdsResult() throws {
        final class Fault: AuditSink {
            var calls = 0, failAt = 1
            func append(_ event: AuditEvent) throws {
                calls += 1
                if calls == failAt { throw ChainError.auditFailure }
            }
            func events() throws -> [AuditEvent] { [] }
        }
        for step in 1...2 {
            let fault = Fault(), store = MemoryStore()
            fault.failAt = step
            try store.insert(record())
            var uses = 0
            let server = try request.server(access: AccessController(store: store, audit: fault), policy: {},
                approve: { _, _ in }, execute: { _, _, _ in uses += 1; return .verified })
            start(server)
            XCTAssertEqual(try call(server), "auditFailure")
            XCTAssertEqual(uses, step - 1)
        }
    }
    func testStrictTargetsAndNoPasswordBeforeChallenge() throws {
        for host in ["example.org@other.org", "example.org/path", "127.0.0.1", "localhost", "a..com", "a.com:443",
                     "EXAMPLE.org", "a.org\n", "a.org?key", ".example.org", "a.org#test", "bad name.org"] {
            XCTAssertThrowsError(try Chainpass(operation: .basic, target: host, vault: vault, item: login, agent: "fixture"))
        }
        var runs = 0
        for host in ["staging.example.org.evil.test", "staging.example.org"] {
            XCTAssertThrowsError(try ChainpassProvider.perform(request, record(host), check: {}) { task, _ in
                runs += 1
                let pipe = try XCTUnwrap(task.standardInput as? Pipe)
                XCTAssertTrue(try pipe.fileHandleForReading.readToEnd()?.isEmpty ?? true)
                return Data("302\nBasic realm=\"fixture\"".utf8)
            })
        }
        XCTAssertEqual(runs, 1)
    }
    func testNoCrossProviderUseOrResponseReflection() throws {
        let request = try Chainpass(operation: .neon, target: "demo", vault: vault, item: login, agent: "fixture")
        for url in ["https://api.vercel.com/v9/projects/demo", request.destination] {
            let item = try SecretItem(id: login, label: "Fixture", category: .apiKey,
                                      fields: ["value": "synthetic-private", "url": url])
            XCTAssertThrowsError(try ChainpassProvider.perform(request, item, check: {}) { _, _ in
                XCTAssertEqual(url, request.destination)
                return Data("{\"project\":{\"id\":\"synthetic-private\"}}\n200".utf8)
            })
        }
        XCTAssertThrowsError(try Chainpass.Result.awsAccount("synthetic-private").response(for: .aws))
    }
    func testBasicRejectsConcealedUsernamesAndAmbiguousSeparators() throws {
        for (name, kind) in [("synthetic-user", CredentialFieldType.password), ("JBSWY3DPEHPK3PXP", .mfa),
                             ("synthetic:\u{301}user", .plaintext)] {
            let item = try SecretItem(id: login, label: "Synthetic", category: .password,
                                      fields: ["username": name, "password": "synthetic-private", "url": request.destination],
                                      fieldTypes: ["username": kind])
            XCTAssertThrowsError(try ChainpassProvider.perform(request, item, check: {}) { _, _ in
                XCTFail("Unexpected network request")
                return Data()
            })
        }
    }
    func testExpiredGrantAndRevisionRemainBoundAcrossRequests() throws {
        let store = MemoryStore()
        try store.insert(record())
        let now = Date()
        let grant = try Grant(agent: "other", itemIDs: [login], fields: ["username"],
                              expiresAt: now.addingTimeInterval(-60), now: now.addingTimeInterval(-300))
        try store.insertGrant(grant)
        var approvals = 0
        let server = try request.server(access: AccessController(store: store, audit: MemoryAudit()), policy: {},
            approve: { _, _ in approvals += 1 }, execute: { _, _, _ in .verified })
        start(server)
        XCTAssertEqual(try call(server), "denied")
        XCTAssertEqual(approvals, 0)
        try store.revokeGrant(grant.id)
        XCTAssertEqual(try call(server, 3), #"{"verified":true}"#)
        try store.update(record())
        XCTAssertThrowsError(try server.validatePendingResponse())
        XCTAssertEqual(try call(server, 4), "denied")
        XCTAssertEqual(approvals, 1)
    }
    func testInstalledAWSIfRequested() throws {
        guard ProcessInfo.processInfo.environment["CHAIN_TEST_AWS_CLI"] != nil else { throw XCTSkip("Optional AWS CLI signature") }
        try ChainpassProvider.verifyAWS()
    }
}
