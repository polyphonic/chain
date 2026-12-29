import XCTest
@testable import ChainCore

final class MCPTests: XCTestCase {
    func testGlobalPauseAppliesToExistingSessionAndPendingDisclosures() throws {
        var enabled = true
        let store = MemoryStore()
        let access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Synthetic", category: .apiKey, fields: ["value": "fixture"])
        try store.insert(item)
        try store.insertGrant(Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(300)))
        let server = try MCPServer(accessResult: .success(access), agent: "synthetic", requireAgentAccess: {
            if !enabled { throw ChainError.denied }
        })
        _ = try request(server, "initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "test", "version": "1"]])
        _ = try request(server, "notifications/initialized", id: nil)
        for (tool, args) in [("chain_list", [:]), ("chain_read", ["id": item.summary.id.uuidString, "field": "value"]), ("chain_audit", [:])] {
            let params: [String: Any] = ["name": tool, "arguments": args]
            let allowed = try XCTUnwrap(try request(server, "tools/call", params)?["result"] as? [String: Any])
            XCTAssertNotEqual(allowed["isError"] as? Bool, true)
            enabled = false
            XCTAssertThrowsError(try server.validatePendingResponse())
            let paused = try XCTUnwrap(try request(server, "tools/call", params)?["result"] as? [String: Any])
            XCTAssertEqual((paused["content"] as? [[String: Any]])?.first?["text"] as? String, "denied")
            enabled = true
        }
        XCTAssertEqual(try store.grants().count, 1)
    }
    func testOversizedProtocolIdentifiersFailWithoutNormalizingValues() throws {
        let long = String(repeating: "\u{0315}", count: 100_000) + String(repeating: "\u{0300}", count: 100_000)
        let audit = MemoryAudit(), server = try MCPServer(access: AccessController(store: MemoryStore(), audit: audit), agent: "synthetic")
        let initReply = try request(server, "initialize", ["protocolVersion": "2025-11-25" + long, "capabilities": [:], "clientInfo": ["name": "synthetic", "version": "1"]])
        XCTAssertEqual((initReply?["result"] as? [String: Any])?["protocolVersion"] as? String, "2025-11-25")
        _ = try request(server, "notifications/initialized", id: nil)
        for (field, value, code) in [("method", "ping" + long, -32601), ("jsonrpc", "2.0" + long, -32600), ("id", "request" + long, -32600)] {
            var frame: [String: Any] = ["jsonrpc": "2.0", "id": 7, "method": "ping"]
            frame[field] = value
            let reply = server.handle(try JSONSerialization.data(withJSONObject: frame))
            XCTAssertEqual((reply?["error"] as? [String: Any])?["code"] as? Int, code)
        }
        XCTAssertEqual((try request(server, "tools/call", ["name": "chain_read" + long, "arguments": [:]])?["error"] as? [String: Any])?["code"] as? Int, -32602)
        let reply = try request(server, "tools/call", ["name": "chain_list", "arguments": ["category": "login" + long]])
        XCTAssertEqual((reply?["result"] as? [String: Any])?["isError"] as? Bool, true)
        XCTAssertTrue(try audit.events().isEmpty)
    }

    func testMalformedUnusedJSONCannotInitializeSessionOrReachTools() throws {
        let audit = MemoryAudit(), server = try MCPServer(access: AccessController(store: MemoryStore(), audit: audit), agent: "synthetic")
        _ = try request(server, "initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "synthetic", "version": "1"]])
        for value in [#""\ud800""#, #""\udfff""#, "1e999", "-1e309", "-1e999", #"["\ud800"]"#] {
            let notification = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{\"unused\":\(value)}}"
            XCTAssertEqual((server.handle(Data(notification.utf8))?["error"] as? [String: Any])?["code"] as? Int, -32700)
            XCTAssertEqual((try request(server, "tools/list")?["error"] as? [String: Any])?["message"] as? String, "Initialize first")
            let ping = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"params\":{\"unused\":\(value)}}"
            XCTAssertEqual((server.handle(Data(ping.utf8))?["error"] as? [String: Any])?["code"] as? Int, -32700)
        }
        let valid = #"{"jsonrpc":"2.0","id":7,"method":"ping","params":{"valid":"\ud83d\ude00","finite":1e308}}"#
        XCTAssertNotNil(server.handle(Data(valid.utf8))?["result"])
        XCTAssertTrue(try audit.events().isEmpty)
    }

    func testPublishedCapabilityMatrixMatchesDiscoveryAndOwnerOperationDenials() throws {
        let store = MemoryStore(), audit = MemoryAudit()
        let server = try MCPServer(access: AccessController(store: store, audit: audit), agent: "synthetic")
        _ = try request(server, "initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "synthetic", "version": "1"]])
        _ = try request(server, "notifications/initialized", id: nil)
        let result = try XCTUnwrap(try request(server, "tools/list")?["result"] as? [String: Any])
        let tools = try XCTUnwrap(result["tools"] as? [[String: Any]])
        XCTAssertEqual(Set(tools.compactMap { $0["name"] as? String }), ["chain_list", "chain_read", "chain_audit"])
        let properties: [String: Set<String>] = ["chain_list": ["search", "category", "limit", "cursor", "includeFields"], "chain_read": ["id", "field"], "chain_audit": []]
        for tool in tools {
            XCTAssertEqual(tool["annotations"] as? [String: Bool], ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false])
            XCTAssertTrue((tool["description"] as? String)?.contains("receipt") == true)
            let name = try XCTUnwrap(tool["name"] as? String), schema = try XCTUnwrap(tool["inputSchema"] as? [String: Any])
            XCTAssertEqual(schema["additionalProperties"] as? Bool, false)
            XCTAssertEqual(Set((schema["properties"] as? [String: Any] ?? [:]).keys), properties[name])
        }
        for operation in OwnerProtocol.methods.sorted() where !["initialize", "capabilities"].contains(operation) {
            XCTAssertEqual((try request(server, "tools/call", ["name": operation])?["error"] as? [String: Any])?["code"] as? Int, -32602)
            XCTAssertEqual((try request(server, operation)?["error"] as? [String: Any])?["code"] as? Int, -32601)
            XCTAssertNil(try request(server, "tools/call", ["name": operation], id: nil))
        }
        for name in ["chain_create", "chain_update", "chain_delete", "chain_generate", "chain_totp", "chain_passkey", "backup", "restore", "shell"] {
            XCTAssertEqual((try request(server, "tools/call", ["name": name])?["error"] as? [String: Any])?["code"] as? Int, -32602)
        }
        XCTAssertTrue(try store.summaries().isEmpty); XCTAssertTrue(try store.grants().isEmpty)
        XCTAssertTrue(try audit.events().isEmpty)
    }
    func testCapabilityMatrixEnforcesCategoryAndFieldBoundariesEvenWithStoredGrants() throws {
        for category in Category.allCases {
            for type in CredentialFieldType.allCases {
                let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
                let value: String
                switch type {
                case .mfa: value = "JBSWY3DPEHPK3PXP"
                case .attachment: value = try CredentialAttachment(name: "synthetic.txt", data: Data("synthetic".utf8)).value()
                case .number: value = "123"
                default: value = "synthetic"
                }
                var item = try SecretItem(label: "Synthetic", category: category == .archived ? .login : category,
                                          fields: ["custom": value], fieldTypes: ["custom": type])
                if category == .archived {
                    let revision = try XCTUnwrap(item.summary.revision).uuidString.lowercased()
                    item = try RustRecord.transition("archive", item, expected: revision, now: .now)
                    XCTAssertEqual(item.summary.category, .archived)
                }
                try store.insert(item)
                let grant = try Grant(agent: "synthetic", itemIDs: [item.summary.id], fields: ["custom"], expiresAt: Date().addingTimeInterval(60))
                let allowed = [.login, .secret, .apiKey, .secureNote, .wifi].contains(category) && [.plaintext, .password, .number].contains(type)
                if allowed { XCTAssertNoThrow(try access.grantPreview(grant, caller: .human)) }
                else { XCTAssertThrowsError(try access.grantPreview(grant, caller: .human)) }
                // A malformed/foreign writer cannot turn a forbidden stored scope into authority.
                try store.insertGrant(grant)
                if allowed { XCTAssertEqual(try access.read(item.summary.id, field: "custom", caller: .agent("synthetic")), value) }
                else { XCTAssertThrowsError(try access.read(item.summary.id, field: "custom", caller: .agent("synthetic"))) }
                XCTAssertThrowsError(try access.read(item.summary.id, field: "custom", caller: .agent("unrelated")))
            }
        }
    }
    func testToolErrorGuidancePreservesCodesAndNeverEchoesDependencyDiagnostics() throws {
        struct DependencyError: Error, CustomStringConvertible { var description: String { "synthetic-private-diagnostic" } }
        let cases: [(any Error, String, String)] = [(ChainError.denied, "denied", "ownerReview"),
            (ChainError.expired, "expired", "ownerReview"), (ChainError.authenticationRequired, "authenticationRequired", "ownerAuthentication"),
            (ChainError.rateLimited, "rateLimited", "backoff"), (ChainError.conflict, "conflict", "refresh"),
            (ChainError.invalidInput, "invalidInput", "correctInput"), (ChainError.cancelled, "cancelled", "explicitRequest"),
            (DependencyError(), "operationFailed", "ownerReview")]
        for (error, code, retry) in cases {
            let audit = MemoryAudit(), server = try MCPServer(access: AccessController(store: MemoryStore(), audit: audit), agent: "synthetic")
            _ = try request(server, "initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "test", "version": "1"]])
            _ = try request(server, "notifications/initialized", id: nil)
            let frame = #"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"chain_list"}}"#
            let result = try XCTUnwrap(server.handle(Data(frame.utf8), checkpoint: { throw error })?["result"] as? [String: Any])
            XCTAssertEqual((result["content"] as? [[String: Any]])?.first?["text"] as? String, code)
            let guidance = try XCTUnwrap((result["structuredContent"] as? [String: Any])?["error"] as? [String: Any])
            XCTAssertEqual(guidance["code"] as? String, code); XCTAssertEqual(guidance["retry"] as? String, retry)
            XCTAssertEqual(guidance["retryAfterSeconds"] as? Int, code == "rateLimited" ? 60 : nil)
            XCTAssertFalse(String(decoding: try JSONSerialization.data(withJSONObject: result), as: UTF8.self).contains("synthetic-private-diagnostic"))
            XCTAssertTrue(try audit.events().isEmpty)
        }
    }
    func request(_ server: MCPServer, _ method: String, _ params: [String: Any] = [:], id: Int? = 1) throws -> [String: Any]? {
        var input: [String: Any] = ["jsonrpc": "2.0", "method": method, "params": params]
        if let id { input["id"] = id }
        return server.handle(try JSONSerialization.data(withJSONObject: input))
    }
    func testInvalidPaginationDoesNotAppendAuditAndValidNumbersRemainCompatible() throws {
        let invalid: [[String: Any]] = [["includeFields": true], ["limit": 1, "includeFields": 1], ["limit": 1, "includeFields": NSNull()], ["limit": true], ["limit": NSNull()], ["limit": 0], ["limit": 101], ["limit": -1],
            ["limit": 1.5], ["limit": "1"], ["limit": 1, "cursor": "invalid"], ["limit": 1, "cursor": NSNull()],
            ["cursor": "00000000-0000-0000-0000-000000000001"], ["limit": 1, "agent": "human"]]
        let audit = MemoryAudit(), server = try MCPServer(access: AccessController(store: MemoryStore(), audit: audit), agent: "test")
        _ = try request(server, "initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "test", "version": "1"]])
        _ = try request(server, "notifications/initialized", id: nil)
        for args in invalid {
            let result = try XCTUnwrap(try request(server, "tools/call", ["name": "chain_list", "arguments": args])?["result"] as? [String: Any])
            XCTAssertEqual(result["isError"] as? Bool, true)
            XCTAssertEqual((result["content"] as? [[String: Any]])?.first?["text"] as? String, "invalidInput")
        }
        XCTAssertTrue(try audit.events().isEmpty)
        for number in ["1.0", "1e2", "1.00000000000000000001"] {
            let frame = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"chain_list\",\"arguments\":{\"limit\":\(number)}}}"
            let result = try XCTUnwrap(server.handle(Data(frame.utf8))?["result"] as? [String: Any])
            XCTAssertNil(result["isError"], number)
            let text = try XCTUnwrap((result["content"] as? [[String: Any]])?.first?["text"] as? String)
            let page = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
            XCTAssertEqual((page["items"] as? [Any])?.count, 0)
            XCTAssertTrue(page["nextCursor"] is NSNull)
        }
    }
    func testHandshakeGrantsRevocationAndNoSelfEscalation() throws {
        let store = MemoryStore(), access = AccessController(store: store, audit: MemoryAudit())
        let item = try SecretItem(label: "Test", category: .apiKey, fields: ["value": "synthetic-value"])
        try access.create(item, caller: .human)
        let server = try MCPServer(access: access, agent: "bound-agent")
        XCTAssertNotNil(try request(server, "tools/list")?["error"])
        let initialized = try request(server, "initialize", ["protocolVersion": "2025-11-25", "clientInfo": ["name": "tests", "version": "1"], "capabilities": [:]])
        XCTAssertEqual((initialized?["result"] as? [String: Any])?["protocolVersion"] as? String, "2025-11-25")
        XCTAssertNil(try request(server, "notifications/initialized", id: nil))
        let tools = (try request(server, "tools/list")?["result"] as? [String: Any])?["tools"] as? [[String: Any]]
        XCTAssertEqual(tools?.count, 3)
        XCTAssertFalse(tools!.contains { ($0["name"] as? String)?.contains("grant") == true })
        let params: [String: Any] = ["name": "chain_read", "arguments": ["id": item.summary.id.uuidString, "field": "value"]]
        XCTAssertEqual((try request(server, "tools/call", params)?["result"] as? [String: Any])?["isError"] as? Bool, true)
        let grant = try Grant(agent: "bound-agent", itemIDs: [item.summary.id], fields: ["value"], expiresAt: Date().addingTimeInterval(60))
        try access.grant(grant, caller: .human)
        let permitted = try request(server, "tools/call", params)!
        XCTAssertTrue(String(decoding: try JSONSerialization.data(withJSONObject: permitted), as: UTF8.self).contains("synthetic-value"))
        XCTAssertNil(try request(server, "tools/call", params, id: nil))
        let spoof: [String: Any] = ["name": "chain_read", "arguments": ["id": item.summary.id.uuidString, "field": "value", "agent": "human"]]
        XCTAssertEqual((try request(server, "tools/call", spoof)?["result"] as? [String: Any])?["isError"] as? Bool, true)
        try access.revoke(grant.id, caller: .human)
        XCTAssertEqual((try request(server, "tools/call", params)?["result"] as? [String: Any])?["isError"] as? Bool, true)
    }
    func testInvalidProtocolInput() throws {
        let server = try MCPServer(access: AccessController(store: MemoryStore(), audit: MemoryAudit()), agent: "test")
        for raw in ["{", "[]", "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}", "{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"ping\"}"] {
            XCTAssertNotNil(server.handle(Data(raw.utf8))?["error"])
        }
        XCTAssertNotNil(server.handle(Data(repeating: 65, count: 1_048_577))?["error"])
    }
    func testOnlyUTF8AndIntegerOrStringIDsAreAccepted() throws {
        let server = try MCPServer(access: AccessController(store: MemoryStore(), audit: MemoryAudit()), agent: "test")
        let ping = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"
        for encoding in [String.Encoding.utf16, .utf16BigEndian, .utf16LittleEndian, .utf32BigEndian, .utf32LittleEndian] {
            let data = try XCTUnwrap(ping.data(using: encoding))
            XCTAssertEqual((server.handle(data)?["error"] as? [String: Any])?["code"] as? Int, -32700)
        }
        for id in ["1.5", "-0.25", "true", "null"] {
            let input = "{\"jsonrpc\":\"2.0\",\"id\":\(id),\"method\":\"ping\"}"
            XCTAssertEqual((server.handle(Data(input.utf8))?["error"] as? [String: Any])?["code"] as? Int, -32600)
        }
        for id in ["-1", "0", "42", "\"request-α\""] {
            let input = "{\"jsonrpc\":\"2.0\",\"id\":\(id),\"method\":\"ping\"}"
            XCTAssertNotNil(server.handle(Data(input.utf8))?["result"])
        }
    }
    func testVersionNegotiationNotificationValidationAndCancellationCannotExecuteTools() throws {
        let audit = MemoryAudit(), server = try MCPServer(access: AccessController(store: MemoryStore(), audit: audit), agent: "test")
        XCTAssertNotNil(try request(server, "initialize", ["protocolVersion": "unknown", "clientInfo": [:], "capabilities": [:]])?["error"])
        let result = try request(server, "initialize", ["protocolVersion": "unknown", "clientInfo": ["name": "test", "version": "1"], "capabilities": [:]])
        XCTAssertEqual((result?["result"] as? [String: Any])?["protocolVersion"] as? String, "2025-11-25")
        XCTAssertNil(server.handle(Data("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":[]}".utf8)))
        XCTAssertNotNil(try request(server, "tools/list")?["error"])
        XCTAssertNil(try request(server, "notifications/initialized", id: nil))
        XCTAssertNil(try request(server, "notifications/cancelled", ["requestId": 99, "reason": "untrusted text"], id: nil))
        XCTAssertNil(try request(server, "tools/call", ["name": "chain_read", "arguments": ["id": UUID().uuidString, "field": "value"]], id: nil))
        XCTAssertTrue(try audit.events().isEmpty)
        let utf16 = try XCTUnwrap("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}".data(using: .utf16))
        XCTAssertNotNil(server.handle(utf16)?["error"])
    }
}
