import Foundation

/// Small, synchronous stdio MCP adapter. No network listener or vendor coupling.
/// Supports the tools subset of MCP 2025-06-18 / 2025-11-25; see protocol tests.
public final class MCPServer {
    public static let maximumResponseBytes = 1_048_576
    private let accessResult: Result<AccessController, ChainError>
    private let caller: Caller
    private let requireAgentAccess: () throws -> Void
    private let gitCommit: ((String) throws -> String)?
    private let passTool: String?
    private let performPass: (() throws -> String)?
    package var requiresLiveApproval: Bool { passTool != nil || gitCommit != nil }
    private var passRequests = Set<Data>()
    private var approvalLimiter = ApprovalLimiter()
    private var pendingValidation: (() throws -> Void)?
    private let uptime: () -> TimeInterval
    /// The serial transport calls this before each response write. It cannot
    /// recall bytes already delivered to the host.
    public func validatePendingResponse() throws { try pendingValidation?() }
    fileprivate func setPendingValidation(_ permissions: [Grant], access: AccessController, record: ItemSummary? = nil) {
        // Retain only permission/revision metadata, never the returned value.
        pendingValidation = { [access, caller, record] in
            if let record { try access.requireCurrentRecord(record) }
            try access.validatePermissions(permissions, caller: caller)
        }
    }
    public convenience init(access: AccessController, agent: String, uptime: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) throws {
        try self.init(accessResult: .success(access), agent: agent, uptime: uptime)
    }
    /// A failed audit enrollment still allows a protocol handshake. Every valid
    /// tool call receives the startup failure without touching the vault.
    public convenience init(accessResult: Result<AccessController, ChainError>, agent: String, requireAgentAccess: @escaping () throws -> Void = {}, uptime: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) throws {
        try self.init(accessResult: accessResult, agent: agent, requireAgentAccess: requireAgentAccess,
                      gitCommit: nil, uptime: uptime)
    }
    // Only a separate Chain launcher can supply a signer. A client cannot
    // switch an existing read connection to this profile during negotiation.
    package init(accessResult: Result<AccessController, ChainError>, agent: String,
                 requireAgentAccess: @escaping () throws -> Void, gitCommit: ((String) throws -> String)?,
                 passTool: String? = nil, performPass: (() throws -> String)? = nil,
                 uptime: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) throws {
        guard Grant.validAgent(agent), (passTool == nil) == (performPass == nil),
              gitCommit == nil || passTool == nil else { throw ChainError.invalidInput }
        self.accessResult = accessResult; caller = .agent(agent)
        self.requireAgentAccess = requireAgentAccess
        self.gitCommit = gitCommit
        self.passTool = passTool; self.performPass = performPass
        self.uptime = uptime
        rustState = try RustRecord.request(RustMCP.new, .object([
            "agent": .string(agent), "uptime": .number(uptime()), "gitOnly": .bool(gitCommit != nil),
            "passTool": passTool.map(JSONValue.string) ?? .null]))
    }
    /// Protocol state owned by the Rust MCP core; opaque to this host.
    private var rustState = Data()
    fileprivate func rustStateData() -> Data { rustState }
    fileprivate func setRustState(_ state: Data) { rustState = state }
    fileprivate func clearPendingValidation() { pendingValidation = nil }
    fileprivate func currentUptime() -> TimeInterval { uptime() }
    public func handle(_ data: Data, checkpoint: () throws -> Void = {}) -> [String: Any]? {
        return rustHandle(data, checkpoint: checkpoint)
    }
}

enum RustMCP {
    static let new: UInt32 = 40, handle: UInt32 = 41, startTool: UInt32 = 42, finishList: UInt32 = 43
    static let finishRead: UInt32 = 44, finishAudit: UInt32 = 45, toolError: UInt32 = 46
}

extension MCPServer {
    private func reply(_ data: Data) -> [String: Any]? {
        // The host transport serializes this object again with sorted keys.
        (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }
    /// The Rust core validates and answers protocol frames; this host performs
    /// the access-controller operation for a validated tool call in between.
    func rustHandle(_ data: Data, checkpoint: () throws -> Void) -> [String: Any]? {
        clearPendingValidation()
        struct Step: Decodable { let state: JSONValue; let step: String; let reply: String?; let id: JSONValue?; let name: String?; let arguments: JSONValue? }
        guard let output = try? RustRecord.call(RustMCP.handle, rustStateData() + Data([10]) + data),
              let step = try? Codec.decode(Step.self, output), let state = try? Codec.encode(step.state) else {
            return ["jsonrpc": "2.0", "id": NSNull(), "error": ["code": -32603, "message": "Internal error"]]
        }
        setRustState(state)
        switch step.step {
        case "silent": return nil
        case "reply": return step.reply.flatMap { reply(Data($0.utf8)) }
        default: break
        }
        guard let id = step.id, let name = step.name, let arguments = step.arguments else { return nil }
        func failure(_ code: String) -> [String: Any]? {
            clearPendingValidation()
            // A conflict may be detected *after* Git updated HEAD. Field-read
            // guidance to refresh and retry would risk a second commit.
            let reported = (gitCommit != nil || passTool != nil) && ["conflict", "notFound"].contains(code) ? "operationFailed" : code
            guard let data = try? RustRecord.request(RustMCP.toolError, .object(["id": id, "code": .string(reported), "tool": .string(name)])) else { return nil }
            return reply(data)
        }
        do {
            try checkpoint()
            struct Started: Decodable { let state: JSONValue; let call: [String: JSONValue]?; let error: String? }
            let started = try Codec.decode(Started.self, RustRecord.request(RustMCP.startTool, .object([
                "state": step.state, "name": .string(name), "arguments": arguments, "uptime": .number(currentUptime())])))
            setRustState(try Codec.encode(started.state))
            guard let call = started.call else { throw ChainError(rawValue: started.error ?? "") ?? .invalidInput }
            if let passTool, let performPass {
                guard name == passTool, call == ["tool": .string(passTool)], arguments == .object([:])
                else { throw ChainError.denied }
                try approvalLimiter.reserve(uptime: uptime())
                let token = try Codec.encode(id)
                guard token.count <= 512, passRequests.count < 512, passRequests.insert(token).inserted
                else { throw ChainError.denied }
                try checkpoint()
                let text = try performPass()
                try checkpoint()
                try requireAgentAccess()
                pendingValidation = requireAgentAccess
                return reply(try Codec.encode(JSONValue.object([
                    "id": id, "jsonrpc": .string("2.0"),
                    "result": .object(["content": .array([.object(["type": .string("text"), "text": .string(text)])])])
                ])))
            }
            try requireAgentAccess()
            let access = try accessResult.get()
            if let gitCommit {
                guard call["tool"]?.string == "chain_git_commit", let message = call["message"]?.string else { throw ChainError.denied }
                try approvalLimiter.reserve(uptime: uptime())
                try checkpoint()
                let oid = try gitCommit(message)
                guard [40, 64].contains(oid.utf8.count), oid.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { throw ChainError.processFailed }
                try checkpoint()
                try requireAgentAccess()
                pendingValidation = requireAgentAccess
                return reply(try Codec.encode(JSONValue.object([
                    "id": id, "jsonrpc": .string("2.0"),
                    "result": .object(["content": .array([.object(["type": .string("text"),
                        "text": .string("{\"commit\":\"\(oid)\"}")])])])
                ])))
            }
            let output: Data
            switch call["tool"]?.string {
            case "chain_list":
                let permissions = try access.permissionSnapshot(caller)
                if call["includeFields"] == .bool(true) { guard permissions.count <= 1000 else { throw ChainError.invalidInput } }
                let items = try access.list(caller, checkpoint: checkpoint)
                output = try RustRecord.request(RustMCP.finishList, .object([
                    "id": id, "call": .object(call), "items": JSONValue.encoded(items),
                    "permittedIDs": .array(Set(permissions.flatMap(\.itemIDs)).map { .string($0.uuidString) }),
                    "grants": call["includeFields"] == .bool(true) ? JSONValue.encoded(permissions) : .array([])]))
                setPendingValidation(permissions, access: access)
            case "chain_read":
                guard let raw = call["id"]?.string, let itemID = UUID(uuidString: raw), let field = call["field"]?.string else { throw ChainError.invalidInput }
                let permissions = try access.permissionSnapshot(caller)
                let observed = try access.observedField(itemID, field: field, caller: caller, checkpoint: checkpoint)
                let covered = permissions.contains(where: { $0.itemIDs.contains(itemID) && $0.fields.contains(field) })
                output = try RustRecord.request(RustMCP.finishRead, .object(["id": id, "call": .object(call), "value": .string(observed.value), "covered": .bool(covered)]))
                setPendingValidation(permissions, access: access, record: observed.summary)
            case "chain_audit":
                let events = try access.events(caller: caller, query: AuditQuery(), checkpoint: checkpoint)
                output = try RustRecord.request(RustMCP.finishAudit, .object(["id": id, "events": JSONValue.encoded(events)]))
            default: throw ChainError.invalidInput
            }
            try checkpoint()
            let validateGrant = pendingValidation
            pendingValidation = { [requireAgentAccess] in
                try requireAgentAccess()
                try validateGrant?()
            }
            try requireAgentAccess()
            return reply(output)
        } catch {
            // Never serialize arbitrary dependency errors or request arguments.
            return failure((error as? ChainError)?.rawValue ?? "operationFailed")
        }
    }
}
