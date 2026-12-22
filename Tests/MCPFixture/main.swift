import Foundation
import ChainCore
import ChainApple
import ChainTransport

private final class SlowAudit: AuditSink {
    let base = MemoryAudit()
    func append(_ event: AuditEvent) throws { try base.append(event) }
    func events() throws -> [AuditEvent] { try base.events() }
    func forEachEvent(_ visit: (AuditEvent) throws -> Void) throws {
        var visited = 0
        defer { try? FileHandle.standardError.write(contentsOf: Data("fixture-audit-visited:\(visited)\n".utf8)) }
        try FileHandle.standardError.write(contentsOf: Data("fixture-audit-started\n".utf8))
        for event in try base.events() {
            visited += 1
            Thread.sleep(forTimeInterval: 0.02)
            try visit(event)
        }
    }
}

// Synthetic memory-only host, never shipped or selected by the production CLI.
private final class FixtureStore: SecretStore {
    let base = MemoryStore()
    let slow: Bool
    var unknownPolicy = false
    var revokeDuringRead = false
    var changeBeforeResponse = false
    var lastRead: UUID?
    var pendingReplacement = false
    init(slow: Bool) { self.slow = slow }
    func summaries() throws -> [ItemSummary] {
        let summaries = try base.summaries()
        if changeBeforeResponse && lastRead != nil { pendingReplacement = true }
        return summaries
    }
    func read(_ id: UUID) throws -> SecretItem {
        if revokeDuringRead {
            revokeDuringRead = false
            for grant in try base.grants() { try base.revokeGrant(grant.id) }
        }
        if slow {
            try FileHandle.standardError.write(contentsOf: Data("fixture-read-started\n".utf8))
            Thread.sleep(forTimeInterval: 0.4)
        }
        lastRead = id
        return try base.read(id)
    }
    func insert(_ item: SecretItem) throws { try base.insert(item) }
    func update(_ item: SecretItem) throws { try base.update(item) }
    func delete(_ id: UUID) throws { try base.delete(id) }
    func grants() throws -> [Grant] {
        let grants = try base.grants()
        if pendingReplacement, let id = lastRead {
            pendingReplacement = false; changeBeforeResponse = false
            let previous = try base.read(id)
            let replacement = try SecretItem(id: id, label: "Changed synthetic account", category: .apiKey,
                fields: ["value": "synthetic-new-value"], now: previous.summary.createdAt)
            try base.update(replacement)
        }
        if !unknownPolicy { return grants }
        // Emulate a stored policy payload from an incompatible writer. The
        // production Keychain adapter uses this same Grant decoder.
        guard var rows = try JSONSerialization.jsonObject(with: Codec.encode(grants)) as? [[String: Any]] else { throw ChainError.invalidInput }
        for index in rows.indices { rows[index]["requiresOwnerApproval"] = true }
        return try Codec.decode([Grant].self, JSONSerialization.data(withJSONObject: rows))
    }
    func insertGrant(_ grant: Grant) throws { try base.insertGrant(grant) }
    func revokeGrant(_ id: UUID) throws { try base.revokeGrant(id) }
}
private func main() throws {
    let mode = CommandLine.arguments.dropFirst().first ?? "automatic"
    if mode.hasPrefix("pass-") {
        try passFixture(String(mode.dropFirst(5)), options: Array(CommandLine.arguments.dropFirst(2)))
        return
    }
    if mode == "git-only", CommandLine.arguments.count == 2 {
        let access = AccessController(store: MemoryStore(), audit: MemoryAudit())
        let cancellation = MCPCancellation()
        let server = try MCPServer(accessResult: .success(access), agent: "proof-agent", requireAgentAccess: {}, gitCommit: { message in
            if message == "stale" { throw ChainError.conflict }
            if message == "wait for approval" {
                try FileHandle.standardError.write(contentsOf: Data("fixture-approval-started\n".utf8))
                let deadline = ProcessInfo.processInfo.systemUptime + 3
                while !cancellation.isCancelled {
                    guard ProcessInfo.processInfo.systemUptime < deadline else { throw ChainError.expired }
                    Thread.sleep(forTimeInterval: 0.01)
                }
                try FileHandle.standardError.write(contentsOf: Data("fixture-approval-cancelled\n".utf8))
                throw ChainError.cancelled
            }
            guard message == "synthetic subject" else { throw ChainError.denied }
            return String(repeating: "a", count: 40)
        })
        try MCPStdio.serve(server, cancellation: cancellation)
        return
    }
    if mode == "unavailable-audit", CommandLine.arguments.count == 2 {
        try MCPStdio.serve(MCPServer(accessResult: .failure(.auditFailure), agent: "proof-agent"))
        return
    }
    guard ["automatic", "monitor", "deny", "slow", "slow-audit", "approval", "approval-change", "large", "oversized", "expiring", "unknown-policy", "revoking", "changed-response"].contains(mode), CommandLine.arguments.count <= 2 else { throw ChainError.invalidInput }
    let store = FixtureStore(slow: mode == "slow"), cancellation = MCPCancellation()
    let count = ["large", "expiring"].contains(mode) ? 1000 : mode == "oversized" ? 1001 : 1
    var ids: [UUID] = []
    for index in 0..<count {
        let id = UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", index + 42))!
        let item = try SecretItem(id: id, label: count > 1 ? String(repeating: "s", count: 200) : "Synthetic fixture",
                                  category: .apiKey, fields: ["value": "synthetic-mcp-secret", "username": "synthetic-user"])
        try store.insert(item); ids.append(id)
    }
    if mode != "deny" {
        for start in stride(from: 0, to: ids.count, by: 100) {
            try store.insertGrant(Grant(agent: "proof-agent", audience: .exact, lifetime: mode == "expiring" ? .temporary : .untilRevoked,
                                        approval: ["approval", "approval-change"].contains(mode) ? .onUse : .automatic,
                                        itemIDs: Set(ids[start..<min(ids.count, start + 100)]), fields: ["value"], expiresAt: mode == "expiring" ? Date().addingTimeInterval(0.5) : nil))
        }
    }
    store.unknownPolicy = mode == "unknown-policy"
    store.revokeDuringRead = mode == "revoking"
    store.changeBeforeResponse = mode == "changed-response"
    var changed = false
    let audit: any AuditSink
    if mode == "monitor" {
        guard let path = ProcessInfo.processInfo.environment["CHAIN_HOME"], path.hasPrefix("/"),
              let vaultID = ProcessInfo.processInfo.environment["CHAIN_FIXTURE_VAULT"].flatMap(UUID.init(uuidString:)),
              try FileManager.default.contentsOfDirectory(atPath: path).isEmpty else { throw ChainError.invalidInput }
        audit = try AppleAuditLocation.openDevelopment(root: URL(fileURLWithPath: path), vaultID: vaultID,
            configuration: KeychainConfiguration(accessGroup: KeychainConfiguration.sharedAccessGroup))
    } else {
        audit = mode == "slow-audit" ? SlowAudit() : MemoryAudit()
    }
    let access = AccessController(store: store, audit: audit, approveAgentAccess: { request in
        try FileHandle.standardError.write(contentsOf: Data("fixture-approval-started\n".utf8))
        let deadline = ProcessInfo.processInfo.systemUptime + 0.4
        while ProcessInfo.processInfo.systemUptime < deadline {
            if cancellation.isCancelled { throw ChainError.cancelled }
            Thread.sleep(forTimeInterval: 0.01)
        }
        if mode == "approval-change", !changed {
            changed = true
            let replacement = try SecretItem(id: request.item.id, label: "Changed synthetic account", category: .apiKey,
                fields: ["value": "synthetic-new-value"], now: request.item.createdAt)
            try store.update(replacement)
        }
    })
    if mode == "slow-audit" {
        for _ in 0..<100 { try access.record(.agent("other"), .read, .succeeded, request: UUID()) }
    }
    try MCPStdio.serve(MCPServer(access: access, agent: "proof-agent"), cancellation: cancellation)
}
do { try main() }
catch { try? FileHandle.standardError.write(contentsOf: Data("fixture: \((error as? ChainError)?.rawValue ?? "failed")\n".utf8)); exit(1) }
