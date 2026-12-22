import Foundation
import ChainApple
import ChainCore

extension ChainCLI {
    /// Grammar, scope and allowed reference characters have already been checked by Rust.
    @MainActor static func agentCommand(_ args: inout Arguments, vault: UUID?) async throws {
        let action = try args.command()
        if action == "instructions" {
            try args.finish()
            print("""
            Use only the Chain MCP connection the owner selected for this task.
            Owner commands accept vault UUIDs or local aliases. Configurations and references use the fixed UUID. Renaming a vault leaves its alias unchanged.
            For a Chainpass check, call the configured chainpass_* tool once with {}. The owner approves each request. Never fall back to a field read or retry automatically.
            Explain why the task needs the field before requesting it. Keep secrets out of the explanation.
            Use chain_list with limit and includeFields=true to find granted field names.
            If discovery is unavailable, ask the owner for an exact item ID and field.
            Call chain_read only for that ID and field. The host receives the value.
            Never put values in replies, logs, command arguments, source files or commits.
            Stop on denial, expiry or an audit failure. Only the owner can change permissions.
            Use chain_audit when available to review your own receipts.
            """)
            return
        }
        let db = try args.option("--db").map(uuid)
        if action == "access" {
            let operation = try args.command()
            let device = args.flag("--device")
            try args.finish()
            let status = try await agentAccess(operation, device: device, vault: vault, db: db,
                policy: MacAgentAccess(), registered: { id in
                    if db != nil { return try Vaults.terminalIndex().files.contains { $0.id == id } }
                    return try keychainStore(vaultID: id).vaultDescriptor().id == id
                }, authorize: { reason in
                    try await AppleDeviceAuthenticator().authenticate(reason: reason, cancelled: { Task.isCancelled })
                })
            return try output(status)
        }
        guard let scope = vault ?? db, (vault == nil) != (db == nil) else { throw ChainError.invalidInput }
        let scopeID = scope.uuidString.lowercased()
        let backend = db == nil ? "keychain" : "db"
        let prefix = "chain://\(backend)/\(scopeID)/"
        switch action {
        case "config":
            let name = try args.require("--agent"), client = try args.require("--client")
            let quiet = args.flag("--no-prompt")
            try args.finish()
            guard let path = Bundle.main.executableURL?.resolvingSymlinksInPath().path, path.hasPrefix("/") else {
                throw ChainError.invalidInput
            }
            let binding = db == nil ? ["--vault", scopeID, "mcp"] : ["mcp", "--db", scopeID]
            let launch = binding + ["--agent", name] + (quiet ? ["--no-prompt"] : [])
            let key = "chain-\(backend)-\(scopeID)-\(name)"
            let server: JSONValue = .object(["command": .string(path), "args": .array(launch.map(JSONValue.string))])
            let config: JSONValue
            switch client {
            case "opencode":
                config = .object(["mcp": .object([key: .object([
                    "type": .string("local"), "command": .array(([path] + launch).map(JSONValue.string)), "enabled": .bool(true)
                ])])])
            case "hermes": config = .object(["mcp_servers": .object([key: server])])
            case "vscode": config = .object(["servers": .object([key: server])])
            case "claude", "cursor": config = .object(["mcpServers": .object([key: server])])
            default: throw ChainError.invalidInput
            }
            try output(config)
        case "reference", "resolve":
            let id: UUID, field: String
            if action == "reference" {
                id = try uuid(args.positional())
                field = try args.require("--field")
            } else {
                let uri = try args.positional()
                let parts = uri.dropFirst(prefix.count).split(separator: "/", omittingEmptySubsequences: false)
                guard uri.hasPrefix(prefix), parts.count == 2 else { throw ChainError.invalidInput }
                id = try uuid(String(parts[0]))
                field = String(parts[1])
            }
            try args.finish()
            let item = id.uuidString.lowercased()
            try output(JSONValue.object(["reference": .string(prefix + item + "/" + field), "tool": .string("chain_read"),
                                        "arguments": .object(["id": .string(item), "field": .string(field)])]))
        case "monitor":
            let name = try args.require("--agent")
            let details = args.flag("--details")
            guard db == nil, let limit = Int(try args.option("--limit") ?? "100") else { throw ChainError.invalidInput }
            try args.finish()
            if details {
                guard (try? keychainStore(vaultID: scope).vaultDescriptor().id) == scope else { throw ChainError.denied }
                let controller = try self.vault(id: scope).access
                try await HumanAuthentication.authorize(controller) {
                    let reason = "Show the tools and field names used by launcher \(name) in vault \(scope.uuidString.prefix(8))"
                    try await AppleDeviceAuthenticator().authenticate(reason: reason, cancelled: { Task.isCancelled })
                }
                return try output(controller.agentReceipts(name, limit: limit, caller: .human))
            }
            let query = try AuditQuery(actor: "agent:" + name, itemID: nil, outcome: nil, since: nil, until: nil, limit: limit)
            try output(try self.vault(id: scope).access.events(caller: .human, query: query))
        default: throw ChainError.invalidInput
        }
    }

    @MainActor static func agentAccess(_ operation: String, device: Bool, vault: UUID?, db: UUID?,
                                      policy: MacAgentAccess, registered: (UUID) throws -> Bool,
                                      authorize: @MainActor (String) async throws -> Void) async throws -> JSONValue {
        if device {
            guard vault == nil, db == nil else { throw ChainError.invalidInput }
            if operation != "status" {
                guard operation == "pause" || operation == "resume" else { throw ChainError.invalidInput }
                try await authorize("\(operation.capitalized) agent access for all vaults on this Mac")
                try policy.setEnabled(operation == "resume")
            }
            let enabled = try policy.deviceEnabled()
            guard operation == "status" || enabled == (operation == "resume") else { throw ChainError.storageFailure }
            return .object(["deviceEnabled": .bool(enabled)])
        }
        guard let id = vault ?? db, (vault == nil) != (db == nil) else { throw ChainError.invalidInput }
        let storage: MacAgentAccess.Storage = db == nil ? .keychain : .keepass
        // An owner can still revoke access after removing the registration.
        if operation != "disable" { guard try registered(id) else { throw ChainError.notFound } }
        if operation != "status" {
            guard operation == "enable" || operation == "disable" else { throw ChainError.invalidInput }
            let backend = db == nil ? "Keychain vault" : "KeePass registration"
            try await authorize("\(operation.capitalized) agent access for \(backend) \(id.uuidString) on this Mac")
            if operation == "enable" { guard try registered(id) else { throw ChainError.notFound } }
            try policy.setVaultEnabled(operation == "enable", for: id, in: storage)
        }
        let enabled = policy.vaultEnabled(id, in: storage)
        guard operation == "status" || enabled == (operation == "enable") else { throw ChainError.storageFailure }
        let allowed = try policy.deviceEnabled()
        return .object(["backend": .string(storage.rawValue), "vault": .string(id.uuidString.lowercased()),
                        "deviceEnabled": .bool(allowed), "vaultEnabled": .bool(enabled), "active": .bool(allowed && enabled)])
    }
}
