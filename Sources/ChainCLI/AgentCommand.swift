import Foundation
import ChainCore

extension ChainCLI {
    /// Grammar, scope and allowed reference characters have already been checked by Rust.
    @MainActor static func agentCommand(_ args: inout Arguments, vault: UUID?) throws {
        let action = try args.command()
        if action == "instructions" {
            try args.finish()
            print("""
            Use only the Chain MCP connection the owner selected for this task.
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
            guard db == nil, let limit = Int(try args.option("--limit") ?? "100") else { throw ChainError.invalidInput }
            try args.finish()
            let query = try AuditQuery(actor: "agent:" + name, itemID: nil, outcome: nil, since: nil, until: nil, limit: limit)
            try output(try self.vault(id: scope).access.events(caller: .human, query: query))
        default: throw ChainError.invalidInput
        }
    }
}
