import ChainApple
import ChainClient
import ChainCore
import ChainTransport
import CryptoKit
import Foundation

extension ChainCLI {
    @MainActor static func chainpass(_ args: inout Arguments, vault: UUID?) async throws {
        let verb = try args.command()
        guard let vault, let operation = try Chainpass.Operation(rawValue: args.require("--operation"))
        else { throw ChainError.invalidInput }
        if verb == "adopt" {
            guard args.flag("--stdin") else { throw ChainError.invalidInput }
            let request = try Chainpass(operation: operation, target: args.require("--target"),
                                        vault: vault, item: UUID(), agent: "owner")
            try args.finish()
            let token = try stdinSecret()
            let saved = try await adoptProject(request, token: token, access: agentVault(id: vault).access) { reason in
                try await AppleDeviceAuthenticator().authenticate(reason: reason, cancelled: { Task.isCancelled })
            }
            try output(saved)
            return
        }
        let request = try Chainpass(operation: operation, target: args.require("--target"), vault: vault,
                                    item: uuid(args.require("--item")), agent: args.require("--agent"))
        if verb == "config" {
            let client = try args.require("--client")
            try args.finish()
            guard let host = Bundle.main.executableURL?.resolvingSymlinksInPath().path else {
                throw ChainError.dependencyMissing
            }
            try output(passConfig(request, client: client, host: host))
            return
        }
        guard verb == "mcp" else { throw ChainError.invalidInput }
        try args.finish()
        let cancellation = MCPCancellation(), policy = try MacAgentAccess()
        let server = try request.server(access: agentVault(id: vault).access, policy: {
            guard !cancellation.isCancelled else { throw ChainError.cancelled }
            try policy.requireEnabled(for: vault, in: .keychain)
        }, approve: AppleAgentApproval.authorizeChainpass, execute: ChainpassProvider.execute)
        try MCPStdio.serve(server, cancellation: cancellation)
    }

    @MainActor static func adoptProject(_ request: Chainpass, token: String, access: @autoclosure () throws -> AccessController,
                                        authenticate: @MainActor (String) async throws -> Void) async throws -> RecordReceipt {
        let record = try request.projectRecord(token: token)
        let controller = try access()
        try await HumanAuthentication.authorize(controller) {
            try await authenticate("""
            Save the supplied token in iCloud Keychain for \(request.destination)?
            Vault: \(request.vault.uuidString). No agent gets read access.
            """)
        }
        try Task.checkCancellation()
        let saved = try controller.createRecord(record, id: request.item, caller: .human)
        guard (saved.item.storagePolicy ?? .iCloud) == .iCloud, saved.item.id == request.item else {
            throw ChainError.storageFailure
        }
        return saved
    }

    static func passConfig(_ request: Chainpass, client: String, host: String) throws -> JSONValue {
        let arguments = ["pass", "mcp", "--agent", request.agent, "--vault", request.vault.uuidString.lowercased(),
                         "--item", request.item.uuidString.lowercased(), "--operation", request.operation.rawValue,
                         "--target", request.target]
        // A single AWS attachment can serve multiple profiles. Keep the
        // connection name stable across installs without exposing the target
        // in the tool name or colliding on the first eight UUID characters.
        let scope = Data(arguments.joined(separator: "\0").utf8)
        let key = "pass_" + SHA256.hash(data: scope).prefix(10).map { String(format: "%02x", $0) }.joined()
        switch client {
        case "opencode":
            let server: JSONValue = .object(["type": .string("local"), "protocol": .string("legacy"),
                "command": .array(([host] + arguments).map(JSONValue.string))])
            return .object(["mcp": .object(["servers": .object([key: server])])])
        case "hermes":
            let server: JSONValue = .object(["command": .string(host), "args": .array(arguments.map(JSONValue.string)),
                                             "timeout": .number(65)])
            return .object(["mcp_servers": .object([key: server])])
        default: throw ChainError.invalidInput
        }
    }
}
