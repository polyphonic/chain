import ChainCore
import ChainClient
import ChainTransport
import Darwin
import Foundation

// Compiled only into the fixture. Fixed synthetic values, memory store, no
// Keychain, no external network. An optional port exercises real clients.
func passFixture(_ mode: String, options: [String]) throws {
    let vault = UUID(uuidString: "00000000-0000-0000-0000-000000000042")!
    let itemID = UUID(uuidString: "00000000-0000-0000-0000-000000000043")!
    func history(_ path: String, create: Bool) throws -> RustAuditStore {
        // Foundation can shorten an existing /private/var directory to /var.
        // Validate the physical path and pass that same path to the store.
        var resolved = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard realpath(path, &resolved) != nil, resolved.starts(with: path.utf8CString),
              path.hasPrefix("/private/var/folders/"), path.hasSuffix("/pass-fixture-history")
        else { throw ChainError.invalidInput }
        let url = URL(fileURLWithPath: path, isDirectory: true)
        return try RustAuditStore(directory: url, vaultID: vault, key: Data(repeating: 17, count: 32), create: create)
    }
    if mode == "verify-history", options.count == 3, ["deny", "approve"].contains(options[1]),
       let operation = Chainpass.Operation(rawValue: options[2]) {
        let rows = try history(options[0], create: false).recentReceipts()
        guard rows.map(\.event.outcome) == [options[1] == "deny" ? .denied : .succeeded, .started],
              rows[0].event.requestID == rows[1].event.requestID,
              rows.allSatisfy({ $0.event.actor == "agent:proof" && $0.event.itemID == itemID
                  && $0.event.operation == .authentication && $0.fields == [operation.tool] && $0.grantID == nil })
        else { throw ChainError.auditFailure }
        print("verified-receipts")
        return
    }
    let denied = options.last == "deny"
    let options = denied ? Array(options.dropLast()) : options
    guard let op = Chainpass.Operation(rawValue: mode), options.count <= 2 else { throw ChainError.invalidInput }
    let target: String = switch op {
    case .basic: "staging.example.invalid"
    case .aws: "work"
    case .google: "123456789012"
    case .neon, .vercel: "fixture-project"
    }
    let request = try Chainpass(operation: op, target: target, vault: vault, item: itemID, agent: "proof")
    let store = MemoryStore(), cancellation = MCPCancellation()
    let audit: any AuditSink = options.count == 2 ? try history(options[1], create: true) : MemoryAudit()
    let access = AccessController(store: store, audit: audit)
    let secret = "synthetic-chainpass-private"
    let item: SecretItem
    switch op {
    case .aws:
        let data = Data("""
        [default]
        aws_access_key_id = WRONG
        aws_secret_access_key = wrong
        [work]
        aws_access_key_id = SYNTHETICWORK
        aws_secret_access_key = \(secret)
        """.utf8)
        let file = try CredentialAttachment(name: "credentials", data: data)
        item = try SecretItem(id: request.item, label: "Synthetic file", category: .secureNote,
                              fields: ["value": "credentials", "attachment": file.value()], fieldTypes: ["attachment": .attachment])
    case .basic:
        item = try LoginCredential(username: "synthetic-user", password: secret, website: request.destination)
            .item(label: "Synthetic login", id: request.item)
    default:
        item = try SecretItem(id: request.item, label: "Synthetic token", category: .apiKey,
                              fields: ["value": secret, "url": request.destination])
    }
    try store.insert(item)
    let server = try request.server(access: access, policy: {
        if cancellation.isCancelled { throw ChainError.cancelled }
        if options.first == "paused" { throw ChainError.denied }
    }, approve: { review, cancelled in
        guard !review.contains(secret), review.contains(request.destination) else { throw ChainError.invalidInput }
        if denied { throw ChainError.authenticationRequired }
        if options.first == "wait" {
            try FileHandle.standardError.write(contentsOf: Data("fixture-approval-started\n".utf8))
            while !cancelled() { Thread.sleep(forTimeInterval: 0.01) }
            try FileHandle.standardError.write(contentsOf: Data("fixture-approval-cancelled\n".utf8))
            throw ChainError.cancelled
        }
    }, execute: { request, item, check in
        try ChainpassProvider.perform(request, item, check: check) { child, limit in
            guard let args = child.arguments, let i = args.firstIndex(of: request.destination),
                  !args.joined().contains(secret), child.environment?.values.contains(secret) == false,
                  child.currentDirectoryURL?.path == "/var/empty" else { throw ChainError.invalidInput }
            if let port = options.first.flatMap(UInt16.init), port > 1024 {
                var local = args
                local[i] = "http://127.0.0.1:\(port)" + (URL(string: request.destination)?.path ?? "")
                if op == .aws {
                    guard child.executableURL?.path == "/usr/local/aws-cli/aws",
                          args.prefix(2) == ["sts", "get-caller-identity"] else { throw ChainError.invalidInput }
                    try ChainpassProvider.verifyAWS()
                } else {
                    guard args.first == "--disable", let proto = args.firstIndex(of: "=https") else { throw ChainError.invalidInput }
                    local[proto] = "=http"
                }
                child.arguments = local
                return try GnuPG.collect(child, limit: limit, timeout: 12, checkpoint: check)
            }
            guard options.isEmpty, let pipe = child.standardInput as? Pipe else { throw ChainError.invalidInput }
            let bytes = try pipe.fileHandleForReading.readToEnd() ?? Data()
            if op == .aws {
                guard try JSONSerialization.jsonObject(with: bytes) as? [String: Any] != nil,
                      String(decoding: bytes, as: UTF8.self).contains(secret) else { throw ChainError.denied }
                return Data(#"{"Account":"123456789012","Arn":"synthetic-chainpass-private"}"#.utf8)
            }
            if op == .basic && bytes.isEmpty { return Data("401\nBasic realm=\"Fixture\"".utf8) }
            let header = op == .basic ? "Basic " + Data("synthetic-user:\(secret)".utf8).base64EncodedString() : "Bearer \(secret)"
            guard bytes == Data("Authorization: \(header)\n".utf8) else { throw ChainError.denied }
            if op == .basic { return Data("200".utf8) }
            return Data("{\"id\":\"\(target)\",\"project\":{\"id\":\"\(target)\"},\"name\":\"projects/\(target)\"}\n200".utf8)
        }
    })
    try MCPStdio.serve(server, cancellation: cancellation)
}
