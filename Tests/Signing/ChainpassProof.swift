import Foundation
import Security
@testable import ChainApple
@testable import ChainCore
@testable import ChainClient

// Signed, standalone storage proof. Never opens the owner's catalog, creates
// a synchronizable vault, invokes a real provider or accepts a record selector.
private func run() throws {
    let attended = CommandLine.arguments.dropFirst() == ["--attended"]
    guard attended || CommandLine.arguments.count == 1,
          Bundle.main.bundleIdentifier == "chain.proof",
          let group = Bundle.main.object(forInfoDictionaryKey: "ChainKeychainAccessGroup") as? String,
          group == KeychainConfiguration.sharedAccessGroup else { throw ChainError.denied }
    let vault = UUID(), id = UUID(), fm = FileManager.default
    let namespace = "chain.synthetic." + vault.uuidString.lowercased()
    let root = fm.temporaryDirectory.appendingPathComponent(namespace, isDirectory: true)
    try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: root) }
    let policy = MacAgentAccess(directory: root)
    let request = try Chainpass(operation: .basic, target: "staging.example.invalid", vault: vault,
                                item: id, agent: "synthetic")
    let password = "synthetic-private"
    let item = try SecretItem(id: id, label: "Synthetic Chainpass proof", category: .password,
                              fields: ["username": "synthetic-user", "password": password, "url": request.destination],
                              storagePolicy: .localOnly)
    func reopen() -> KeychainStore { KeychainStore(namespace: namespace, accessGroup: group, vaultID: vault) }
    let writer = reopen()
    var row = writer.query("record", id, policy: .localOnly)
    row.merge(try writer.itemAttributes(item, vaultName: "Synthetic")) { _, new in new }
    row.merge(try writer.storageAttributes(.localOnly)) { _, new in new }
    row[kSecValueData as String] = try Codec.encode(item)
    guard row[kSecAttrSynchronizable as String] as? Bool == false,
          row[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
          try writer.summary(id) == nil, SecItemAdd(row as CFDictionary, nil) == errSecSuccess
    else { throw ChainError.storageFailure }
    let selector = writer.query("record", id, policy: .localOnly)
    var removed = false
    defer { if !removed { SecItemDelete(selector as CFDictionary) } }

    let db = try RustAuditStore(directory: root, vaultID: vault, key: Data(repeating: 17, count: 32), create: true)
    let access = AccessController(store: reopen(), audit: db)
    var prompts = 0, sends = 0
    let server = try request.server(access: access, policy: {
        try policy.requireEnabled(for: vault, in: .keychain)
    }, approve: { review, cancelled in
        guard review.contains(request.destination), !review.contains(password) else { throw ChainError.invalidInput }
        prompts += 1
        if attended { try AppleAgentApproval.authorizeChainpass(review, cancelled: cancelled) }
        else if prompts == 1 { throw ChainError.authenticationRequired }
    }, execute: { request, record, checkpoint in
        try ChainpassProvider.perform(request, record, check: checkpoint) { process, _ in
            guard let input = process.standardInput as? Pipe,
                  process.arguments?.contains(request.destination) == true else { throw ChainError.invalidInput }
            let bytes = try input.fileHandleForReading.readToEnd() ?? Data()
            if bytes.isEmpty { return Data("401\nBasic realm=\"Fixture\"".utf8) }
            let basic = Data("synthetic-user:\(password)".utf8).base64EncodedString()
            guard bytes == Data("Authorization: Basic \(basic)\n".utf8) else { throw ChainError.invalidInput }
            sends += 1
            return Data("200".utf8)
        }
    })
    let hello = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"proof","version":"1"},"capabilities":{}}}"#
    guard server.handle(Data(hello.utf8))?["result"] != nil else { throw ChainError.invalidInput }
    _ = server.handle(Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8))
    func expect(_ number: Int, _ text: String) throws {
        let frame = #"{"jsonrpc":"2.0","id":\#(number),"method":"tools/call","params":{"name":"chainpass_https_basic","arguments":{}}}"#
        guard let result = server.handle(Data(frame.utf8))?["result"] as? [String: Any],
              let content = result["content"] as? [[String: String]],
              content == [["type": "text", "text": text]] else { throw ChainError.conflict }
    }
    try expect(2, "denied")
    try policy.setVaultEnabled(true, for: vault, in: .keychain)
    if attended { print("Deny the first synthetic request, then approve the next one.") }
    try expect(3, "denied")
    try expect(4, #"{"verified":true}"#)
    try server.validatePendingResponse()
    try policy.setEnabled(false)
    try expect(5, "denied")
    let rows = try db.recentReceipts()
    guard prompts == 2, sends == 1, try reopen().grants().isEmpty, rows.count == 8,
          rows.filter({ $0.event.outcome == .succeeded }).count == 1,
          rows.filter({ $0.event.outcome == .denied }).count == 3,
          rows.allSatisfy({ $0.fields == [request.operation.tool] && $0.event.itemID == id && $0.grantID == nil })
    else { throw ChainError.auditFailure }
    try writer.delete(id)
    removed = true
    guard try reopen().summary(id) == nil else { throw ChainError.storageFailure }
    print("PASS device-only Keychain, isolated policy, encrypted receipts, cleanup; simulated HTTPS; \(attended ? "native" : "simulated") approval")
}

do { try run() }
catch {
    print("FAIL Chainpass storage proof (\((error as? ChainError)?.rawValue ?? "setup"))")
    exit(1)
}
