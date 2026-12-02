import Foundation
import Security
import ChainCore
import ChainApple
import ChainTransport

func insertFixture<T: Encodable>(_ value: T, kind: String, id: UUID, metadata: Data? = nil) throws {
    var trusted: SecTrustedApplication?, helper: SecTrustedApplication?, access: SecAccess?
    let binary = FileManager.default.currentDirectoryPath + "/dist/chain"
    guard SecTrustedApplicationCreateFromPath(binary, &trusted) == errSecSuccess, let trusted,
          SecTrustedApplicationCreateFromPath(nil, &helper) == errSecSuccess, let helper,
          SecAccessCreate("Synthetic Chain CI fixture" as CFString, [trusted, helper] as CFArray, &access) == errSecSuccess,
          let access else { throw ChainError.storageFailure }
    var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                               kSecAttrService as String: "com.polyphonic.chain.v1." + kind,
                               kSecAttrAccount as String: id.uuidString.lowercased(),
                               kSecAttrAccess as String: access, kSecValueData as String: try Codec.encode(value)]
    if let metadata { query[kSecAttrGeneric as String] = metadata }
    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else {
        try? FileHandle.standardError.write(contentsOf: Data("fixture storage status: \(status)\n".utf8))
        throw ChainError.storageFailure
    }
}

// Never shipped. Refuse every Keychain except the disposable hosted-CI fixture.
func main() throws {
    SecKeychainSetUserInteractionAllowed(false)
    let env = ProcessInfo.processInfo.environment
    guard env["GITHUB_ACTIONS"] == "true", let temp = env["RUNNER_TEMP"], temp.hasPrefix("/") else { throw ChainError.denied }
    var keychain: SecKeychain?
    guard SecKeychainCopyDefault(&keychain) == errSecSuccess, let keychain else { throw ChainError.denied }
    var length: UInt32 = 4096, path = [CChar](repeating: 0, count: 4096)
    guard SecKeychainGetPath(keychain, &length, &path) == errSecSuccess,
          String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) == temp + "/chain-test.keychain-db", let home = env["CHAIN_HOME"]
    else { throw ChainError.denied }
    let vault = OwnedVault(store: KeychainStore(namespace: "com.polyphonic.chain.v1", storage: .legacy), audit: try FileAudit(directory: URL(fileURLWithPath: home)))
    let access = vault.access, args = Array(CommandLine.arguments.dropFirst())
    let result: [String: String]
    switch args.first {
    case "mcp":
        guard args.count == 2 else { throw ChainError.invalidInput }
        try MCPStdio.serve(MCPServer(access: access, agent: args[1])); return
    case "seed":
        guard try !vault.status(caller: .human).initialized else { throw ChainError.conflict }
        let descriptor = try VaultDescriptor(name: "Disposable MCP fixture")
        try access.perform(.human, .vaultInitialize) {
            try insertFixture(descriptor, kind: "vault", id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!)
        }
        let item = try LoginCredential(username: "synthetic-github-user", password: "synthetic-not-a-password",
            website: "https://github.com").item(label: "Synthetic GitHub")
        try access.perform(.human, .create, item: item.summary.id) {
            try insertFixture(item, kind: "item", id: item.summary.id, metadata: Codec.encode(item.summary))
        }
        _ = try access.verifyLogin(item.summary.id, caller: .human)
        result = ["id": item.summary.id.uuidString]
    case "grant":
        guard args.count == 3, let id = UUID(uuidString: args[1]), let ttl = Double(args[2]) else { throw ChainError.invalidInput }
        let grant = try Grant(agent: "proof-agent", itemIDs: [id], fields: ["username"], expiresAt: Date().addingTimeInterval(ttl))
        _ = try access.grantPreview(grant, caller: .human)
        try access.perform(.human, .grant, item: grant.id) { try insertFixture(grant, kind: "grant", id: grant.id) }
        result = ["id": grant.id.uuidString]
    case "revoke":
        guard args.count == 2, let id = UUID(uuidString: args[1]) else { throw ChainError.invalidInput }
        try access.revoke(id, caller: .human); result = ["revoked": "true"]
    default: throw ChainError.invalidInput
    }
    try FileHandle.standardOutput.write(contentsOf: Codec.encode(result) + Data([10]))
}
do { try main() }
catch { try? FileHandle.standardError.write(contentsOf: Data("fixture failed\n".utf8)); exit(1) }
