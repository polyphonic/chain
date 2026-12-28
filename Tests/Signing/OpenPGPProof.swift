import Foundation
import Security
import ChainCore
@testable import ChainApple
import ChainClient

// Signed storage check only. Stage the link from the memory vault as one
// device-only row so this test never creates a synchronizable descriptor.
func testRoundTrip() throws {
    guard CommandLine.arguments.count == 1, Bundle.main.bundleIdentifier == "chain.proof",
          let group = Bundle.main.object(forInfoDictionaryKey: "ChainKeychainAccessGroup") as? String,
          group == KeychainConfiguration.sharedAccessGroup else { throw ChainError.denied }
    let fm = FileManager.default
    let id = UUID()
    let namespace = "chain.synthetic." + id.uuidString.lowercased()
    func reopen() -> KeychainStore { KeychainStore(namespace: namespace, accessGroup: group, vaultID: id) }
    let home = fm.temporaryDirectory.appendingPathComponent("pgp-" + id.uuidString.prefix(12)).resolvingSymlinksInPath()
    try fm.createDirectory(at: home, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: home) }
    let gpg = "/opt/homebrew/bin/gpg"
    func run(_ program: String, _ arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = ["--homedir", home.path] + arguments
        process.environment = ["PATH": "/usr/bin:/bin", "GNUPGHOME": home.path, "HOME": home.path]
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw ChainError.processFailed }
    }
    defer { try? run(gpg + "conf", ["--kill", "gpg-agent"]) }
    try run(gpg, ["--no-options", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                  "Synthetic <fixture@example.invalid>", "ed25519", "sign", "1d"])
    let inventory = try GnuPG.resolve(provider: "homebrew", directory: home.path).discover()
    guard inventory.keys.count == 1, let signer = inventory.keys.first, signer.canSign else { throw ChainError.invalidInput }
    let link = try SigningLink.select("synthetic", fingerprint: signer.fingerprint, in: inventory)
    let memory = MemoryStore()
    let saved = try link.save(AccessController(store: memory, audit: MemoryAudit()))
    let item = try memory.read(saved.id)
    let store = reopen()
    var row = store.query("record", saved.id, policy: item.storagePolicy)
    row.merge(try store.itemAttributes(item, vaultName: "Synthetic")) { _, new in new }
    row.merge(try store.storageAttributes(item.storagePolicy)) { _, new in new }
    row[kSecValueData as String] = try Codec.encode(item)
    guard item.storagePolicy == .localOnly, row[kSecAttrSynchronizable as String] as? Bool == false,
          row[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String),
          try store.summaries().isEmpty else { throw ChainError.conflict }
    let status = SecItemAdd(row as CFDictionary, nil)
    guard status == errSecSuccess else { throw ChainError.storageFailure }
    let exact = store.query("record", saved.id, policy: .localOnly)
    var removed = false
    defer { if !removed { SecItemDelete(exact as CFDictionary) } }
    var check = exact
    check[kSecReturnAttributes as String] = true
    var result: CFTypeRef?
    guard SecItemCopyMatching(check as CFDictionary, &result) == errSecSuccess,
          let attrs = result as? [String: Any], attrs[kSecAttrSynchronizable as String] as? Bool != true,
          attrs[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String else { throw ChainError.storageFailure }
    let access = AccessController(store: reopen(), audit: MemoryAudit())
    guard try SigningLink.named("synthetic", access) == saved,
          try SigningLink.all(access) == [saved], try reopen().read(saved.id).fields == ["value": signer.fingerprint]
    else { throw ChainError.conflict }
    try link.validate()
    try store.delete(saved.id)
    guard try reopen().summaries().isEmpty else { throw ChainError.storageFailure }
    removed = true
    print("PASS local-only attributes, reopened signing link and cleanup")
}
do { try testRoundTrip() }
catch {
    print("FAIL OpenPGP storage proof (\((error as? ChainError)?.rawValue ?? "setup"))")
    exit(1)
}
