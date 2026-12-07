// Provisioned Mac check. Only addresses a fresh synthetic namespace on this run.
import ChainApple
import ChainCore
import Foundation
import Security

func proof() throws {
    guard CommandLine.arguments.count == 1,
          let group = Bundle.main.object(forInfoDictionaryKey: "ChainKeychainAccessGroup") as? String
    else { throw ChainError.invalidInput }
    let run = UUID().uuidString.lowercased()
    let config = try KeychainConfiguration(namespace: "synthetic.audit." + run, accessGroup: group)
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("audit-catalog-proof-" + run)
    let vaults = [UUID(), UUID()]
    func selector(_ suffix: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrAccessGroup as String: group,
         kSecAttrService as String: config.namespace + suffix, kSecAttrSynchronizable as String: false,
         kSecUseDataProtectionKeychain as String: true]
    }
    func attributes(_ suffix: String) throws -> [[String: Any]] {
        var q = selector(suffix)
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        q[kSecReturnAttributes as String] = true
        var output: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &output)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let rows = output as? [[String: Any]] else { throw ChainError.storageFailure }
        return rows
    }
    let catalog = ".audit-catalog-key.v1", legacy = ".audit-key.v1"
    guard try attributes(catalog).isEmpty, try attributes(legacy).isEmpty,
          !FileManager.default.fileExists(atPath: root.path) else { throw ChainError.conflict }
    print("Empty fixture: 0 catalog keys, 0 per-vault Keychain keys.")
    for (index, vault) in vaults.enumerated() {
        let db = try AppleAuditLocation.open(root: root, vaultID: vault, configuration: config)
        guard try db.events().isEmpty else { throw ChainError.storageFailure }
        _ = try AccessController(store: MemoryStore(), audit: db).list(.human)
        let rows = try attributes(catalog)
        guard rows.count == 1, rows.first?[kSecAttrLabel as String] as? String == "Chain Access History (This Device)",
              rows.first?[kSecAttrDescription as String] as? String == "Chain Audit Key",
              rows.first?[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
              try attributes(legacy).isEmpty else { throw ChainError.storageFailure }
        print("After vault \(index + 1): 1 catalog key in Keychain, 0 per-vault Keychain keys.")
    }
    let receipts = try vaults.map { try AppleAuditLocation.open(root: root, vaultID: $0, configuration: config).events() }
    guard receipts.allSatisfy({ $0.count == 2 }), receipts[0][0].requestID != receipts[1][0].requestID,
          let files = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil)?.allObjects as? [URL],
          files.filter({ $0.lastPathComponent == "catalog.db" }).count == 1,
          files.filter({ $0.pathExtension == "db" }).count == 3 else { throw ChainError.storageFailure }
    print("Reopened both: 1 catalog.db, 2 distinct audit databases, 2 receipts each.")
    guard let account = try attributes(catalog).first?[kSecAttrAccount as String] as? String else { throw ChainError.storageFailure }
    var cleanup = selector(catalog)
    cleanup[kSecAttrAccount as String] = account
    guard SecItemDelete(cleanup as CFDictionary) == errSecSuccess, try attributes(catalog).isEmpty else { throw ChainError.storageFailure }
    try FileManager.default.removeItem(at: root)
    print("Removed this fixture's catalog key and temporary directory.")
}

do { try proof() } catch {
    print("FAIL catalog proof (\((error as? ChainError)?.rawValue ?? "setup"))")
    exit(1)
}
